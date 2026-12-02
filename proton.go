package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	proton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"golang.org/x/term"
)

const protonHost = "mail.proton.me"
const apiBase = "/api"
const responseLimit = 12 << 20
const protonAppVersion = "Other"
const protonUserAgent = "protonmail-free-mcp/0.1.0"

var messageID = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,256}$`)
var errBlockedProtonRequest = errors.New("blocked Proton API request")

type protonTransport struct{ next http.RoundTripper }

func (t protonTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !protonRequestAllowed(r) {
		return nil, errBlockedProtonRequest
	}
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", protonUserAgent)
	response, err := t.next.RoundTrip(r)
	if err == nil {
		response.Body = http.MaxBytesReader(nil, response.Body, responseLimit)
	}
	return response, err
}

func protonRequestAllowed(r *http.Request) bool {
	u := r.URL
	if u.Scheme != "https" || u.Host != protonHost || u.User != nil ||
		(r.Host != "" && r.Host != protonHost) || u.EscapedPath() != u.Path {
		return false
	}
	path, ok := strings.CutPrefix(u.Path, apiBase+"/")
	if !ok {
		return false
	}
	override := r.Header.Values("X-HTTP-Method-Override")
	if len(override) != 0 {
		// Proton's SDK submits mail search parameters as a POST interpreted as GET.
		return r.Method == http.MethodPost && path == "mail/v4/messages" &&
			len(override) == 1 && override[0] == http.MethodGet
	}
	switch r.Method {
	case http.MethodGet:
		switch path {
		case "auth/v4/modulus", "core/v4/users", "core/v4/addresses", "core/v4/keys/salts":
			return true
		}
		if id, ok := strings.CutPrefix(path, "mail/v4/messages/"); ok {
			return messageID.MatchString(id)
		}
	case http.MethodPost:
		switch path {
		case "auth/v4", "auth/v4/info", "auth/v4/2fa", "auth/v4/refresh":
			return true
		}
	case http.MethodDelete:
		return path == "auth/v4" // revoke this session at shutdown
	}
	return false
}

type session struct {
	client  *proton.Client
	manager *proton.Manager
	keys    map[string]*crypto.KeyRing
}

func newProtonManager(transport http.RoundTripper) *proton.Manager {
	// Proton accepts Other for generic clients. Use our own User-Agent so
	// requests identify this connector without claiming a Proton product.
	return proton.New(proton.WithHostURL("https://"+protonHost+apiBase),
		proton.WithTransport(protonTransport{transport}), proton.WithAppVersion(protonAppVersion),
		proton.WithRetryCount(0))
}

func signIn(ctx context.Context, tty *os.File) (*session, error) {
	input := bufio.NewReader(tty)
	fmt.Fprint(tty, "Proton account email: ")
	email, err := input.ReadString('\n')
	if err != nil || strings.TrimSpace(email) == "" {
		return nil, errors.New("enter your Proton account email")
	}
	password, err := secret(tty, "Proton password: ")
	if err != nil || len(password) == 0 {
		clear(password)
		return nil, errors.New("could not read the Proton password")
	}
	defer clear(password)

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 15 * time.Second
	manager := newProtonManager(transport)
	s := &session{manager: manager}
	success := false
	defer func() {
		if !success {
			s.close()
		}
	}()

	// Prompting for 2FA is interactive, so use a separate deadline for that request.
	loginCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	client, auth, err := manager.NewClientWithLogin(loginCtx, strings.TrimSpace(email), password)
	cancel()
	if err != nil {
		return nil, protonSignInError(err)
	}
	s.client = client
	if auth.TwoFA.Enabled != 0 {
		if auth.TwoFA.Enabled&proton.HasTOTP == 0 {
			return nil, errors.New("this connector supports Proton's six-digit TOTP codes")
		}
		code, err := secret(tty, "Current six-digit Proton code: ")
		if err != nil || !isTOTP(code) {
			clear(code)
			return nil, errors.New("enter a current six-digit code")
		}
		twoFACtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = client.Auth2FA(twoFACtx, proton.Auth2FAReq{TwoFactorCode: string(code)})
		cancel()
		clear(code)
		if err != nil {
			return nil, errors.New("Proton did not accept the two-factor code")
		}
	}
	keyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	account, err := client.GetUser(keyCtx)
	if err != nil || len(account.Keys) == 0 {
		return nil, errors.New("could not load Proton account keys")
	}
	salts, err := client.GetSalts(keyCtx)
	if err != nil {
		return nil, errors.New("could not load Proton key salts")
	}
	addresses, err := client.GetAddresses(keyCtx)
	if err != nil {
		return nil, errors.New("could not load Proton Mail addresses")
	}
	keyPassphrase, err := salts.SaltForKey(password, account.Keys.Primary().ID)
	clear(password)
	if err != nil {
		return nil, errors.New("could not derive the Proton key passphrase")
	}
	defer clear(keyPassphrase)
	userKeys, addressKeys, err := proton.Unlock(account, addresses, keyPassphrase)
	if err != nil {
		return nil, errors.New("could not unlock Proton Mail keys")
	}
	userKeys.ClearPrivateParams()
	s.keys = addressKeys
	success = true
	return s, nil
}

func protonSignInError(err error) error {
	var apiErr *proton.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case 2064, 5002, proton.AppVersionMissingCode, proton.AppVersionBadCode:
			return fmt.Errorf("Proton rejected the connector's client identifier (code %d)", apiErr.Code)
		case proton.UsernameInvalid, proton.PasswordWrong:
			return errors.New("Proton rejected the email or password")
		case proton.HumanVerificationRequired:
			return errors.New("Proton requires human verification. Check your account on Proton's website before retrying")
		case proton.PaidPlanRequired:
			return errors.New("Proton requires a paid plan for this sign-in")
		}
		if apiErr.Status == http.StatusTooManyRequests {
			return errors.New("Proton rate-limited sign-in. Wait before trying again")
		}
		// Proton's error text can contain account or verification details.
		return fmt.Errorf("Proton rejected sign-in (HTTP %d, code %d)", apiErr.Status, apiErr.Code)
	}
	if errors.Is(err, errBlockedProtonRequest) {
		return errors.New("the connector blocked an unexpected request during Proton sign-in")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("Proton sign-in canceled")
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return errors.New("could not connect securely to Proton during sign-in")
	}
	return errors.New("could not complete Proton's sign-in protocol")
}

func secret(tty *os.File, prompt string) ([]byte, error) {
	fmt.Fprint(tty, prompt)
	value, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return value, err
}

func isTOTP(code []byte) bool {
	if len(code) != 6 {
		return false
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func (s *session) close() {
	for _, keys := range s.keys {
		keys.ClearPrivateParams()
	}
	if s.client != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.client.AuthDelete(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "Could not revoke the Proton session. Check active sessions in your Proton account.")
		}
		s.client.Close()
	}
	s.manager.Close()
}
