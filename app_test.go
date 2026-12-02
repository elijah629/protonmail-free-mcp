package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	proton "github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestSessionLifetime(t *testing.T) {
	parent, stop := context.WithCancel(context.Background())
	defer stop()
	unlimited, cancel := sessionContext(parent, 0)
	defer cancel()
	if _, ok := unlimited.Deadline(); ok {
		t.Fatal("zero duration set a deadline")
	}
	timed, cancelTimed := sessionContext(parent, time.Hour)
	defer cancelTimed()
	if deadline, ok := timed.Deadline(); !ok || time.Until(deadline) <= 0 {
		t.Fatal("timed session has no future deadline")
	}
	stop()
	if unlimited.Err() != context.Canceled || timed.Err() != context.Canceled {
		t.Fatal("stopping the process must cancel both session modes")
	}
}

func TestProtonRequestPolicy(t *testing.T) {
	base := "https://" + protonHost + apiBase
	for _, tc := range []struct {
		name, verb, target, override string
		allowed                      bool
	}{
		{"login", "POST", base + "/auth/v4", "", true},
		{"logout", "DELETE", base + "/auth/v4", "", true},
		{"2fa", "POST", base + "/auth/v4/2fa", "", true},
		{"read", "GET", base + "/mail/v4/messages/some_id=", "", true},
		{"list", "POST", base + "/mail/v4/messages", "GET", true},
		{"draft", "POST", base + "/mail/v4/messages", "", false},
		{"delete", "DELETE", base + "/mail/v4/messages/some_id=", "", false},
		{"send", "POST", base + "/mail/v4/messages/some_id=/send", "", false},
		{"redirect target", "POST", "https://example.com/api/auth/v4", "", false},
		{"encoded slash", "GET", base + "/mail/v4/messages/foo%2Fbar", "", false},
		{"plain HTTP", "POST", "http://" + protonHost + apiBase + "/auth/v4", "", false},
		{"unexpected command", "POST", base + "/mail/v4/messages", "DELETE", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, err := http.NewRequest(tc.verb, tc.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.override != "" {
				request.Header.Add("X-HTTP-Method-Override", tc.override)
			}
			if got := protonRequestAllowed(request); got != tc.allowed {
				t.Fatalf("policy returned %t, want %t", got, tc.allowed)
			}
		})
	}
}

type authTransportFixture func(*http.Request) (*http.Response, error)

func (f authTransportFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestProtonClientIdentityAndRedactedError(t *testing.T) {
	const sensitiveDetail = "synthetic private account detail"
	manager := newProtonManager(authTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://mail.proton.me/api/auth/v4/info" ||
			r.Header.Get("x-pm-appversion") != "Other" ||
			r.UserAgent() != "protonmail-free-mcp/0.1.0" {
			t.Fatal("incorrect sign-in endpoint or client identity")
		}
		return &http.Response{
			Status:     "400 Bad Request",
			StatusCode: http.StatusBadRequest,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"Code":2064,"Error":"` + sensitiveDetail + `"}`)),
		}, nil
	}))
	defer manager.Close()
	_, err := manager.AuthInfo(context.Background(), proton.AuthInfoReq{})
	if err == nil {
		t.Fatal("expected simulated Proton rejection")
	}
	got := protonSignInError(err).Error()
	if strings.Contains(got, sensitiveDetail) || !strings.Contains(got, "client identifier (code 2064)") {
		t.Fatalf("incorrect sanitized error: %q", got)
	}
}

type stubMailbox struct {
	filter    proton.MessageFilter
	readLabel string
}

func (s *stubMailbox) GetMessageMetadataPage(_ context.Context, _, _ int, filter proton.MessageFilter) ([]proton.MessageMetadata, error) {
	s.filter = filter
	return []proton.MessageMetadata{
		{ID: "allowed", LabelIDs: []string{proton.InboxLabel}},
		{ID: "archived", LabelIDs: []string{proton.ArchiveLabel}},
	}, nil
}

func (s *stubMailbox) GetMessage(_ context.Context, id string) (proton.Message, error) {
	return proton.Message{
		MessageMetadata: proton.MessageMetadata{ID: id, LabelIDs: []string{s.readLabel}},
		MIMEType:        "text/plain",
	}, nil
}

func TestMailboxScope(t *testing.T) {
	box := &stubMailbox{readLabel: proton.ArchiveLabel}
	decrypts := 0
	tools := &mailTools{
		mailbox: box, label: proton.InboxLabel, seen: make(map[string]struct{}),
		decrypt: func(proton.Message) ([]byte, error) {
			decrypts++
			return []byte("fixture"), nil
		},
	}
	ctx := context.Background()
	var request mcp.CallToolRequest
	request.Params.Arguments = map[string]any{"message_id": "allowed"}
	if result, _ := tools.read(ctx, request); !result.IsError {
		t.Fatal("accepted an ID outside this connection's results")
	}
	if result, _ := tools.find(ctx, 0, "example"); result.IsError ||
		box.filter.LabelID != proton.InboxLabel || box.filter.Subject != "example" {
		t.Fatal("search did not use the pinned inbox scope")
	}
	if _, found := tools.seen["archived"]; found {
		t.Fatal("granted access to an out-of-scope result")
	}
	if result, _ := tools.read(ctx, request); !result.IsError || decrypts != 0 {
		t.Fatal("decrypted a message moved out of scope before read")
	}
	box.readLabel = proton.InboxLabel
	if result, _ := tools.read(ctx, request); result.IsError || decrypts != 1 {
		t.Fatal("inbox read failed")
	}
}

func TestTOTPAndBodyLimits(t *testing.T) {
	if !isTOTP([]byte("012345")) || isTOTP([]byte("ABCDEFG")) || isTOTP([]byte("01234a")) {
		t.Fatal("expected a six-digit code only")
	}
	rendered := plainBody([]byte(`<p>visible</p><p hidden>hidden</p><script>script</script><img src="https://example.com/a">`), "text/html; charset=utf-8")
	if rendered != "visible" {
		t.Fatalf("unexpected HTML output: %q", rendered)
	}
	if len(plainBody([]byte(strings.Repeat("x", maxBody+50)), "text/plain")) != maxBody {
		t.Fatal("plain text output exceeded the limit")
	}
	if strings.Contains(plainBody([]byte("encoded attachment"), "multipart/mixed"), "encoded attachment") {
		t.Fatal("multipart data left the connector")
	}
}

func TestDecryptWithSyntheticKey(t *testing.T) {
	key, err := crypto.GenerateKey("Fixture", "fixture@example.com", "x25519", 0)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.NewKeyRing(key)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.ClearPrivateParams()
	s := &session{keys: map[string]*crypto.KeyRing{"address": keys}}
	for _, fixture := range []struct {
		plaintext string
		oversized bool
	}{
		{"synthetic mail", false},
		{strings.Repeat("x", maxPlaintext+1), true},
	} {
		envelope, err := keys.Encrypt(crypto.NewPlainMessageFromString(fixture.plaintext), nil)
		if err != nil {
			t.Fatal(err)
		}
		armored, err := envelope.GetArmored()
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.decrypt(proton.Message{
			MessageMetadata: proton.MessageMetadata{AddressID: "address"},
			Body:            armored,
		})
		if fixture.oversized {
			if err == nil || got != nil {
				t.Fatal("oversized plaintext escaped the decryption limit")
			}
		} else if err != nil || string(got) != fixture.plaintext {
			t.Fatalf("decrypting synthetic mail failed: %v", err)
		}
	}
}

func TestMCPToolDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, local := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	go serveConnection(ctx, newMCP(&mailTools{}), local)
	responses := bufio.NewReader(client)
	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}
	for _, req := range requests {
		if _, err := client.Write([]byte(req + "\n")); err != nil {
			t.Fatal(err)
		}
		line, err := responses.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			ID     int `json:"id"`
			Error  any `json:"error"`
			Result struct {
				Tools []mcp.Tool `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(line, &payload); err != nil || payload.Error != nil {
			t.Fatal("MCP message failed")
		}
		if payload.ID == 2 {
			got := make(map[string]bool)
			for _, tool := range payload.Result.Tools {
				got[tool.Name] = tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint
			}
			if !reflect.DeepEqual(got, map[string]bool{"list_messages": true, "search_messages": true, "read_message": true}) {
				t.Fatalf("unexpected tools: %v", got)
			}
		}
	}
}
