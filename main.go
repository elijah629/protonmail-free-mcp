// Proton Mail MCP runs locally and keeps Proton credentials in memory for one session.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	proton "github.com/ProtonMail/go-proton-api"
	"github.com/mark3labs/mcp-go/server"
	"golang.org/x/sys/unix"
)

const maxRequest = 64 << 10

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: protonmail-free-mcp start|serve [-folder inbox|all] [-session DURATION] | connect SOCKET")
	}
	switch args[0] {
	case "serve", "start", "_background":
		flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
		folder := flags.String("folder", "inbox", "mail visible to the MCP client (inbox or all)")
		defaultLifetime := time.Hour
		if args[0] != "serve" {
			defaultLifetime = 0
		}
		lifetime := flags.Duration("session", defaultLifetime, "time before the local session closes (0 disables the timeout)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		label := proton.InboxLabel
		switch *folder {
		case "inbox":
		case "all":
			label = proton.AllMailLabel
		default:
			return errors.New("folder must be inbox or all")
		}
		if flags.NArg() != 0 || (*lifetime != 0 && (*lifetime < time.Minute || *lifetime > 8*time.Hour)) {
			return errors.New("set -session to 0 or a duration between 1m and 8h")
		}
		switch args[0] {
		case "_background":
			return backgroundWorker(ctx, label, *lifetime)
		case "start":
			executable, err := os.Executable()
			if err != nil {
				return errors.New("could not locate the connector executable")
			}
			return start(ctx, exec.Command(executable, append([]string{"_background"}, args[1:]...)...))
		default:
			tty, err := openTerminal()
			if err != nil {
				return err
			}
			defer tty.Close()
			return serve(ctx, label, *lifetime, tty, func(path string) error {
				if *lifetime == 0 {
					fmt.Printf("Ready until stopped. MCP socket: %s\n", path)
				} else {
					fmt.Printf("Ready for %s. MCP socket: %s\n", *lifetime, path)
				}
				return nil
			})
		}
	case "connect":
		if len(args) != 2 {
			return errors.New("usage: protonmail-free-mcp connect SOCKET")
		}
		return relay(ctx, args[1])
	default:
		return errors.New("unknown command; use start, serve, or connect")
	}
}

func sessionContext(ctx context.Context, lifetime time.Duration) (context.Context, context.CancelFunc) {
	if lifetime == 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, lifetime)
}

func serve(ctx context.Context, label string, lifetime time.Duration, tty *os.File, ready func(string) error) error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return errors.New("could not disable core dumps")
	}
	session, err := signIn(ctx, tty)
	tty.Close()
	if err != nil {
		return err
	}
	defer session.close()
	ctx, cancel := sessionContext(ctx, lifetime)
	defer cancel()

	directory, err := os.MkdirTemp("/tmp", "pm-mcp-")
	if err != nil {
		return errors.New("could not create a private socket directory")
	}
	defer os.RemoveAll(directory)
	path := filepath.Join(directory, "mail.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return errors.New("could not open the local MCP socket")
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		return errors.New("could not set local socket permissions")
	}
	stopAccept := context.AfterFunc(ctx, func() { listener.Close() })
	defer stopAccept()
	if err := ready(path); err != nil {
		return errors.New("could not confirm connector startup")
	}

	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("local MCP socket stopped accepting requests")
		}
		app := newMCP(&mailTools{
			mailbox: session.client, decrypt: session.decrypt, label: label, seen: make(map[string]struct{}),
		})
		serveConnection(ctx, app, conn)
	}
}

// Process one request at a time with the MCP SDK. This connector does not use
// server-initiated requests or require concurrent handling on the socket.
func serveConnection(ctx context.Context, app *server.MCPServer, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	read := bufio.NewScanner(conn)
	read.Buffer(make([]byte, 4096), maxRequest)
	write := json.NewEncoder(conn)
	for read.Scan() && ctx.Err() == nil {
		response := app.HandleMessage(ctx, read.Bytes())
		if response != nil {
			if err := conn.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
				return
			}
			if err := write.Encode(response); err != nil {
				return
			}
		}
	}
}

func relay(ctx context.Context, path string) error {
	directory, err := os.Lstat(filepath.Dir(path))
	if err != nil || !directory.IsDir() || directory.Mode().Perm() != 0700 ||
		directory.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("MCP socket must be in the connector's private directory")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("the private MCP socket is unavailable; start serve first")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return errors.New("could not connect to the local MCP socket")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	go func() {
		if _, err := io.Copy(conn, os.Stdin); err != nil {
			conn.Close()
			return
		}
		conn.(*net.UnixConn).CloseWrite()
	}()
	if _, err := io.Copy(os.Stdout, conn); err != nil && ctx.Err() == nil {
		return errors.New("the MCP relay stopped")
	}
	return nil
}
