package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestBackgroundStartup(t *testing.T) {
	directory, err := os.MkdirTemp("/tmp", "pm-bg-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	want := filepath.Join(directory, "mail.sock")

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestBackgroundFixtureProcess$")
	command.Env = append(os.Environ(), "PROTON_MCP_TEST_SOCKET="+want)
	command.Stdout = os.Stderr
	command.Stderr = os.Stderr
	tty, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socket, pid, err := spawnBackground(ctx, command, tty)
	if err != nil {
		t.Fatal(err)
	}
	if socket != want || pid <= 0 {
		t.Fatalf("unexpected socket or PID reported: %q, %d", socket, pid)
	}
	// The context used to wait for sign-in should only control startup.
	cancel()
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var fixture struct{ Ready bool }
	if err := json.NewDecoder(conn).Decode(&fixture); err != nil || !fixture.Ready {
		t.Fatalf("background process did not serve the fixture: %v", err)
	}
}

func TestBackgroundFixtureProcess(t *testing.T) {
	path, enabled := os.LookupEnv("PROTON_MCP_TEST_SOCKET")
	if !enabled {
		return
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(4 * time.Second))
	pipe := os.NewFile(4, "startup pipe")
	if err := json.NewEncoder(pipe).Encode(startupMessage{Socket: path}); err != nil {
		t.Fatal(err)
	}
	pipe.Close()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(map[string]bool{"Ready": true}); err != nil {
		t.Fatal(err)
	}
}
