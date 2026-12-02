package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type startupMessage struct {
	Socket string
	Error  string
}

func openTerminal() (*os.File, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("run from an interactive Terminal to sign in")
	}
	return tty, nil
}

func start(ctx context.Context, command *exec.Cmd) error {
	// An open /dev/tty resolves against the calling session on macOS.
	// Pass the actual terminal device already attached to standard input.
	tty := os.Stdin
	flags, err := unix.FcntlInt(tty.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDWR {
		return errors.New("run start directly in an interactive Terminal to sign in")
	}
	state, err := term.GetState(int(tty.Fd()))
	if err != nil {
		return errors.New("could not read the terminal settings")
	}
	defer term.Restore(int(tty.Fd()), state)
	socket, pid, err := spawnBackground(ctx, command, tty)
	if err != nil {
		return err
	}
	fmt.Printf("Running in the background. MCP socket: %s\n", socket)
	fmt.Printf("To stop it, run: kill -TERM %d\n", pid)
	return nil
}

func spawnBackground(ctx context.Context, command *exec.Cmd, tty *os.File) (string, int, error) {
	input, output, err := os.Pipe()
	if err != nil {
		return "", 0, fmt.Errorf("create startup pipe: %w", err)
	}
	defer input.Close()
	defer output.Close()

	// Authenticate through the inherited terminal, then close it. The new
	// session has no controlling terminal and survives the Terminal closing.
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	command.ExtraFiles = []*os.File{tty, output}
	if err := command.Start(); err != nil {
		return "", 0, fmt.Errorf("start background connector: %w", err)
	}
	output.Close()
	pid := command.Process.Pid

	received := make(chan startupMessage, 1)
	go func() {
		var message startupMessage
		if err := json.NewDecoder(io.LimitReader(input, 4096)).Decode(&message); err != nil {
			message = startupMessage{Error: "background connector exited before it was ready"}
		}
		received <- message
	}()

	select {
	case message := <-received:
		if message.Error != "" || message.Socket == "" {
			stopStartup(command)
			if message.Error == "" {
				message.Error = "background connector returned no socket"
			}
			return "", 0, errors.New(message.Error)
		}
		_ = command.Process.Release()
		return message.Socket, pid, nil
	case <-ctx.Done():
		stopStartup(command)
		return "", 0, errors.New("background startup canceled")
	}
}

func stopStartup(command *exec.Cmd) {
	_ = command.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_ = command.Wait()
		close(done)
	}()
	timer := time.NewTimer(6 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		_ = command.Process.Kill()
		<-done
	}
}

func backgroundWorker(ctx context.Context, label string, lifetime time.Duration) error {
	const terminalFD = 3
	const startupFD = 4
	tty := os.NewFile(terminalFD, "login terminal")
	output := os.NewFile(startupFD, "startup pipe")
	defer tty.Close()
	defer output.Close()
	info, err := output.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return errors.New("start the background connector using the start command")
	}
	writer := json.NewEncoder(output)
	if !term.IsTerminal(terminalFD) {
		return writer.Encode(startupMessage{Error: "could not open the inherited login terminal"})
	}
	announced := false
	if err := serve(ctx, label, lifetime, tty, func(path string) error {
		announced = true
		defer output.Close()
		return writer.Encode(startupMessage{Socket: path})
	}); err != nil && !announced {
		return writer.Encode(startupMessage{Error: err.Error()})
	}
	return nil
}
