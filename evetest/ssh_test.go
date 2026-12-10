// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

// startSSHServer serves SSH on a local port. Each "exec" request is accepted
// and its stdin read; the command then ends with exit status 0, or, with
// hang, never ends, like a command stuck in uninterruptible sleep.
func startSSHServer(t *testing.T, hang bool) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveSSHConn(conn, config, hang)
		}
	}()
	return listener.Addr().String()
}

func serveSSHConn(conn net.Conn, config *ssh.ServerConfig, hang bool) {
	_, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "")
			continue
		}
		channel, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func() {
			for req := range requests {
				_ = req.Reply(req.Type == "exec", nil)
				if req.Type != "exec" {
					continue
				}
				_, _ = io.Copy(io.Discard, channel)
				if hang {
					continue
				}
				_, _ = channel.SendRequest("exit-status", false,
					ssh.Marshal(struct{ Status uint32 }{0}))
				_ = channel.Close()
			}
		}()
	}
}

// TestRunScriptOverSSHTimeout checks that the context bounds the call even
// when the remote command never ends, rather than waiting for it.
func TestRunScriptOverSSHTimeout(t *testing.T) {
	addr := startSSHServer(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	var stdout, stderr bytes.Buffer
	err := (&TestHarness{}).runScriptOverSSH(ctx, addr,
		UsernamePasswordAuth{Username: "root", Password: "x"}, "sync", &stdout, &stderr, 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runScriptOverSSH = %v, want a context deadline error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("runScriptOverSSH returned after %v, want about the 300 ms deadline", elapsed)
	}
}

// TestRunScriptOverSSHHandshakeTimeout checks that the context bounds the
// SSH handshake with a server that accepts the TCP connection but never
// responds, like a local tunnel port to an unresponsive device.
func TestRunScriptOverSSHHandshakeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = listener.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				<-done
				_ = conn.Close()
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	var stdout, stderr bytes.Buffer
	err = (&TestHarness{}).runScriptOverSSH(ctx, listener.Addr().String(),
		UsernamePasswordAuth{Username: "root", Password: "x"}, "true", &stdout, &stderr, 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runScriptOverSSH = %v, want a context deadline error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("runScriptOverSSH returned after %v, want about the 300 ms deadline", elapsed)
	}
}

// TestRunScriptOverSSHStdoutWatchdog checks that a command killed for stdout
// inactivity is reported as such.
func TestRunScriptOverSSHStdoutWatchdog(t *testing.T) {
	addr := startSSHServer(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	var stdout, stderr bytes.Buffer
	th := &TestHarness{log: logrus.New()}
	err := th.runScriptOverSSH(ctx, addr,
		UsernamePasswordAuth{Username: "root", Password: "x"}, "sync", &stdout, &stderr,
		300*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "no stdout for") {
		t.Fatalf("runScriptOverSSH = %v, want a stdout inactivity error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("runScriptOverSSH returned after %v, want about the 300 ms watchdog", elapsed)
	}
}

// TestRunScriptOverSSHSuccess checks that a command that ends is unaffected.
func TestRunScriptOverSSHSuccess(t *testing.T) {
	addr := startSSHServer(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	err := (&TestHarness{}).runScriptOverSSH(ctx, addr,
		UsernamePasswordAuth{Username: "root", Password: "x"}, "true", &stdout, &stderr, 0)
	if err != nil {
		t.Fatalf("runScriptOverSSH = %v, want nil", err)
	}
}

// TestRunScriptOverSSHDialError checks that only a failure to connect is
// reported as a dial error, so that a failure after the connection was made,
// which may be the server dropping it, is not mistaken for a stale address.
func TestRunScriptOverSSHDialError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := listener.Addr().String()
	_ = listener.Close()

	resetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resetListener.Close() })
	go func() {
		for {
			conn, err := resetListener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	auth := UsernamePasswordAuth{Username: "root", Password: "x"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer

	err = (&TestHarness{}).runScriptOverSSH(ctx, closedAddr, auth, "true",
		&stdout, &stderr, 0)
	if !isSSHDialError(err) {
		t.Errorf("connect to a closed port = %v, want an SSH dial error", err)
	}

	err = (&TestHarness{}).runScriptOverSSH(ctx, resetListener.Addr().String(),
		auth, "true", &stdout, &stderr, 0)
	if err == nil || isSSHDialError(err) {
		t.Errorf("connection closed during the handshake = %v, "+
			"want a non-dial error", err)
	}
}

func TestCallWithHost(t *testing.T) {
	dialErr := &sshDialError{addr: "a", err: errors.New("refused")}
	otherErr := errors.New("exit status 1")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name       string
		ctx        context.Context
		remembered bool
		fnErrors   map[string]error // by host
		retryable  func(error) bool
		probeErr   error
		wantErr    error
		wantProbes int
		wantHosts  []string
	}{
		{
			name:       "nothing remembered probes once",
			ctx:        context.Background(),
			retryable:  isSSHDialError,
			wantProbes: 1,
			wantHosts:  []string{"probed"},
		},
		{
			name:       "remembered host is used without probing",
			ctx:        context.Background(),
			remembered: true,
			retryable:  isSSHDialError,
			wantHosts:  []string{"remembered"},
		},
		{
			name:       "dial failure on remembered host probes and retries",
			ctx:        context.Background(),
			remembered: true,
			fnErrors:   map[string]error{"remembered": dialErr},
			retryable:  isSSHDialError,
			wantProbes: 1,
			wantHosts:  []string{"remembered", "probed"},
		},
		{
			name:       "other failure on remembered host is returned as is",
			ctx:        context.Background(),
			remembered: true,
			fnErrors:   map[string]error{"remembered": otherErr},
			retryable:  isSSHDialError,
			wantErr:    otherErr,
			wantHosts:  []string{"remembered"},
		},
		{
			name:       "failure the caller deems retryable is retried",
			ctx:        context.Background(),
			remembered: true,
			fnErrors:   map[string]error{"remembered": otherErr},
			retryable:  func(error) bool { return true },
			wantProbes: 1,
			wantHosts:  []string{"remembered", "probed"},
		},
		{
			name:       "no retry once the context is done",
			ctx:        canceled,
			remembered: true,
			fnErrors:   map[string]error{"remembered": dialErr},
			retryable:  isSSHDialError,
			wantErr:    dialErr,
			wantHosts:  []string{"remembered"},
		},
		{
			name:       "failure on a freshly probed host is returned",
			ctx:        context.Background(),
			remembered: true,
			fnErrors:   map[string]error{"remembered": dialErr, "probed": dialErr},
			retryable:  isSSHDialError,
			wantErr:    dialErr,
			wantProbes: 1,
			wantHosts:  []string{"remembered", "probed"},
		},
		{
			name:       "probe failure is returned",
			ctx:        context.Background(),
			remembered: true,
			fnErrors:   map[string]error{"remembered": dialErr},
			retryable:  isSSHDialError,
			probeErr:   errors.New("no reachable endpoint"),
			wantErr:    errors.New("no reachable endpoint"),
			wantProbes: 1,
			wantHosts:  []string{"remembered"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var probes int
			var hosts []string
			probe := func() (string, error) {
				probes++
				if tt.probeErr != nil {
					return "", tt.probeErr
				}
				return "probed", nil
			}
			fn := func(host string) error {
				hosts = append(hosts, host)
				return tt.fnErrors[host]
			}

			err := callWithHost(tt.ctx, "remembered", tt.remembered, probe,
				tt.retryable, fn)

			if (err == nil) != (tt.wantErr == nil) ||
				(err != nil && err.Error() != tt.wantErr.Error()) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
			if probes != tt.wantProbes {
				t.Errorf("probes = %d, want %d", probes, tt.wantProbes)
			}
			if strings.Join(hosts, ",") != strings.Join(tt.wantHosts, ",") {
				t.Errorf("hosts tried = %v, want %v", hosts, tt.wantHosts)
			}
		})
	}
}

// TestIsSCPConnectionError checks that only a failure to reach the server is
// reported as a connection error: exit status 255 with a connect-level message.
func TestIsSCPConnectionError(t *testing.T) {
	run := func(code string) error {
		return exec.Command("sh", "-c", "exit "+code).Run()
	}
	if !isSCPConnectionError(fmt.Errorf("%w: ssh: connect to host 10.1.0.2 port 22: No route to host", run("255"))) {
		t.Error("exit status 255 with a connect error is not reported as a connection error")
	}
	if isSCPConnectionError(fmt.Errorf("%w: Connection closed by 10.1.0.2 port 22", run("255"))) {
		t.Error("exit status 255 after connecting is reported as a connection error")
	}
	if isSCPConnectionError(fmt.Errorf("%w: No such file", run("1"))) {
		t.Error("exit status 1 is reported as a connection error")
	}
	if isSCPConnectionError(errors.New("exit status 255: Connection refused")) {
		t.Error("a plain error is reported as a connection error")
	}
}
