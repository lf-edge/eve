// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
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
