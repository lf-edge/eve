// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package kubeapi

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serveKubeInit listens on a temp socket, points kubeInitSocket at it and
// passes each accepted connection to handle.
func serveKubeInit(t *testing.T, handle func(net.Conn)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	saved := kubeInitSocket
	kubeInitSocket = path
	t.Cleanup(func() { kubeInitSocket = saved; l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
}

func TestPrepareKubeForRebootOK(t *testing.T) {
	got := make(chan string, 1)
	serveKubeInit(t, func(c net.Conn) {
		line, _ := bufio.NewReader(c).ReadString('\n')
		got <- line
		c.Write([]byte("OK: copied 12 blobs, 40 layers, 1934000000 bytes\n"))
	})
	reply, err := PrepareKubeForReboot(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := "OK: copied 12 blobs, 40 layers, 1934000000 bytes"; reply != want {
		t.Errorf("reply %q, want %q", reply, want)
	}
	if line := <-got; line != "prepare-reboot\n" {
		t.Errorf("request %q, want %q", line, "prepare-reboot\n")
	}
}

func TestPrepareKubeForRebootError(t *testing.T) {
	serveKubeInit(t, func(c net.Conn) {
		c.Write([]byte("ERR: not enough space\n"))
	})
	_, err := PrepareKubeForReboot(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not enough space") {
		t.Fatalf("error %v, want one containing the reply", err)
	}
}

func TestPrepareKubeForRebootNoSocket(t *testing.T) {
	saved := kubeInitSocket
	kubeInitSocket = filepath.Join(t.TempDir(), "absent.sock")
	t.Cleanup(func() { kubeInitSocket = saved })
	if _, err := PrepareKubeForReboot(context.Background()); err == nil {
		t.Fatal("expected an error without a listener")
	}
}

func TestPrepareKubeForRebootTimeout(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	serveKubeInit(t, func(c net.Conn) { <-release })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := PrepareKubeForReboot(ctx)
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v, want under 1s", d)
	}
}
