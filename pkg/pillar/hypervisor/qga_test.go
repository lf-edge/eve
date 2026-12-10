// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const qgaTestTimeout = 300 * time.Millisecond

// fakeAgent stands in for QEMU's end of the guest agent socket.
type fakeAgent struct {
	// replies maps a command to its reply line. A command that is not
	// listed gets no answer.
	replies map[string]string
	// handle, when set, answers the commands in place of replies.
	handle func(cmd string) (reply string, answered bool)
	// preSync is sent ahead of the reply to guest-sync-delimited.
	preSync string
	// silent makes the agent answer nothing at all, like a guest without
	// an agent.
	silent bool
}

func (a fakeAgent) start(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "qga")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go a.serve(conn)
		}
	}()
	return sock
}

func (a fakeAgent) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var cmd struct {
			Execute   string `json:"execute"`
			Arguments struct {
				ID int64 `json:"id"`
			} `json:"arguments"`
		}
		if json.Unmarshal(bytes.TrimLeft(line, "\xff"), &cmd) != nil || a.silent {
			continue
		}
		if cmd.Execute == "guest-sync-delimited" {
			fmt.Fprintf(conn, "%s\xff{\"return\": %d}\n", a.preSync, cmd.Arguments.ID)
			continue
		}
		reply, ok := a.replies[cmd.Execute]
		if a.handle != nil {
			reply, ok = a.handle(cmd.Execute)
		}
		if ok {
			fmt.Fprintf(conn, "%s\n", reply)
		}
	}
}

func TestQgaWithoutAgent(t *testing.T) {
	sock := fakeAgent{silent: true}.start(t)

	_, err := QgaFsFreeze(sock, qgaTestTimeout)

	if !errors.Is(err, ErrQgaNotResponding) {
		t.Fatalf("expected ErrQgaNotResponding, got %v", err)
	}
}

func TestQgaWithoutSocket(t *testing.T) {
	_, err := QgaFsFreeze(filepath.Join(t.TempDir(), "qga"), qgaTestTimeout)

	if !errors.Is(err, ErrQgaNotResponding) {
		t.Fatalf("expected ErrQgaNotResponding, got %v", err)
	}
}

// A call that timed out leaves its reply behind for the next session.
func TestQgaSkipsOutputOfEarlierSession(t *testing.T) {
	sock := fakeAgent{
		preSync: "{\"return\": 3}\n\xff{\"return\": 1}\n{\"retu",
		replies: map[string]string{"guest-fsfreeze-status": `{"return": "frozen"}`},
	}.start(t)

	status, err := QgaFsFreezeStatus(sock, qgaTestTimeout)

	if err != nil || status != QgaFsFreezeStatusFrozen {
		t.Fatalf("expected %q, got %q, %v", QgaFsFreezeStatusFrozen, status, err)
	}
}

func TestQgaFsFreezeReturnsCount(t *testing.T) {
	sock := fakeAgent{replies: map[string]string{"guest-fsfreeze-freeze": `{"return": 3}`}}.start(t)

	frozen, err := QgaFsFreeze(sock, qgaTestTimeout)

	if err != nil || frozen != 3 {
		t.Fatalf("expected 3 frozen filesystems, got %d, %v", frozen, err)
	}
}

func TestQgaFsThawReturnsCount(t *testing.T) {
	sock := fakeAgent{replies: map[string]string{"guest-fsfreeze-thaw": `{"return": 2}`}}.start(t)

	thawed, err := QgaFsThaw(sock, qgaTestTimeout)

	if err != nil || thawed != 2 {
		t.Fatalf("expected 2 thawed filesystems, got %d, %v", thawed, err)
	}
}

func TestQgaCommandRefusedByAgent(t *testing.T) {
	sock := fakeAgent{replies: map[string]string{
		"guest-fsfreeze-freeze": `{"error": {"class": "GenericError", "desc": "no writable filesystem"}}`,
	}}.start(t)

	_, err := QgaFsFreeze(sock, qgaTestTimeout)

	if err == nil || !strings.Contains(err.Error(), "no writable filesystem") {
		t.Fatalf("expected the agent's error, got %v", err)
	}
	if errors.Is(err, ErrQgaNotResponding) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a refusal must not look like a silent agent: %v", err)
	}
}

// The agent is there but the command does not finish in time: the caller
// must be able to tell this from a guest without an agent, because a freeze
// may still complete later.
func TestQgaCommandTimesOut(t *testing.T) {
	sock := fakeAgent{}.start(t)

	_, err := QgaFsFreeze(sock, qgaTestTimeout)

	if !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ErrQgaNotResponding) {
		t.Fatalf("expected a timeout that is not ErrQgaNotResponding, got %v", err)
	}
}

func TestQgaOversizedReplyIsRefused(t *testing.T) {
	sock := fakeAgent{replies: map[string]string{
		"guest-fsfreeze-status": `{"return": "` + strings.Repeat("x", 2*qgaMaxReplySize),
	}}.start(t)

	_, err := QgaFsFreezeStatus(sock, 10*time.Second)

	if !errors.Is(err, bufio.ErrBufferFull) {
		t.Fatalf("expected bufio.ErrBufferFull, got %v", err)
	}
}

func TestQgaUnexpectedReplyIsAnError(t *testing.T) {
	sock := fakeAgent{replies: map[string]string{"guest-fsfreeze-freeze": `{"return": "three"}`}}.start(t)

	if _, err := QgaFsFreeze(sock, qgaTestTimeout); err == nil {
		t.Fatal("expected an error for a reply that is not a number")
	}
}
