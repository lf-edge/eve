// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"time"
)

// Client for the QEMU guest agent (qemu-ga), limited to freezing and thawing
// the guest's filesystems. The agent runs inside the guest and is reached
// through the socket from GetQgaSocket, not through QMP. The protocol is one
// JSON object per line: https://www.qemu.org/docs/master/interop/qemu-ga-ref.html
//
// Everything read from the socket is written by the guest and is not trusted.

const (
	qgaDialTimeout = 3 * time.Second
	// QEMU accepts the connection also when no agent runs in the guest, so
	// an unanswered sync is how a missing agent shows.
	qgaSyncTimeout  = 5 * time.Second
	qgaMaxReplySize = 64 * 1024

	qgaSyncDelimiter = 0xff

	// QgaFsFreezeStatusFrozen and QgaFsFreezeStatusThawed are the values
	// QgaFsFreezeStatus returns.
	QgaFsFreezeStatusFrozen = "frozen"
	QgaFsFreezeStatusThawed = "thawed"
)

// ErrQgaNotResponding means the agent was not reached and got no command:
// the guest runs no agent, or the agent is still busy with an earlier
// command.
var ErrQgaNotResponding = errors.New("qemu guest agent is not responding")

type qgaConn struct {
	conn   net.Conn
	reader *bufio.Reader
}

type qgaCommand struct {
	Execute   string      `json:"execute"`
	Arguments interface{} `json:"arguments,omitempty"`
}

type qgaResponse struct {
	Return json.RawMessage `json:"return"`
	Error  *struct {
		Class string `json:"class"`
		Desc  string `json:"desc"`
	} `json:"error"`
}

// qgaCall runs one command in a session of its own and decodes what it
// returns into result. The timeout covers the whole call. A timeout that is
// not ErrQgaNotResponding is of an agent that got the command: it handles one
// command at a time and may still complete this one later.
func qgaCall(socket, execute string, timeout time.Duration, result interface{}) error {
	deadline := time.Now().Add(timeout)
	conn, err := net.DialTimeout("unix", socket, min(timeout, qgaDialTimeout))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrQgaNotResponding, err)
	}
	defer conn.Close()
	q := &qgaConn{conn: conn, reader: bufio.NewReaderSize(conn, qgaMaxReplySize)}

	err = conn.SetDeadline(time.Now().Add(min(timeout, qgaSyncTimeout)))
	if err == nil {
		err = q.sync()
	}
	if err != nil {
		return fmt.Errorf("%w on %s: %w", ErrQgaNotResponding, socket, err)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	return q.execute(execute, result)
}

// sync makes both sides drop what an earlier session left behind. The agent
// discards its input up to the delimiter and marks its reply with one.
func (q *qgaConn) sync() error {
	id := rand.Int63() //nolint:gosec // only has to differ from the id of an earlier session
	cmd, err := json.Marshal(qgaCommand{Execute: "guest-sync-delimited",
		Arguments: map[string]int64{"id": id}})
	if err != nil {
		return err
	}
	if _, err := q.conn.Write(append([]byte{qgaSyncDelimiter}, append(cmd, '\n')...)); err != nil {
		return err
	}
	for {
		line, err := q.reader.ReadSlice('\n')
		if err != nil {
			return err
		}
		// Replies to earlier sessions come first. Ours follows a delimiter.
		line = line[bytes.LastIndexByte(line, qgaSyncDelimiter)+1:]
		var resp qgaResponse
		var got int64
		if json.Unmarshal(line, &resp) == nil && resp.Error == nil &&
			json.Unmarshal(resp.Return, &got) == nil && got == id {
			return nil
		}
	}
}

func (q *qgaConn) execute(execute string, result interface{}) error {
	cmd, err := json.Marshal(qgaCommand{Execute: execute})
	if err != nil {
		return err
	}
	if _, err := q.conn.Write(append(cmd, '\n')); err != nil {
		return fmt.Errorf("failed to write guest agent command %q: %w", execute, err)
	}
	line, err := q.reader.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("no reply to guest agent command %q: %w", execute, err)
	}
	var resp qgaResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("malformed reply to guest agent command %q: %w", execute, err)
	}
	if resp.Error != nil {
		return fmt.Errorf("guest agent command %q failed: %s (%s)", execute, resp.Error.Desc, resp.Error.Class)
	}
	if err := json.Unmarshal(resp.Return, result); err != nil {
		return fmt.Errorf("unexpected reply to guest agent command %q: %w", execute, err)
	}
	return nil
}

// QgaFsFreezeStatus returns QgaFsFreezeStatusFrozen or QgaFsFreezeStatusThawed.
func QgaFsFreezeStatus(socket string, timeout time.Duration) (string, error) {
	var status string
	err := qgaCall(socket, "guest-fsfreeze-status", timeout, &status)
	return status, err
}

// QgaFsFreeze flushes and freezes all filesystems of the guest and returns
// how many it froze. A frozen guest blocks on every write until QgaFsThaw.
// After a timeout the guest may still become frozen later: thaw and check
// with QgaFsFreezeStatus.
func QgaFsFreeze(socket string, timeout time.Duration) (int, error) {
	var frozen int
	err := qgaCall(socket, "guest-fsfreeze-freeze", timeout, &frozen)
	return frozen, err
}

// QgaFsThaw thaws the filesystems of the guest and returns how many it
// thawed.
func QgaFsThaw(socket string, timeout time.Duration) (int, error) {
	var thawed int
	err := qgaCall(socket, "guest-fsfreeze-thaw", timeout, &thawed)
	return thawed, err
}
