// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetpm

import (
	"errors"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

type closeCounter struct {
	io.ReadWriter
	closed *int
}

func (c closeCounter) Close() error {
	*c.closed++
	return nil
}

func TestOpenTPM(t *testing.T) {
	transient := errors.New("transient")
	for _, tc := range []struct {
		name       string
		openErr    error
		failures   int // GetManufacturer failures before it succeeds
		wantErr    error
		wantOpens  int
		wantClosed int
	}{
		{name: "first try", wantOpens: 1},
		{name: "recovers", failures: 2, wantOpens: 3, wantClosed: 2},
		{name: "keeps failing", failures: tpmOpenAttempts, wantErr: transient,
			wantOpens: tpmOpenAttempts, wantClosed: tpmOpenAttempts},
		{name: "no device", openErr: os.ErrNotExist, wantErr: os.ErrNotExist, wantOpens: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			savedOpen, savedGet, savedDelay := tpmOpenDevice, tpmGetManufacturer, tpmOpenRetryDelay
			t.Cleanup(func() {
				tpmOpenDevice, tpmGetManufacturer, tpmOpenRetryDelay = savedOpen, savedGet, savedDelay
			})
			opens, closed, calls := 0, 0, 0
			tpmOpenRetryDelay = 0
			tpmOpenDevice = func(string) (io.ReadWriteCloser, error) {
				opens++
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return closeCounter{closed: &closed}, nil
			}
			tpmGetManufacturer = func(io.ReadWriter) ([]byte, error) {
				calls++
				if calls <= tc.failures {
					return nil, transient
				}
				return []byte("TEST"), nil
			}

			rw, err := OpenTPM("/dev/tpmtest")

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.wantErr == nil, rw != nil)
			assert.Equal(t, tc.wantOpens, opens)
			assert.Equal(t, tc.wantClosed, closed)
		})
	}
}
