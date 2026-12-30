// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetpm

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
	"github.com/sirupsen/logrus"
)

// tpmOpenAttempts and tpmOpenRetryDelay bound the retries of OpenTPM
const tpmOpenAttempts = 4

var tpmOpenRetryDelay = time.Second

// tpmOpenDevice and tpmGetManufacturer are replaced by tests
var (
	tpmOpenDevice      = tpmutil.OpenTPM
	tpmGetManufacturer = tpm2.GetManufacturer
)

// OpenTPM opens the TPM at path and checks that it answers a TPM 2.0 command.
// A TPM can fail either step for a short while, so both are retried, and each
// failure is logged with its cause. A missing device is returned at once.
// Use it in place of tpm2.OpenTPM, which drops the cause and does not retry.
func OpenTPM(path string) (io.ReadWriteCloser, error) {
	for attempt := 1; ; attempt++ {
		rw, err := openTPMOnce(path)
		if err == nil {
			if attempt > 1 {
				probeLogf(nil, logrus.WarnLevel, "OpenTPM %s: succeeded at attempt %d/%d",
					path, attempt, tpmOpenAttempts)
			}
			return rw, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		probeLogf(nil, logrus.ErrorLevel, "OpenTPM %s (attempt %d/%d): %v",
			path, attempt, tpmOpenAttempts, err)
		if attempt == tpmOpenAttempts {
			return nil, err
		}
		time.Sleep(tpmOpenRetryDelay)
	}
}

func openTPMOnce(path string) (io.ReadWriteCloser, error) {
	rw, err := tpmOpenDevice(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if _, err := tpmGetManufacturer(rw); err != nil {
		rw.Close()
		return nil, fmt.Errorf("open %s: reading the TPM manufacturer failed (%T): %w",
			path, err, err)
	}
	return rw, nil
}
