// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import "errors"

// ErrVirtualTPMUnsupported identifies tasks which do not use the local vTPM service.
var ErrVirtualTPMUnsupported = errors.New("virtual TPM is not supported by this task")
