// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestAllowLocalAccess: /config/local_access_disabled keeps USB, VGA and
// console access off whatever the configuration asks for; without the flag the
// configuration decides.
func TestAllowLocalAccess(t *testing.T) {
	saved := localAccessDisabled
	t.Cleanup(func() { localAccessDisabled = saved })

	for _, tc := range []struct {
		name       string
		flag       bool
		configured bool
		want       bool
	}{
		{"flag absent, access configured", false, true, true},
		{"flag absent, access not configured", false, false, false},
		{"flag present, access configured", true, true, false},
		{"flag present, access not configured", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localAccessDisabled = func() bool { return tc.flag }
			assert.Equal(t, tc.want, allowLocalAccess(tc.configured))
		})
	}
}
