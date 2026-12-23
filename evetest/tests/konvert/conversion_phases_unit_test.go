// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package konvert_test

import (
	"testing"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/onsi/gomega"
)

func TestAssertConversionPhases(t *testing.T) {
	online := eveinfo.ZDeviceState_ZDEVICE_STATE_ONLINE
	converting := eveinfo.ZDeviceState_ZDEVICE_STATE_CONVERTING
	obs := func(state eveinfo.ZDeviceState, subs ...eveinfo.BaseOsSubStatus) conversionObservation {
		return conversionObservation{state: state, subs: subs}
	}
	full := []conversionObservation{
		obs(online),
		obs(converting, 8),
		obs(online),
		obs(converting, subStatusConvertInstalling),
		obs(converting, subStatusConvertRebootingToTarget),
		obs(eveinfo.ZDeviceState_ZDEVICE_STATE_BASEOS_UPDATING, eveinfo.BaseOsSubStatus_UPDATE_TESTING),
		obs(online),
	}
	cases := []struct {
		name string
		seen []conversionObservation
		fail bool
	}{
		{"all phases", full, false},
		{"without the resize-boot phase", full[3:], false},
		{"no installing", append(append([]conversionObservation{}, full[:3]...), full[4:]...), true},
		{"no rebooting to target", append(append([]conversionObservation{}, full[:4]...), full[5:]...), true},
		{"wrong order", []conversionObservation{
			obs(converting, subStatusConvertRebootingToTarget),
			obs(converting, subStatusConvertInstalling),
			obs(online),
		}, true},
		{"sub-status outside CONVERTING", []conversionObservation{
			obs(online, subStatusConvertInstalling),
			obs(online, subStatusConvertRebootingToTarget),
			obs(online),
		}, true},
		{"never online again", full[:6], true},
		{"nothing seen", nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			failed := false
			g := gomega.NewGomega(func(string, ...int) { failed = true })
			assertConversionPhases(g, c.seen)
			if failed != c.fail {
				t.Errorf("assertion failed=%v, want %v", failed, c.fail)
			}
		})
	}
}
