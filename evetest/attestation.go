// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetest

import (
	"context"
	"fmt"
	"time"

	"github.com/lf-edge/eve/evetest/controller"
)

// adamAttestationOptionsTimeout bounds one attestation admin request to Adam.
const adamAttestationOptionsTimeout = 20 * time.Second

// PCRTemplate is a set of PCR values the controller accepts in an attestation
// quote from devices running a given EVE version. See EnforceControllerAttestation.
type PCRTemplate = controller.PCRTemplate

// PCRValue is one PCR in a PCRTemplate. Value is the hex-encoded PCR digest,
// or "*" to accept any value.
type PCRValue = controller.PCRValue

// EnforceControllerAttestation makes the controller accept a device's
// attestation quote only if one of the given templates names the EVE version
// the device runs and every PCR it lists matches the quote. A refused quote is
// answered with QUOTE_FAILED and no storage keys, so a device whose local TPM
// unseal fails cannot get its vault key from the controller.
//
// The setting is global: it applies to every device and persists until
// DisableControllerAttestationEnforcement, which a test enabling it must defer.
func EnforceControllerAttestation(templates ...*PCRTemplate) {
	th := getTestHarness()
	ctx, cancel := context.WithTimeout(th.ctx, adamAttestationOptionsTimeout)
	defer cancel()
	err := th.adamClient.SetAttestationOptions(ctx, controller.AttestationOptions{
		EnforceTemplateAttestation: true,
		PCRTemplates:               templates,
	})
	if err != nil {
		th.t.Fatalf("Failed to enforce controller attestation: %v", err)
	}
	th.log.Infof("Controller now enforces attestation against %d PCR template(s)",
		len(templates))
}

// DisableControllerAttestationEnforcement restores the default where the
// controller accepts every well-formed attestation quote, and drops all PCR
// templates.
func DisableControllerAttestationEnforcement() {
	th := getTestHarness()
	ctx, cancel := context.WithTimeout(th.ctx, adamAttestationOptionsTimeout)
	defer cancel()
	err := th.adamClient.SetAttestationOptions(ctx, controller.AttestationOptions{})
	if err != nil {
		th.t.Fatalf("Failed to disable controller attestation enforcement: %v", err)
	}
	th.log.Infof("Controller no longer enforces attestation")
}

// GetAttestedPCRs returns the EVE version, firmware version and PCR values from
// the most recent attestation quote the controller received from the device,
// or nil if there is none. Every PCR the device quotes is included.
//
// Adam releases before 0.0.89 keep the PCRs only of a quote they refuse:
// marking the device attested after accepting a quote overwrites them, so this
// returns nil after a successful attestation. Fixed by lf-edge/adam#166.
//
// It returns an error rather than failing the test, e.g. for a device that is
// not onboarded, so that a test can expect the failure.
func (d *EdgeDevice) GetAttestedPCRs() (*PCRTemplate, error) {
	devUUID, onboarded := d.th.deviceUUID(d.devName)
	if !onboarded {
		return nil, fmt.Errorf("device %q is not onboarded", d.devName)
	}
	ctx, cancel := context.WithTimeout(d.th.ctx, adamAttestationOptionsTimeout)
	defer cancel()
	template, err := d.th.adamClient.GetReceivedPCRTemplate(ctx, devUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to get the attested PCRs of device %q: %w",
			d.devName, err)
	}
	return template, nil
}
