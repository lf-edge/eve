// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"

	"github.com/Masterminds/semver"
)

// kubevirtUpgradeStep is one minor version upgrade of KubeVirt.
type kubevirtUpgradeStep struct {
	from, to string
}

// validatedKubevirtSteps lists the minor version upgrades this build may
// take. KubeVirt supports and tests a minor upgrade only from the latest
// patch of the previous minor version, which a device cannot know. So
// each pair needs its own validation, recorded in the commit that adds it.
// Source and destination are exact versions, never ranges.
var validatedKubevirtSteps = []kubevirtUpgradeStep{
	{from: "v1.7.3", to: "v1.8.4"},
}

// kubevirtUpgradeAllowed decides whether KubeVirt may be upgraded from
// sourceVer to destVer: a patch upgrade within the same minor version, or
// an exact pair from steps.
func kubevirtUpgradeAllowed(sourceVer, destVer string, steps []kubevirtUpgradeStep) error {
	src, err := semver.NewVersion(sourceVer)
	if err != nil {
		return fmt.Errorf("installed version %q: %w", sourceVer, err)
	}
	dst, err := semver.NewVersion(destVer)
	if err != nil {
		return fmt.Errorf("target version %q: %w", destVer, err)
	}
	if dst.LessThan(src) {
		return fmt.Errorf("downgrade %s -> %s is not supported", sourceVer, destVer)
	}
	if src.Major() == dst.Major() && src.Minor() == dst.Minor() {
		return nil
	}
	for _, step := range steps {
		if step.from == sourceVer && step.to == destVer {
			return nil
		}
	}
	return fmt.Errorf("no supported upgrade path %s -> %s: KubeVirt "+
		"upgrades across minor versions only for a validated pair",
		sourceVer, destVer)
}
