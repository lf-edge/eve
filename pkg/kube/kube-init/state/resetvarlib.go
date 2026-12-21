// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
)

// varLibResetKeep are the /var/lib entries ResetVarLib leaves in place:
//
//	k3s/              the k3s binary. A version set with k3s.version is
//	                  downloaded, so removing it would strand such a node
//	                  without network.
//	                  The containerd, shim and runc it unpacks under
//	                  rancher/k3s/data go; the install step unpacks
//	                  them again from this binary before containerd
//	                  starts.
//	lost+found        ext4's own directory when /var/lib is a zvol.
//	convert-to-single-node
//	                  removed by the caller once the reset is done, so a
//	                  reset cut short repeats on the next boot.
var varLibResetKeep = []string{
	"k3s",
	"lost+found",
	filepath.Base(string(ConvertToSingleNode)),
}

// ResetVarLib clears /var/lib for the cluster→single conversion, apart
// from the entries in varLibResetKeep.
//
// Everything there belongs to the cluster the node left: the etcd
// datastore, its certs, the component markers and the applied kube
// version. With it gone the node takes the first-boot path, which
// installs this build's components from the images in the kube
// container, the same as a new device.
func ResetVarLib() error {
	return resetVarLibIn("/var/lib")
}

// resetVarLibIn is ResetVarLib with an injectable path.
func resetVarLibIn(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read %s: %w", dir, err)
	}
	var joined error
	removed := 0
	for _, e := range entries {
		if slices.Contains(varLibResetKeep, e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			joined = errors.Join(joined, fmt.Errorf("remove %s: %w", p, err))
			continue
		}
		removed++
	}
	log.Printf("state: reset %s: removed %d entries", dir, removed)
	return joined
}
