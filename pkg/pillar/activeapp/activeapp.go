// Copyright (c) 2025-2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package activeapp keeps the record of the app instances that hold the
// resources they run with: one empty file per app, named after its UUID, in
// a directory that survives a reboot (types.LocalActiveAppConfigDir).
// zedmanager writes it; others read it. A change is synced to disk before it
// is reported done, so a power loss does not undo it.
package activeapp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lf-edge/eve/pkg/pillar/base"
)

// CreateLocalAppActiveFile adds the app to the record in dir.
func CreateLocalAppActiveFile(dir, appUUID string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("cannot create %s: %w", dir, err)
	}
	filePath := filepath.Join(dir, appUUID+".json")
	f, err := os.Create(filePath)
	if err != nil {
		return fmt.Errorf("cannot create %s: %w", filePath, err)
	}
	err = f.Sync()
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("cannot write %s: %w", filePath, err)
	}
	return syncDir(dir)
}

// DelLocalAppActiveFile removes the app from the record in dir. An app the
// record does not name is not an error.
func DelLocalAppActiveFile(dir, appUUID string) error {
	filePath := filepath.Join(dir, appUUID+".json")
	if err := os.Remove(filePath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("cannot remove %s: %w", filePath, err)
	}
	return syncDir(dir)
}

// syncDir syncs the directory, which holds the file names.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("cannot sync %s: %w", dir, err)
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("cannot sync %s: %w", dir, err)
	}
	return nil
}

// LoadActiveAppInstanceUUIDs returns the UUIDs of the apps in the record in
// dir. A missing directory is not an error: it is the normal state before any
// app instance has become active, and is reported as an empty list.
func LoadActiveAppInstanceUUIDs(log *base.LogObject, dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var uuids []string
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".json" {
			uuid := strings.TrimSuffix(entry.Name(), ".json")
			log.Functionf("Found active app instance UUID: %s", uuid)
			uuids = append(uuids, uuid)
		}
	}

	return uuids, nil
}
