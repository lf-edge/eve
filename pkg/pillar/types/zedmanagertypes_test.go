// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"bytes"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/pkg/pillar/base"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// SnapshotType.String

func TestSnapshotTypeString(t *testing.T) {
	cases := []struct {
		st   SnapshotType
		want string
	}{
		{SnapshotTypeUnspecified, "SnapshotTypeUnspecified"},
		{SnapshotTypeAppUpdate, "SnapshotTypeAppUpdate"},
		{SnapshotTypeImmediate, "SnapshotTypeImmediate"},
		{SnapshotType(99), fmt.Sprintf("Unknown SnapshotType %d", 99)},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, tc.st.String())
	}
}

// SnapshotType.ConvertToInfoSnapshotType

func TestSnapshotTypeConvertToInfoSnapshotType(t *testing.T) {
	assert.Equal(t, info.SnapshotType_SNAPSHOT_TYPE_APP_UPDATE,
		SnapshotTypeAppUpdate.ConvertToInfoSnapshotType())
	assert.Equal(t, info.SnapshotType_SNAPSHOT_TYPE_IMMEDIATE,
		SnapshotTypeImmediate.ConvertToInfoSnapshotType())
	assert.Equal(t, info.SnapshotType_SNAPSHOT_TYPE_UNSPECIFIED,
		SnapshotTypeUnspecified.ConvertToInfoSnapshotType())
	// Unknown maps to unspecified
	assert.Equal(t, info.SnapshotType_SNAPSHOT_TYPE_UNSPECIFIED,
		SnapshotType(99).ConvertToInfoSnapshotType())
}

// GetSnapshotDir and related helpers

func TestGetSnapshotDir(t *testing.T) {
	dir := GetSnapshotDir("snap-123")
	assert.Equal(t, filepath.Join(SnapshotsDirname, "snap-123"), dir)
}

func TestGetVolumesSnapshotStatusFile(t *testing.T) {
	f := GetVolumesSnapshotStatusFile("snap-123")
	expected := filepath.Join(SnapshotsDirname, "snap-123", SnapshotVolumesSnapshotStatusFilename)
	assert.Equal(t, expected, f)
}

func TestGetSnapshotInstanceStatusFile(t *testing.T) {
	f := GetSnapshotInstanceStatusFile("snap-456")
	expected := filepath.Join(SnapshotsDirname, "snap-456", SnapshotInstanceStatusFilename)
	assert.Equal(t, expected, f)
}

func TestGetSnapshotAppInstanceConfigFile(t *testing.T) {
	f := GetSnapshotAppInstanceConfigFile("snap-789")
	expected := filepath.Join(SnapshotsDirname, "snap-789", SnapshotAppInstanceConfigFilename)
	assert.Equal(t, expected, f)
}

// RoundupToKB

func TestRoundupToKB(t *testing.T) {
	assert.Equal(t, uint64(0), RoundupToKB(0))
	assert.Equal(t, uint64(1), RoundupToKB(1))
	assert.Equal(t, uint64(1), RoundupToKB(1023))
	assert.Equal(t, uint64(1), RoundupToKB(1024))
	assert.Equal(t, uint64(2), RoundupToKB(1025))
}

// AppInstanceStatus.GetAppInterfaceList

func TestGetAppInterfaceList(t *testing.T) {
	status := AppInstanceStatus{
		AppNetAdapters: []AppNetAdapterStatus{
			{VifInfo: VifInfo{VifUsed: "vif0"}},
			{VifInfo: VifInfo{VifUsed: ""}},
			{VifInfo: VifInfo{VifUsed: "vif2"}},
		},
	}
	list := status.GetAppInterfaceList()
	assert.Equal(t, []string{"vif0", "vif2"}, list)

	// Empty adapters → nil slice
	empty := AppInstanceStatus{}
	assert.Nil(t, empty.GetAppInterfaceList())
}

// AppInstanceConfig / AppInstanceStatus / AppInstanceSummary / AppAndImageToHash Key / LogKey

func TestAppInstanceConfigLogKey(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	cfg := AppInstanceConfig{UUIDandVersion: UUIDandVersion{UUID: id}}
	assert.Equal(t, id.String(), cfg.Key())
	assert.Contains(t, cfg.LogKey(), id.String())
}

func TestAppInstanceStatusLogKey(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	status := AppInstanceStatus{UUIDandVersion: UUIDandVersion{UUID: id}}
	assert.Equal(t, id.String(), status.Key())
	assert.Contains(t, status.LogKey(), id.String())
}

func TestAppInstanceSummaryKey(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	s := AppInstanceSummary{UUIDandVersion: UUIDandVersion{UUID: id}}
	assert.Equal(t, id.String(), s.Key())
}

func TestAppAndImageToHashLogKey(t *testing.T) {
	appID := uuid.Must(uuid.NewV4())
	imgID := uuid.Must(uuid.NewV4())
	aih := AppAndImageToHash{AppUUID: appID, ImageID: imgID}
	key := aih.Key()
	assert.Contains(t, key, appID.String())
	assert.Contains(t, aih.LogKey(), key)

	// With PurgeCounter
	aih.PurgeCounter = 3
	assert.Contains(t, aih.Key(), "3")
}

// AppInstanceConfig / AppInstanceStatus / AppAndImageToHash LogCreate / LogModify / LogDelete

func TestAppInstanceConfigLogCreateModifyDelete(t *testing.T) {
	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetLevel(logrus.TraceLevel)
	log := base.NewSourceLogObject(logger, t.Name(), 0) //nolint:staticcheck
	id := uuid.Must(uuid.NewV4())
	cfg := AppInstanceConfig{UUIDandVersion: UUIDandVersion{UUID: id}}
	cfg.LogCreate(log)
	assert.NotEmpty(t, buf.String())
	cfg.LogModify(log, cfg)
	cfg.LogDelete(log)
}

func TestAppInstanceStatusLogCreateModifyDelete(t *testing.T) {
	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetLevel(logrus.TraceLevel)
	log := base.NewSourceLogObject(logger, t.Name(), 0) //nolint:staticcheck
	id := uuid.Must(uuid.NewV4())
	s := AppInstanceStatus{UUIDandVersion: UUIDandVersion{UUID: id}}
	s.LogCreate(log)
	assert.NotEmpty(t, buf.String())
	s.LogModify(log, s)
	s.LogDelete(log)
}

func TestAppAndImageToHashLogCreateModifyDelete(t *testing.T) {
	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetLevel(logrus.TraceLevel)
	log := base.NewSourceLogObject(logger, t.Name(), 0) //nolint:staticcheck
	appID := uuid.Must(uuid.NewV4())
	imgID := uuid.Must(uuid.NewV4())
	aih := AppAndImageToHash{AppUUID: appID, ImageID: imgID}
	aih.LogCreate(log)
	assert.NotEmpty(t, buf.String())
	aih.LogModify(log, aih)
	aih.LogDelete(log)
}

// A condition each does not visit would never show, nor be truncated.
func TestEachNamesEveryCondition(t *testing.T) {
	var c AppInstanceConditions
	fields := reflect.ValueOf(&c).Elem()
	for i := 0; i < fields.NumField(); i++ {
		fields.Field(i).FieldByName("Error").SetString(fields.Type().Field(i).Name)
	}
	seen := map[string]bool{}
	c.each(func(source string, cond *ErrorDescription) {
		seen[source] = true
		assert.Equal(t, source, cond.Error, "each names %s after another field", source)
	})
	assert.Equal(t, fields.NumField(), len(seen))
	for i := 0; i < fields.NumField(); i++ {
		assert.True(t, seen[fields.Type().Field(i).Name], "each misses %s", fields.Type().Field(i).Name)
	}
}

// A condition set without a severity is an Error, as SetErrorDescription
// makes it.
func TestAConditionWithoutSeverityIsAnError(t *testing.T) {
	var c AppInstanceConditions
	c.Pending = ErrorDescription{Error: "restart", ErrorSeverity: ErrorSeverityWarning}
	c.Network = ErrorDescription{Error: "no IP"}
	active := c.Active()
	assert.Equal(t, "Network", active[0].Source)
	assert.Equal(t, ErrorSeverityError, active[0].ErrorSeverity)
	assert.Equal(t, ErrorSeverityError, c.Severity())
	assert.Equal(t, ErrorSeverityUnspecified, AppInstanceConditions{}.Severity())
}
