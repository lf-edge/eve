// Copyright (c) 2025 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package diskmetrics

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/containerd/containerd/mount"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
)

func TestWalkHeartbeat(t *testing.T) {
	beats := 0
	hb := newWalkHeartbeat(func() { beats++ })

	hb.beat()
	hb.beat()
	if beats != 1 {
		t.Fatalf("beats = %d, want 1: beat() within walkTickInterval must be dropped", beats)
	}

	hb.next = time.Now().Add(-time.Second)
	hb.beat()
	if beats != 2 {
		t.Fatalf("beats = %d, want 2: beat() after walkTickInterval must report", beats)
	}

	// A walk with no callback carries a nil heartbeat.
	newWalkHeartbeat(nil).beat()
}

func TestSizeFromDirReportsProgress(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), t.Name(), 0) //nolint:staticcheck
	tmpdir := t.TempDir()

	const (
		dirs          = 3
		filesPerDir   = 25
		bytesPerFile  = 100
		expectedTotal = dirs * filesPerDir * bytesPerFile
	)
	for d := 0; d < dirs; d++ {
		subdir := fmt.Sprintf("%s/sub%d", tmpdir, d)
		if err := os.Mkdir(subdir, 0755); err != nil {
			t.Fatalf("os.Mkdir failed: %v", err)
		}
		for f := 0; f < filesPerDir; f++ {
			name := fmt.Sprintf("%s/file%d", subdir, f)
			if err := os.WriteFile(name, make([]byte, bytesPerFile), 0644); err != nil {
				t.Fatalf("os.WriteFile failed: %v", err)
			}
		}
	}

	beats := 0
	size, err := SizeFromDir(log, tmpdir, func() { beats++ })
	if err != nil {
		t.Fatalf("SizeFromDir failed: %v", err)
	}
	if size != expectedTotal {
		t.Fatalf("SizeFromDir = %d, want %d", size, expectedTotal)
	}
	if beats == 0 {
		t.Fatalf("SizeFromDir never reported progress")
	}

	size, err = SizeFromDir(log, tmpdir, nil)
	if err != nil {
		t.Fatalf("SizeFromDir with no callback failed: %v", err)
	}
	if size != expectedTotal {
		t.Fatalf("SizeFromDir with no callback = %d, want %d", size, expectedTotal)
	}
}

func TestIsWholeFilesystem(t *testing.T) {
	tests := []struct {
		name string
		dir  string
		mi   mount.Info
		want bool
	}{
		{
			name: "ext4 filesystem mounted at dir",
			dir:  "/persist/vault",
			mi:   mount.Info{Mountpoint: "/persist/vault", Root: "/", FSType: "ext4"},
			want: true,
		},
		{
			name: "zfs dataset mounted at dir",
			dir:  "/persist/reserved",
			mi:   mount.Info{Mountpoint: "/persist/reserved", Root: "/", FSType: "zfs"},
			want: true,
		},
		{
			name: "dir is a plain subdirectory of a mountpoint",
			dir:  "/persist/vault/volumes",
			mi:   mount.Info{Mountpoint: "/persist", Root: "/", FSType: "zfs"},
			want: false,
		},
		{
			name: "bind mount of a subtree",
			dir:  "/persist/kubelog",
			mi:   mount.Info{Mountpoint: "/persist/kubelog", Root: "/log", FSType: "ext4"},
			want: false,
		},
		{
			name: "mountpoint is a prefix of dir",
			dir:  "/persist/vault2",
			mi:   mount.Info{Mountpoint: "/persist/vault", Root: "/", FSType: "ext4"},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isWholeFilesystem(tc.mi, tc.dir); got != tc.want {
				t.Fatalf("isWholeFilesystem(%+v, %s) = %v, want %v",
					tc.mi, tc.dir, got, tc.want)
			}
		})
	}
}

func TestStatAllocatedBytes(t *testing.T) {
	// Generate a tmpfile path
	tmpdir, err := os.MkdirTemp("", "teststatallocatedbytes")
	if err != nil {
		t.Fatalf("os.MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(tmpdir)

	// Create a file for io
	// Allocate the last half of the file
	file, err := os.Create(tmpdir + "/testfile.dat")
	if err != nil {
		t.Fatalf("os.Create failed creating testfile.dat : %v", err)
	}
	defer file.Close()
	_, err = file.Seek(1024*512, io.SeekStart)
	if err != nil {
		t.Fatalf("file.Seek failed: %v", err)
	}
	halfMB := make([]byte, 1024*512)
	_, err = file.Write(halfMB)
	if err != nil {
		t.Fatalf("file.Write failed: %v", err)
	}
	err = file.Close()
	if err != nil {
		t.Fatalf("file.Close failed: %v", err)
	}
	allocatedBytes, err := StatAllocatedBytes(tmpdir + "/testfile.dat")
	if err != nil {
		t.Fatalf("StatAllocatedBytes failed: %v", err)
	}
	// check if the allocated bytes are 50% of 1MB
	if allocatedBytes != 1024*512 {
		t.Fatalf("Test file should be half allocated")
	}

	//
	// Now fully allocate it (allocate the first half of the file)
	//
	file, err = os.OpenFile(tmpdir+"/testfile.dat", os.O_RDWR, 0644)
	_, err = file.Seek(0, io.SeekStart)
	if err != nil {
		t.Fatalf("file.Seek failed: %v", err)
	}
	halfMB = make([]byte, 1024*512)
	_, err = file.Write(halfMB)
	if err != nil {
		t.Fatalf("file.Write failed: %v", err)
	}
	err = file.Close()
	if err != nil {
		t.Fatalf("file.Close failed: %v", err)
	}
	allocatedBytes, err = StatAllocatedBytes(tmpdir + "/testfile.dat")
	if err != nil {
		t.Fatalf("StatAllocatedBytes failed: %v", err)
	}
	// check if the allocated bytes are 100% of 1MB
	if allocatedBytes != 1024*1024 {
		t.Fatalf("Test File should be fully allocated")
	}
}

func TestParseLsblkPartitions(t *testing.T) {
	const linuxFSGUID = "0fc63daf-8483-4772-8e79-3d69d8477de4"
	const efiGUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

	tests := []struct {
		name    string
		input   string
		want    []DiskPartition
		wantErr bool
	}{
		{
			name: "EVE GPT layout",
			input: `{
              "blockdevices": [
                {"name":"sda","partlabel":null,"parttype":null,"partuuid":null},
                {"name":"sda1","partlabel":"EFI System","parttype":"` + efiGUID + `","partuuid":"11111111-1111-1111-1111-111111111111"},
                {"name":"sda2","partlabel":"CONFIG","parttype":"` + linuxFSGUID + `","partuuid":"22222222-2222-2222-2222-222222222222"},
                {"name":"sda3","partlabel":"IMGA","parttype":"` + linuxFSGUID + `","partuuid":"33333333-3333-3333-3333-333333333333"},
                {"name":"sda4","partlabel":"IMGB","parttype":"` + linuxFSGUID + `","partuuid":"44444444-4444-4444-4444-444444444444"},
                {"name":"sda9","partlabel":"P3","parttype":"` + linuxFSGUID + `","partuuid":"99999999-9999-9999-9999-999999999999"}
              ]
            }`,
			want: []DiskPartition{
				{Name: "sda"},
				{Name: "sda1", PartitionLabel: "EFI System", PartitionType: efiGUID, PartitionUUID: "11111111-1111-1111-1111-111111111111"},
				{Name: "sda2", PartitionLabel: "CONFIG", PartitionType: linuxFSGUID, PartitionUUID: "22222222-2222-2222-2222-222222222222"},
				{Name: "sda3", PartitionLabel: "IMGA", PartitionType: linuxFSGUID, PartitionUUID: "33333333-3333-3333-3333-333333333333"},
				{Name: "sda4", PartitionLabel: "IMGB", PartitionType: linuxFSGUID, PartitionUUID: "44444444-4444-4444-4444-444444444444"},
				{Name: "sda9", PartitionLabel: "P3", PartitionType: linuxFSGUID, PartitionUUID: "99999999-9999-9999-9999-999999999999"},
			},
		},
		{
			name: "MBR partitions leave PARTLABEL and PARTUUID empty",
			input: `{
              "blockdevices": [
                {"name":"sdb","partlabel":null,"parttype":null,"partuuid":null},
                {"name":"sdb1","partlabel":null,"parttype":"0x83","partuuid":null},
                {"name":"sdb2","partlabel":null,"parttype":"0x82","partuuid":null}
              ]
            }`,
			want: []DiskPartition{
				{Name: "sdb"},
				{Name: "sdb1", PartitionType: "0x83"},
				{Name: "sdb2", PartitionType: "0x82"},
			},
		},
		{
			name: "type and size, as a number or as a string from lsblk before 2.37",
			input: `{
              "blockdevices": [
                {"name":"nvme0n1","type":"disk","size":512110190592,"partlabel":null,"parttype":null,"partuuid":null},
                {"name":"nvme0n1p1","type":"part","size":"36700160","partlabel":"EFI System","parttype":"` + efiGUID + `","partuuid":"11111111-1111-1111-1111-111111111111"},
                {"name":"sr0","type":"rom","size":null,"partlabel":null,"parttype":null,"partuuid":null}
              ]
            }`,
			want: []DiskPartition{
				{Name: "nvme0n1", Type: "disk", Size: 512110190592},
				{Name: "nvme0n1p1", Type: "part", Size: 36700160, PartitionLabel: "EFI System", PartitionType: efiGUID, PartitionUUID: "11111111-1111-1111-1111-111111111111"},
				{Name: "sr0", Type: "rom"},
			},
		},
		{
			name: "loop, RAM and network block devices are left out",
			input: `{
              "blockdevices": [
                {"name":"sda","type":"disk","size":256060514304,"partlabel":null,"parttype":null,"partuuid":null},
                {"name":"loop0","type":"loop","size":2097152,"partlabel":null,"parttype":null,"partuuid":null},
                {"name":"loop463","type":"loop","size":65536,"partlabel":null,"parttype":null,"partuuid":null},
                {"name":"ram0","type":"disk","size":4194304,"partlabel":null,"parttype":null,"partuuid":null},
                {"name":"nbd15","type":"disk","size":0,"partlabel":null,"parttype":null,"partuuid":null},
                {"name":"zram0","type":"disk","size":1073741824,"partlabel":null,"parttype":null,"partuuid":null}
              ]
            }`,
			want: []DiskPartition{
				{Name: "sda", Type: "disk", Size: 256060514304},
				{Name: "zram0", Type: "disk", Size: 1073741824},
			},
		},
		{
			name:    "size that is not a number",
			input:   `{"blockdevices":[{"name":"sda","type":"disk","size":"1.5G"}]}`,
			wantErr: true,
		},
		{
			name:  "empty blockdevices list",
			input: `{"blockdevices":[]}`,
			want:  []DiskPartition{},
		},
		{
			name:    "malformed JSON",
			input:   `{"blockdevices":`,
			wantErr: true,
		},
		{
			name:    "empty input",
			input:   ``,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseLsblkPartitions([]byte(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil; result=%+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseLsblkPartitions mismatch\n got: %+v\nwant: %+v", got, tc.want)
			}
		})
	}
}

func TestDom0DiskReservedSizeNewlogTerm(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), t.Name(), 0) //nolint:staticcheck

	// The newlog term is one of several summands, and which of the others
	// applies depends on the disk size. Difference against a zero quota to
	// isolate it.
	newlogTerm := func(deviceDiskSize uint64, quotaMBytes uint32) uint64 {
		reserved := func(quota uint32) uint64 {
			gc := types.DefaultConfigItemValueMap()
			gc.SetGlobalValueInt(types.LogRemainToSendMBytes, quota)
			return Dom0DiskReservedSize(log, gc, deviceDiskSize, 0)
		}
		return reserved(quotaMBytes) - reserved(0)
	}

	tests := []struct {
		name           string
		deviceDiskSize uint64
		quotaMBytes    uint32
		want           uint64
	}{
		{
			// newlogd clamps its own quota to a tenth of /persist, so the
			// default 2048 MBytes is unreachable on a 4 GByte /persist.
			name:           "quota above newlogd's tenth-of-persist clamp",
			deviceDiskSize: 4037619712,
			quotaMBytes:    2048,
			want:           403761971,
		},
		{
			name:           "quota below the clamp is converted from MBytes",
			deviceDiskSize: 32000000000,
			quotaMBytes:    2048,
			want:           2048000000,
		},
		{
			name:           "minimum quota",
			deviceDiskSize: 32000000000,
			quotaMBytes:    10,
			want:           10000000,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := newlogTerm(tc.deviceDiskSize, tc.quotaMBytes)
			if got != tc.want {
				t.Errorf("newlog reserve on %d bytes of /persist with a %d MByte quota = %d, want %d",
					tc.deviceDiskSize, tc.quotaMBytes, got, tc.want)
			}
		})
	}
}

func TestSizeFromDirStaysOnOneFilesystem(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), t.Name(), 0) //nolint:staticcheck
	tmpdir := t.TempDir()
	for name, size := range map[string]int{
		"a":         100,
		"sub/b":     200,
		"mnt/c":     400,
		"sub/mnt/d": 800,
	} {
		path := filepath.Join(tmpdir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatalf("os.MkdirAll failed: %v", err)
		}
		if err := os.WriteFile(path, make([]byte, size), 0644); err != nil {
			t.Fatalf("os.WriteFile failed: %v", err)
		}
	}
	// A unit test cannot mount anything, so every directory named mnt stands
	// in for a mount point: it is on device 2, the rest of the tree on 1.
	defer func(orig func(os.FileInfo) (uint64, bool)) { fileDevice = orig }(fileDevice)
	fileDevice = func(fi os.FileInfo) (uint64, bool) {
		if fi.IsDir() && fi.Name() == "mnt" {
			return 2, true
		}
		return 1, true
	}

	size, err := SizeFromDir(log, tmpdir, nil)
	if err != nil {
		t.Fatalf("SizeFromDir failed: %v", err)
	}
	if size != 300 {
		t.Fatalf("SizeFromDir = %d, want 300: files under a mount point must not count", size)
	}
}

// Under EVE-K a file with several hard links counts once, as kube-init's
// copy hard-links each snapshot's layer.erofs to its content-store blob;
// separate files still add up. Under kvm every link counts, as always.
func TestSizeFromDirCountsHardLinksOnceUnderKube(t *testing.T) {
	for _, tt := range []struct {
		kube bool
		want uint64
	}{
		{kube: true, want: 110},
		{kube: false, want: 210},
	} {
		t.Run(fmt.Sprintf("kube=%v", tt.kube), func(t *testing.T) {
			log := base.NewSourceLogObject(logrus.StandardLogger(), t.Name(), 0) //nolint:staticcheck
			tmpdir := t.TempDir()
			if err := os.Mkdir(tmpdir+"/sub", 0755); err != nil {
				t.Fatalf("os.Mkdir failed: %v", err)
			}
			if err := os.WriteFile(tmpdir+"/blob", make([]byte, 100), 0644); err != nil {
				t.Fatalf("os.WriteFile failed: %v", err)
			}
			if err := os.Link(tmpdir+"/blob", tmpdir+"/sub/layer"); err != nil {
				t.Fatalf("os.Link failed: %v", err)
			}
			if err := os.WriteFile(tmpdir+"/sub/other", make([]byte, 10), 0644); err != nil {
				t.Fatalf("os.WriteFile failed: %v", err)
			}

			origKube := isKube
			defer func() { isKube = origKube }()
			isKube = func() bool { return tt.kube }

			size, err := SizeFromDir(log, tmpdir, nil)
			if err != nil {
				t.Fatalf("SizeFromDir failed: %v", err)
			}
			if size != tt.want {
				t.Fatalf("SizeFromDir = %d, want %d", size, tt.want)
			}
		})
	}
}

// The top file of a volume with a snapshot has a name in the volumes
// directory and one in its layer directory.
func TestSizeFromDirCountsAVolumeFileOnce(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 1234)
	tmpdir := t.TempDir()
	volumes := filepath.Join(tmpdir, "volumes")
	layerDir := filepath.Join(tmpdir, "volumes-layers", "volume#0")
	for _, dir := range []string{volumes, layerDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	top := filepath.Join(layerDir, "snapshot.qcow2")
	if err := os.WriteFile(top, make([]byte, 1000), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(top, filepath.Join(volumes, "volume#0.qcow2")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layerDir, "base.qcow2"), make([]byte, 500), 0600); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]uint64{volumes: 1000, filepath.Dir(layerDir): 500} {
		size, err := SizeFromDir(log, dir, nil)
		if err != nil || size != want {
			t.Errorf("SizeFromDir(%s) = %d, %v, want %d", dir, size, err, want)
		}
	}
}
