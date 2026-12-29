// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package layers

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/sirupsen/logrus"
)

const block = 64 * 1024

var testLog = base.NewSourceLogObject(logrus.StandardLogger(), "layers", os.Getpid())

// newImage makes a volume of that format with its layer directory. These
// tests run the real qemu-img: what they check is in the image headers.
func newImage(t *testing.T, format string) string {
	t.Helper()
	for _, tool := range []string{"/usr/bin/qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is needed: %v", tool, err)
		}
	}
	volume := newVolume(t, "v#0."+format)
	run(t, "/usr/bin/qemu-img", "create", "-f", format, volume, "1M")
	if err := Ensure(volume); err != nil {
		t.Fatal(err)
	}
	return volume
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v, %s", name, strings.Join(args, " "), err, out)
	}
}

func format(file string) string {
	return strings.TrimPrefix(filepath.Ext(file), ".")
}

// write fills block n of the volume with the letter, as a guest would.
func write(t *testing.T, volume string, n int, letter byte) {
	t.Helper()
	volume = VolumePath(volume)
	run(t, "qemu-io", "-f", format(volume), "-c",
		fmt.Sprintf("write -P %d %d %d", letter, n*block, block), volume)
}

// content returns what a guest reads from the first blocks of the volume,
// one letter per block, and "." for a block that was never written.
func content(t *testing.T, volume string) string {
	t.Helper()
	volume = VolumePath(volume)
	out := filepath.Join(t.TempDir(), "out.raw")
	// -U: a test can have a VM on the volume.
	run(t, "/usr/bin/qemu-img", "convert", "-U", "-f", format(volume), "-O", "raw", volume, out)
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var letters []byte
	for n := 0; n < 4; n++ {
		letter := data[n*block]
		if letter == 0 {
			letter = '.'
		}
		letters = append(letters, letter)
	}
	return string(letters)
}

func files(t *testing.T, volume string) string {
	t.Helper()
	entries, err := os.ReadDir(Dir(volume))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return strings.Join(names, " ")
}

func create(t *testing.T, volume, snapshotID string) string {
	t.Helper()
	layer, err := Create(testLog, volume, snapshotID)
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

func TestSnapshotOfRawAndQcow2Volume(t *testing.T) {
	for _, volumeFormat := range []string{"raw", "qcow2"} {
		t.Run(volumeFormat, func(t *testing.T) {
			volume := newImage(t, volumeFormat)
			withLayer := strings.TrimSuffix(volume, volumeFormat) + "qcow2"
			write(t, volume, 0, 'a')

			one := create(t, volume, "one")
			if got := VolumePath(volume); got != withLayer {
				t.Errorf("the volume path is %s, want %s", got, withLayer)
			}
			if got := Top(volume); got != one {
				t.Errorf("Top() = %s, want %s", got, one)
			}
			if file, f := Disk(volume, zconfig.Format_RAW); file != one || f != zconfig.Format_QCOW2 {
				t.Errorf("Disk() = %s, %s", file, f)
			}
			write(t, volume, 1, 'b')

			if err := Rollback(testLog, one); err != nil {
				t.Fatal(err)
			}
			if got := content(t, volume); got != "a..." {
				t.Errorf("after the rollback the volume has %q", got)
			}
			write(t, volume, 1, 'c')

			two := create(t, volume, "two")
			write(t, volume, 2, 'd')
			if got := files(t, volume); got != "base."+volumeFormat+" one.qcow2 two.qcow2" {
				t.Errorf("the layer directory has %q", got)
			}

			// A layer below the top one.
			if err := Delete(testLog, one, nil); err != nil {
				t.Fatal(err)
			}
			if got := content(t, volume); got != "acd." {
				t.Errorf("after the first merge the volume has %q", got)
			}
			if err := Rollback(testLog, two); err != nil {
				t.Fatal(err)
			}
			if got := content(t, volume); got != "ac.." {
				t.Errorf("the snapshot that was kept has %q", got)
			}
			write(t, volume, 3, 'e')

			// The top layer, and with it the last one.
			if err := Delete(testLog, two, nil); err != nil {
				t.Fatal(err)
			}
			if got := content(t, volume); got != "ac.e" {
				t.Errorf("after the last merge the volume has %q", got)
			}
			if got := VolumePath(withLayer); got != volume {
				t.Errorf("the volume path is %s, want %s", got, volume)
			}
			if got := files(t, volume); got != "base."+volumeFormat {
				t.Errorf("the layer directory has %q", got)
			}
			if err := Delete(testLog, two, nil); err != nil {
				t.Errorf("Delete() of a layer that is gone: %v", err)
			}
		})
	}
}

func TestRollbackDropsTheLayersAbove(t *testing.T) {
	volume := newImage(t, "qcow2")
	write(t, volume, 0, 'a')
	one := create(t, volume, "one")
	write(t, volume, 1, 'b')
	create(t, volume, "two")
	write(t, volume, 2, 'c')

	if err := Rollback(testLog, one); err != nil {
		t.Fatal(err)
	}
	if got := content(t, volume); got != "a..." {
		t.Errorf("after the rollback the volume has %q", got)
	}
	if got := files(t, volume); got != "base.qcow2 one.qcow2" {
		t.Errorf("the layer directory has %q", got)
	}
}

// A crash between the steps of a rollback leaves the volume path on the new
// layer under its temporary name.
func TestRollbackGoesOnWhereItWasCutOff(t *testing.T) {
	volume := newImage(t, "qcow2")
	write(t, volume, 0, 'a')
	one := create(t, volume, "one")
	write(t, volume, 1, 'b')
	chain, err := Chain(testLog, volume)
	if err != nil {
		t.Fatal(err)
	}
	if err := newLayer(testLog, one+".new", chain[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := moveVolumePath(volume, one+".new"); err != nil {
		t.Fatal(err)
	}

	if err := Rollback(testLog, one); err != nil {
		t.Fatal(err)
	}
	if got := content(t, volume); got != "a..." {
		t.Errorf("after the rollback the volume has %q", got)
	}
	if got := files(t, volume); got != "base.qcow2 one.qcow2" {
		t.Errorf("the layer directory has %q", got)
	}
}

// What can fail of a rollback is done first, and the volume is what it was
// until Rollback: a rollback of several volumes that cannot be done on one of
// them is not begun on any.
func TestRollbackIsPreparedBeforeTheVolumeChanges(t *testing.T) {
	volume := newImage(t, "qcow2")
	write(t, volume, 0, 'a')
	one := create(t, volume, "one")
	write(t, volume, 1, 'b')

	if err := PrepareRollback(testLog, one); err != nil {
		t.Fatal(err)
	}
	if got := content(t, volume); got != "ab.." {
		t.Errorf("after the preparation the volume has %q", got)
	}
	if got := files(t, volume); got != "base.qcow2 one.qcow2 one.qcow2.new" {
		t.Errorf("the layer directory has %q", got)
	}
	CancelRollback(one)
	if got := files(t, volume); got != "base.qcow2 one.qcow2" {
		t.Errorf("after the cancel the layer directory has %q", got)
	}
	if got := content(t, volume); got != "ab.." {
		t.Errorf("after the cancel the volume has %q", got)
	}

	if err := PrepareRollback(testLog, filepath.Join(filepath.Dir(one), "gone.qcow2")); err == nil {
		t.Error("PrepareRollback() to a layer that the volume does not have")
	}
	if got := content(t, volume); got != "ab.." {
		t.Errorf("after the preparation that failed the volume has %q", got)
	}

	if err := PrepareRollback(testLog, one); err != nil {
		t.Fatal(err)
	}
	prepared, err := os.Stat(one + ".new")
	if err != nil {
		t.Fatal(err)
	}
	if err := Rollback(testLog, one); err != nil {
		t.Fatal(err)
	}
	if now, err := os.Stat(one); err != nil || !os.SameFile(prepared, now) {
		t.Errorf("Rollback() did not use the layer that was prepared: %v", err)
	}
	if got := content(t, volume); got != "a..." {
		t.Errorf("after the rollback the volume has %q", got)
	}
}

// A rollback that was cut off has the volume on the new layer. Preparing it
// again or cancelling it must leave that layer alone.
func TestVolumeOnAPreparedLayerKeepsIt(t *testing.T) {
	volume := newImage(t, "qcow2")
	write(t, volume, 0, 'a')
	one := create(t, volume, "one")
	if err := PrepareRollback(testLog, one); err != nil {
		t.Fatal(err)
	}
	if _, err := moveVolumePath(volume, one+".new"); err != nil {
		t.Fatal(err)
	}
	write(t, volume, 2, 'c')

	CancelRollback(one)
	if err := PrepareRollback(testLog, one); err != nil {
		t.Fatal(err)
	}
	if got := content(t, volume); got != "a.c." {
		t.Errorf("the volume has %q", got)
	}
}

// What a creation leaves that failed before the volume path moved.
func TestDeleteRemovesALayerThatNothingUses(t *testing.T) {
	volume := newImage(t, "qcow2")
	write(t, volume, 0, 'a')
	one := create(t, volume, "one")
	write(t, volume, 1, 'b')
	chain, err := Chain(testLog, volume)
	if err != nil {
		t.Fatal(err)
	}
	unused := LayerPath(volume, "unused")
	if err := newLayer(testLog, unused, chain[0]); err != nil {
		t.Fatal(err)
	}

	if err := Delete(testLog, unused, nil); err != nil {
		t.Fatal(err)
	}
	if got := Top(volume); got != one {
		t.Errorf("Top() = %s, want %s", got, one)
	}
	if got := content(t, volume); got != "ab.." {
		t.Errorf("the volume has %q", got)
	}
	if got := files(t, volume); got != "base.qcow2 one.qcow2" {
		t.Errorf("the layer directory has %q", got)
	}
}

// A guest owns every byte of its raw disk. It can write the header of a
// qcow2 image there that names any file of the host as the image below.
func TestGuestCannotTurnItsRawVolumeIntoQcow2(t *testing.T) {
	volume := newImage(t, "raw")
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("of the host"), 0600); err != nil {
		t.Fatal(err)
	}
	forged := filepath.Join(t.TempDir(), "forged.qcow2")
	run(t, "/usr/bin/qemu-img", "create", "-f", "qcow2", "-b", secret, "-F", "raw", forged, "1M")
	header, err := os.ReadFile(forged)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := os.OpenFile(volume, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt(header, 0); err != nil {
		t.Fatal(err)
	}
	disk.Close()

	one := create(t, volume, "one")
	chain, err := Chain(testLog, volume)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 || chain[0].Filename != one || chain[1].Format != "raw" {
		t.Errorf("the chain is %+v, want the layer on a raw base", chain)
	}
}

func TestCreateDoesNotWriteOverALayer(t *testing.T) {
	volume := newImage(t, "qcow2")
	create(t, volume, "one")
	write(t, volume, 0, 'a')
	if _, err := Create(testLog, volume, "one"); err == nil {
		t.Error("Create() made a layer that exists")
	}
	if got := content(t, volume); got != "a..." {
		t.Errorf("the volume has %q", got)
	}
}

// A crash while a raw volume gets its first layer can leave both names.
func TestRawNameCountsIfBothAreThere(t *testing.T) {
	volume := newImage(t, "raw")
	stale := strings.TrimSuffix(volume, "raw") + "qcow2"
	if err := os.WriteFile(stale, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := VolumePath(stale); got != volume {
		t.Errorf("VolumePath() = %s, want %s", got, volume)
	}
	if err := Ensure(volume); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the qcow2 name is still there: %v", err)
	}
}

func TestCreateTakesOnlyAFileNameForTheLayer(t *testing.T) {
	volume := newImage(t, "qcow2")
	for _, snapshotID := range []string{"", "../one", "a/b"} {
		if _, err := Create(testLog, volume, snapshotID); err == nil {
			t.Errorf("Create() made a layer for %q", snapshotID)
		}
	}
	if got := files(t, volume); got != "base.qcow2" {
		t.Errorf("the layer directory has %q", got)
	}
}

// After a fallback, an EVE without layers puts its snapshot into the top
// file, which can be a layer. Merging that layer would lose the snapshot
// without a word.
func TestDeleteKeepsALayerThatHoldsASnapshot(t *testing.T) {
	volume := newImage(t, "qcow2")
	one := create(t, volume, "one")
	run(t, "/usr/bin/qemu-img", "snapshot", "-c", "inside", one)

	if err := Delete(testLog, one, nil); err == nil || !strings.Contains(err.Error(), "inside") {
		t.Errorf("Delete() = %v, want an error that names the snapshot", err)
	}
	if got := Top(volume); got != one {
		t.Errorf("Top() = %s, want %s", got, one)
	}
	run(t, "/usr/bin/qemu-img", "snapshot", "-d", "inside", one)
	if err := Delete(testLog, one, nil); err != nil {
		t.Fatal(err)
	}
	if got := files(t, volume); got != "base.qcow2" {
		t.Errorf("the layer directory has %q", got)
	}
}
