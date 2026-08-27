// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package images

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	snapshotsapi "github.com/containerd/containerd/api/services/snapshots/v1"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	ctrdimages "github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health/grpc_health_v1"

	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
)

const (
	cdiOperator  = "quay.io/kubevirt/cdi-operator"
	multusCNI    = "ghcr.io/k8snetworkplumbingwg/multus-cni"
	virtOperator = "quay.io/kubevirt/virt-operator"
	k8sNamespace = kubectlx.K8sContainerdNamespace
)

var overlayfsGCLabel = gcSnapshotLabelPrefix + overlayfsSnapshotter

func TestClassifyImages(t *testing.T) {
	p := digest.FromString("payload multus manifest")
	o1 := digest.FromString("old cdi-operator v1.66.1 manifest")
	c1 := digest.FromString("old cdi-operator v1.66.1 config")
	o2 := digest.FromString("cdi-operator v1.57.1 manifest")
	c2 := digest.FromString("cdi-operator v1.57.1 config")
	a1 := digest.FromString("app manifest")
	n1 := digest.FromString("nginx manifest")
	e1 := digest.FromString("cdi-operator v1.67.0 manifest")
	x1 := digest.FromString("alpine manifest")
	b1 := digest.FromString("17.x external-boot-image manifest")
	b2 := digest.FromString("current external-boot-image manifest")
	v1 := digest.FromString("virt-operator v1.7.3 manifest of an earlier EROFS payload")
	cv := digest.FromString("virt-operator v1.7.3 config")

	payloadTargets := map[digest.Digest]struct{}{p: {}}
	payloadNames := map[string]struct{}{
		cdiOperator + ":v1.66.1": {},
		multusCNI + ":v3.9.3":    {},
		virtOperator + ":v1.7.3": {},
	}
	imgs := []imageFacts{
		// The payload's own record, unpacked into overlayfs by a rolled-back
		// release: ImportAll places it, nothing to do.
		{Name: multusCNI + ":v3.9.3", Target: p, OnOverlayfs: true},
		{Name: multusCNI + "@" + p.String(), Target: p, OnOverlayfs: true},
		// The payload ships this name: the overlayfs copy is superseded,
		// and so are the CRI aliases of the same target.
		{Name: cdiOperator + ":v1.66.1", Target: o1, OnOverlayfs: true},
		{Name: cdiOperator + "@" + o1.String(), Target: o1, OnOverlayfs: true},
		{Name: c1.String(), Target: o1, OnOverlayfs: true},
		// A tag someone else gave the same image is not the payload's to
		// drop.
		{Name: "registry.local/cdi-operator:mirror", Target: o1, OnOverlayfs: true},
		// An older version the payload does not ship stays in use on a
		// single-node cluster, which never runs update-component.
		{Name: cdiOperator + ":v1.57.1", Target: o2, OnOverlayfs: true},
		{Name: c2.String(), Target: o2, OnOverlayfs: true},
		// App and user (ZKS) images: converted once per target.
		{Name: "docker.io/0123456789abcdef-app:latest", Target: a1, OnOverlayfs: true},
		{Name: "docker.io/library/nginx:1.27", Target: n1, OnOverlayfs: true},
		{Name: "docker.io/library/nginx@" + n1.String(), Target: n1, OnOverlayfs: true},
		// ImportAll builds the external-boot-image for the running
		// release, under its release tag and :latest.
		{Name: ExternalBootImageName + ":17.0.0", Target: b1, OnOverlayfs: true},
		{Name: ExternalBootImageName + ":latest", Target: b1, OnOverlayfs: true},
		{Name: ExternalBootImageName + "@" + b1.String(), Target: b1, OnOverlayfs: true},
		{Name: ExternalBootImageName + ":18.0.0", Target: b2},
		// Already in EROFS (pulled after the switch) or never unpacked.
		{Name: cdiOperator + ":v1.67.0", Target: e1},
		{Name: "docker.io/library/alpine:3", Target: x1},
		// A payload name an earlier EROFS payload registered: not in
		// overlayfs, so its digest names are not superseded either.
		{Name: virtOperator + ":v1.7.3", Target: v1},
		{Name: virtOperator + "@" + v1.String(), Target: v1},
		{Name: cv.String(), Target: v1},
	}

	drop, convert := classifyImages(imgs, payloadTargets, payloadNames)

	wantDrop := []string{
		cdiOperator + ":v1.66.1",
		cdiOperator + "@" + o1.String(),
		c1.String(),
		ExternalBootImageName + ":17.0.0",
		ExternalBootImageName + ":latest",
		ExternalBootImageName + "@" + b1.String(),
	}
	wantConvert := []string{
		"registry.local/cdi-operator:mirror",
		cdiOperator + ":v1.57.1",
		"docker.io/0123456789abcdef-app:latest",
		"docker.io/library/nginx:1.27",
	}
	slices.Sort(drop)
	slices.Sort(wantDrop)
	if !slices.Equal(drop, wantDrop) {
		t.Errorf("drop = %v, want %v", drop, wantDrop)
	}
	if !slices.Equal(convert, wantConvert) {
		t.Errorf("convert = %v, want %v", convert, wantConvert)
	}
}

// A digest alias is dropped only with the payload name it aliases: one of
// a target the payload does not supersede stays, and its image is
// converted under a single name.
func TestClassifyImagesKeepsAliasesOfConvertedTargets(t *testing.T) {
	o := digest.FromString("manifest")
	c := digest.FromString("config")
	imgs := []imageFacts{
		{Name: c.String(), Target: o, OnOverlayfs: true},
		{Name: cdiOperator + "@" + o.String(), Target: o, OnOverlayfs: true},
	}
	drop, convert := classifyImages(imgs, nil,
		map[string]struct{}{cdiOperator + ":v1.66.1": {}})
	if len(drop) != 0 {
		t.Errorf("drop = %v, want none", drop)
	}
	if len(convert) != 1 {
		t.Errorf("convert = %v, want one name for the shared target", convert)
	}
}

func TestRemoveAllSnapshotsLeafFirst(t *testing.T) {
	sn := newFakeSnapshotter(t.TempDir())
	sn.committed = map[string]string{"a": "", "b": "a", "c": "b"}
	sn.prepared = map[string]string{"d": "c"}
	sn.usage = map[string]int64{"a": 1, "b": 2, "c": 4, "d": 8}

	removed, bytes, failed, err := removeAllSnapshots(context.Background(), sn)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 4 || bytes != 15 || len(failed) != 0 {
		t.Errorf("removed %d (%d bytes), failed %v; want 4 (15 bytes), none failed", removed, bytes, failed)
	}
	if len(sn.committed)+len(sn.prepared) != 0 {
		t.Errorf("left committed %v, active %v", sn.committed, sn.prepared)
	}
}

// A power loss mid-sweep leaves part of a chain; the next boot removes
// the rest.
func TestRemoveAllSnapshotsResumes(t *testing.T) {
	sn := newFakeSnapshotter(t.TempDir())
	sn.committed = map[string]string{"a": "", "b": "a"}

	removed, _, failed, err := removeAllSnapshots(context.Background(), sn)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 || len(failed) != 0 {
		t.Errorf("removed %d, failed %v; want 2, none failed", removed, failed)
	}
	if len(sn.committed) != 0 {
		t.Errorf("left %v", sn.committed)
	}
}

// The GC may reap a snapshot between the walk and the remove: it is gone,
// which is what the sweep wants, but its space was not freed here.
func TestRemoveAllSnapshotsCountsNotFoundAsRemoved(t *testing.T) {
	sn := newFakeSnapshotter(t.TempDir())
	sn.committed = map[string]string{"a": "", "b": ""}
	sn.usage = map[string]int64{"a": 1, "b": 2}
	sn.removeErr = map[string]error{"a": errdefs.ErrNotFound}

	removed, bytes, failed, err := removeAllSnapshots(context.Background(), sn)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 || bytes != 2 || len(failed) != 0 {
		t.Errorf("removed %d (%d bytes), failed %v; want 2 (2 bytes), none failed", removed, bytes, failed)
	}
}

// A snapshot something still holds must not hang the boot: the sweep stops
// once a round removes nothing, and returns each one it left.
func TestRemoveAllSnapshotsStopsWhenNothingMoves(t *testing.T) {
	sn := newFakeSnapshotter(t.TempDir())
	sn.committed = map[string]string{"a": "", "b": "a", "c": ""}
	sn.removeErr = map[string]error{"b": errors.New("held")}

	removed, _, failed, err := removeAllSnapshots(context.Background(), sn)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Errorf("removed %d, want 1", removed)
	}
	if _, ok := sn.committed["c"]; ok {
		t.Error("c, which nothing holds, was not removed")
	}
	// Each one left carries its own error: b's real one, not the
	// "has a child" its parent got.
	if len(failed) != 2 || failed["b"] == nil || failed["b"].Error() != "held" ||
		!errdefs.IsFailedPrecondition(failed["a"]) {
		t.Errorf("failed = %v, want b: held and a: has a child", failed)
	}
}

func TestHasSnapshots(t *testing.T) {
	sn := newFakeSnapshotter(t.TempDir())
	if found, err := hasSnapshots(context.Background(), sn); err != nil || found {
		t.Errorf("empty snapshotter: found=%v err=%v", found, err)
	}
	sn.committed["a"] = ""
	if found, err := hasSnapshots(context.Background(), sn); err != nil || !found {
		t.Errorf("one snapshot: found=%v err=%v", found, err)
	}
}

// Only the overlayfs reference goes: an image placed or converted into
// EROFS keeps the label that holds its EROFS snapshots.
func TestClearSnapshotGCLabel(t *testing.T) {
	cfg := digest.FromString("config")
	erofsLabel := gcSnapshotLabelPrefix + erofsSnapshotter
	cs := &fakeContentStore{labels: map[digest.Digest]map[string]string{
		cfg: {overlayfsGCLabel: "sha256:o", erofsLabel: "sha256:e"},
	}}

	if err := clearSnapshotGCLabel(context.Background(), cs, cfg, overlayfsSnapshotter); err != nil {
		t.Fatal(err)
	}
	if _, ok := cs.labels[cfg][overlayfsGCLabel]; ok {
		t.Errorf("%s still set", overlayfsGCLabel)
	}
	if cs.labels[cfg][erofsLabel] != "sha256:e" {
		t.Errorf("%s = %q, want it untouched", erofsLabel, cs.labels[cfg][erofsLabel])
	}
}

func TestPayloadIdentity(t *testing.T) {
	list := filepath.Join(t.TempDir(), "upstream-images.list")
	if err := os.WriteFile(list, []byte("docker.io/library/alpine:3.21@sha256:"+
		"56fa17d2a7e7f168a043a2712e63aed1f8543aeafdcee47c58dcffe38ed51099\n"), 0644); err != nil {
		t.Fatal(err)
	}
	targets, names, err := payloadIdentity("testdata/layout", list)
	if err != nil {
		t.Fatal(err)
	}
	want := digest.Digest("sha256:3bf3e3e6c08c07e826914f33a9809d42fb2e65b8589c834ad5d5ae3e6fa640c1")
	if _, ok := targets[want]; !ok || len(targets) != 1 {
		t.Errorf("targets = %v, want only %s", targets, want)
	}
	if _, ok := names["docker.io/library/alpine:3.21"]; !ok || len(names) != 1 {
		t.Errorf("names = %v, want only docker.io/library/alpine:3.21", names)
	}
}

// migrationFixture runs a migration over fakes that, as containerd's
// services do, act on the namespace their context names. events logs in
// order what the migration did: image and container deletes, image
// updates, unpacks, syncs, GC passes and label clears.
type migrationFixture struct {
	m          migration
	ctx        context.Context // k8s.io, as MigrateFromOverlayfs passes it
	images     map[string]*fakeImageStore
	containers map[string]map[string]containers.Container
	overlayfs  map[string]*fakeSnapshotter
	content    *fakeContentStore
	deleteErr  map[string]error // image name -> what deleting it returns
	updateErr  map[string]error // image name -> what updating it returns
	// ctrDeleteErr is what deleting a container (by ID) returns.
	ctrDeleteErr map[string]error
	ported       bool // pillar's namespace port has run
	// beforeRemove, when set, runs before each overlayfs snapshot Remove.
	beforeRemove func(ns, key string)
	events       []string
}

// newMigrationFixture registers facts in k8s.io with the labels CRI and
// pillar put on the records, labels the configs of those on overlayfs, and
// returns a migration whose unpack, sync and GC succeed.
func newMigrationFixture(t *testing.T, facts []imageFacts) *migrationFixture {
	t.Helper()
	f := &migrationFixture{
		ctx:        namespaces.WithNamespace(context.Background(), k8sNamespace),
		images:     map[string]*fakeImageStore{},
		containers: map[string]map[string]containers.Container{},
		overlayfs:  map[string]*fakeSnapshotter{},
		content:    &fakeContentStore{labels: map[digest.Digest]map[string]string{}},
		deleteErr:  map[string]error{},
		updateErr:  map[string]error{},
		ported:     true,
	}
	for _, ns := range []string{k8sNamespace, "eve-user-apps"} {
		f.images[ns] = newFakeImageStore()
		f.containers[ns] = map[string]containers.Container{}
		f.overlayfs[ns] = newFakeSnapshotter(t.TempDir())
	}
	for _, fact := range facts {
		img := ctrdimages.Image{Name: fact.Name, Target: ocispec.Descriptor{Digest: fact.Target},
			Labels: map[string]string{"io.cri-containerd.image": "managed"}}
		if fact.EVEDownloaded {
			img.Labels["eve-downloaded"] = "true"
		}
		if fact.Pinned {
			img.Labels["io.cri-containerd.pinned"] = "pinned"
		}
		f.images[k8sNamespace].images[fact.Name] = img
		if _, ok := f.content.labels[fact.Config]; !ok {
			f.content.labels[fact.Config] = map[string]string{}
		}
		if fact.OnOverlayfs {
			f.content.labels[fact.Config][overlayfsGCLabel] = "sha256:top"
		}
	}
	f.m = migration{
		images:     fixtureImages{f: f},
		containers: fixtureContainers{f: f},
		content:    fixtureContent{fakeContentStore: f.content, f: f},
		overlayfs:  fixtureSnapshots{f: f},
		unpack: func(_ context.Context, name string) error {
			f.log("unpack " + name)
			return nil
		},
		syncfs: func() error {
			f.log("syncfs")
			return nil
		},
		gc: func(context.Context) error {
			f.log("gc")
			return nil
		},
		namespacePorted: func() bool { return f.ported },
		freeSpace:       func() (uint64, error) { return 1 << 30, nil },
		progress:        func(string) {},
	}
	return f
}

func (f *migrationFixture) log(event string) {
	f.events = append(f.events, event)
}

// eventsWith returns the events that start with one of prefixes, in order.
func (f *migrationFixture) eventsWith(prefixes ...string) []string {
	var out []string
	for _, e := range f.events {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(e, p) }) {
			out = append(out, e)
		}
	}
	return out
}

// namespace returns the namespace ctx names: one of the two the fixture
// holds, so a call anywhere else fails.
func (f *migrationFixture) namespace(ctx context.Context) (string, error) {
	ns, err := namespaces.NamespaceRequired(ctx)
	if err != nil {
		return "", err
	}
	if _, ok := f.images[ns]; !ok {
		return "", fmt.Errorf("namespace %q: %w", ns, errdefs.ErrNotFound)
	}
	return ns, nil
}

func (f *migrationFixture) labelled(config digest.Digest) bool {
	_, ok := f.content.labels[config][overlayfsGCLabel]
	return ok
}

// nextBootFacts is what listImageFacts reads on the next boot.
func (f *migrationFixture) nextBootFacts(facts []imageFacts) []imageFacts {
	var out []imageFacts
	for _, fact := range facts {
		img, ok := f.images[k8sNamespace].images[fact.Name]
		if !ok {
			continue
		}
		fact.OnOverlayfs = f.labelled(fact.Config)
		fact.EVEDownloaded = img.Labels["eve-downloaded"] == "true"
		fact.Pinned = img.Labels["io.cri-containerd.pinned"] == "pinned"
		out = append(out, fact)
	}
	return out
}

type fixtureImages struct {
	ctrdimages.Store // nil: the migration only lists, updates and deletes
	f                *migrationFixture
}

// Update applies "labels.<key>" fieldpaths as containerd does, leaving the
// rest of the record alone; without fieldpaths it replaces the record.
func (s fixtureImages) Update(ctx context.Context, img ctrdimages.Image, fieldpaths ...string) (ctrdimages.Image, error) {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return ctrdimages.Image{}, err
	}
	s.f.log("update " + ns + " " + img.Name + " " + strings.Join(fieldpaths, ","))
	if err := s.f.updateErr[img.Name]; err != nil {
		return ctrdimages.Image{}, err
	}
	store := s.f.images[ns]
	if len(fieldpaths) == 0 {
		return store.Update(ctx, img)
	}
	cur, err := store.Get(ctx, img.Name)
	if err != nil {
		return ctrdimages.Image{}, err
	}
	labels := maps.Clone(cur.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	for _, fp := range fieldpaths {
		key, ok := strings.CutPrefix(fp, "labels.")
		if !ok {
			return ctrdimages.Image{}, fmt.Errorf("fieldpath %q: %w", fp, errdefs.ErrInvalidArgument)
		}
		labels[key] = img.Labels[key]
	}
	cur.Labels = labels
	store.images[img.Name] = cur
	return cur, nil
}

func (s fixtureImages) List(ctx context.Context, _ ...string) ([]ctrdimages.Image, error) {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return nil, err
	}
	return s.f.images[ns].List(ctx)
}

func (s fixtureImages) Delete(ctx context.Context, name string, opts ...ctrdimages.DeleteOpt) error {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return err
	}
	s.f.log("delete " + ns + " " + name)
	if err := s.f.deleteErr[name]; err != nil {
		return err
	}
	return s.f.images[ns].Delete(ctx, name, opts...)
}

type fixtureContainers struct {
	containers.Store // nil: the migration only lists and deletes
	f                *migrationFixture
}

func (s fixtureContainers) List(ctx context.Context, _ ...string) ([]containers.Container, error) {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Collect(maps.Values(s.f.containers[ns])), nil
}

func (s fixtureContainers) Delete(ctx context.Context, id string) error {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return err
	}
	s.f.log("delete-container " + ns + " " + id)
	if err := s.f.ctrDeleteErr[id]; err != nil {
		return err
	}
	if _, ok := s.f.containers[ns][id]; !ok {
		return errdefs.ErrNotFound
	}
	delete(s.f.containers[ns], id)
	return nil
}

type fixtureSnapshots struct {
	snapshots.Snapshotter // nil: the migration only walks, sizes and removes
	f                     *migrationFixture
}

func (s fixtureSnapshots) Walk(ctx context.Context, fn snapshots.WalkFunc, filters ...string) error {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return err
	}
	return s.f.overlayfs[ns].Walk(ctx, fn, filters...)
}

func (s fixtureSnapshots) Usage(ctx context.Context, key string) (snapshots.Usage, error) {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return snapshots.Usage{}, err
	}
	return s.f.overlayfs[ns].Usage(ctx, key)
}

func (s fixtureSnapshots) Remove(ctx context.Context, key string) error {
	ns, err := s.f.namespace(ctx)
	if err != nil {
		return err
	}
	if s.f.beforeRemove != nil {
		s.f.beforeRemove(ns, key)
	}
	return s.f.overlayfs[ns].Remove(ctx, key)
}

// fixtureContent logs the only content update the migration makes:
// clearing a config's overlayfs label.
type fixtureContent struct {
	*fakeContentStore
	f *migrationFixture
}

func (s fixtureContent) Update(ctx context.Context, info content.Info, fieldpaths ...string) (content.Info, error) {
	s.f.log("clear " + info.Digest.String())
	return s.fakeContentStore.Update(ctx, info, fieldpaths...)
}

func TestMigrationNeeded(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest",
		Target: digest.FromString("m"), Config: digest.FromString("c")}
	f := newMigrationFixture(t, []imageFacts{app})
	needed := func(why string, want bool) {
		t.Helper()
		if got, err := f.m.needed(f.ctx, []imageFacts{app}); err != nil || got != want {
			t.Errorf("%s: needed=%v err=%v, want %v", why, got, err, want)
		}
	}

	needed("nothing on overlayfs", false)
	f.images[eveUserAppsNamespace].images[app.Name] = ctrdimages.Image{Name: app.Name}
	needed("an EVE-kvm image record with no snapshot", true)
	delete(f.images[eveUserAppsNamespace].images, app.Name)
	f.containers[eveUserAppsNamespace]["vm"] = containers.Container{ID: "vm"}
	needed("an EVE-kvm container record", true)
	delete(f.containers[eveUserAppsNamespace], "vm")
	f.overlayfs[eveUserAppsNamespace].committed["a"] = ""
	needed("a snapshot EVE-kvm left", true)
	delete(f.overlayfs[eveUserAppsNamespace].committed, "a")
	f.overlayfs[k8sNamespace].committed["a"] = ""
	needed("a snapshot left", true)
	delete(f.overlayfs[k8sNamespace].committed, "a")
	app.OnOverlayfs = true
	needed("an image still labelled", true)
}

// A power loss after the sweep leaves no overlayfs snapshot, only images
// whose config still records one. The next boot finishes the conversion,
// and the one after has nothing left to do.
func TestMigrationResumesAfterItsSweep(t *testing.T) {
	facts := []imageFacts{
		{Name: "docker.io/library/nginx:1.27", Target: digest.FromString("nginx manifest"),
			Config: digest.FromString("nginx config")},
		{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
			Config: digest.FromString("app config"), OnOverlayfs: true},
	}
	f := newMigrationFixture(t, facts)

	if needed, err := f.m.needed(f.ctx, facts); err != nil || !needed {
		t.Fatalf("half-done migration not picked up: needed=%v err=%v", needed, err)
	}
	res, err := f.m.run(f.ctx, facts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if unpacked := f.eventsWith("unpack "); res.Converted != 1 ||
		!slices.Equal(unpacked, []string{"unpack " + facts[1].Name}) {
		t.Errorf("converted %d, %v; want only %s", res.Converted, unpacked, facts[1].Name)
	}
	if needed, err := f.m.needed(f.ctx, f.nextBootFacts(facts)); err != nil || needed {
		t.Errorf("finished migration runs again: needed=%v err=%v", needed, err)
	}
}

// The migration frees before it writes: every superseded record and every
// overlayfs snapshot is gone, and one synchronous GC pass has freed their
// space, before the first conversion starts. One image failing to convert
// costs only that image, and keeps the label that brings the next boot
// back to it.
func TestMigrationDeletesFirstAndCountsFailedConversions(t *testing.T) {
	p, cp := digest.FromString("payload multus manifest"), digest.FromString("payload multus config")
	o1, c1 := digest.FromString("old cdi manifest"), digest.FromString("old cdi config")
	a1, ca := digest.FromString("app manifest"), digest.FromString("app config")
	n1, cn := digest.FromString("nginx manifest"), digest.FromString("nginx config")
	const (
		multus = multusCNI + ":v3.9.3"
		oldCDI = cdiOperator + ":v1.66.1"
		app    = "docker.io/0123456789abcdef-app:latest"
		nginx  = "docker.io/library/nginx:1.27"
	)
	facts := []imageFacts{
		// Registered from the payload, then unpacked into overlayfs by a
		// rolled-back release.
		{Name: multus, Target: p, Config: cp, OnOverlayfs: true},
		{Name: oldCDI, Target: o1, Config: c1, OnOverlayfs: true},
		{Name: c1.String(), Target: o1, Config: c1, OnOverlayfs: true},
		{Name: app, Target: a1, Config: ca, OnOverlayfs: true},
		{Name: nginx, Target: n1, Config: cn, OnOverlayfs: true},
	}
	f := newMigrationFixture(t, facts)
	sn := f.overlayfs[k8sNamespace]
	sn.committed = map[string]string{"a": "", "b": "a"}
	sn.prepared = map[string]string{"c": "b"}
	sn.usage = map[string]int64{"a": 10, "b": 20, "c": 30}

	f.m.gc = func(context.Context) error {
		if n := len(sn.committed) + len(sn.prepared); n != 0 {
			t.Errorf("GC with %d overlayfs snapshot(s) left", n)
		}
		f.log("gc")
		return nil
	}
	f.m.unpack = func(_ context.Context, name string) error {
		f.log("unpack " + name)
		if name == app {
			return errors.New("layer content missing")
		}
		return nil
	}

	payloadTargets := map[digest.Digest]struct{}{p: {}}
	payloadNames := map[string]struct{}{multus: {}, oldCDI: {}}
	res, err := f.m.run(f.ctx, facts, payloadTargets, payloadNames)
	if err != nil {
		t.Fatal(err)
	}

	want := MigrateResult{SystemImagesDropped: 2, SnapshotsRemoved: 3, BytesFreed: 60,
		Converted: 1, ConvertFailed: 1}
	if res != want {
		t.Errorf("result = %+v, want %+v", res, want)
	}
	wantEvents := []string{
		"delete k8s.io " + c1.String(),
		"delete k8s.io " + oldCDI,
		"gc",
		"clear " + cp.String(),
		"unpack " + app,
		"unpack " + nginx,
		"syncfs",
		"clear " + cn.String(),
	}
	if !slices.Equal(f.events, wantEvents) {
		t.Errorf("events:\n%s\nwant:\n%s", strings.Join(f.events, "\n"), strings.Join(wantEvents, "\n"))
	}
	if n := f.images[k8sNamespace].syncDeletes; n != 0 {
		t.Errorf("%d synchronous deletes: each runs a GC pass of its own", n)
	}
	// A failed conversion keeps its record, and containerd unpacks the
	// image when a container needs it.
	for _, name := range []string{multus, app, nginx} {
		if _, ok := f.images[k8sNamespace].images[name]; !ok {
			t.Errorf("%s record removed", name)
		}
	}
	for cfg, wantLabel := range map[digest.Digest]bool{cp: false, cn: false, ca: true} {
		if got := f.labelled(cfg); got != wantLabel {
			t.Errorf("config %s overlayfs label present = %v, want %v", cfg, got, wantLabel)
		}
	}
	next := f.nextBootFacts(facts)
	if needed, err := f.m.needed(f.ctx, next); err != nil || !needed {
		t.Errorf("failed conversion not retried: needed=%v err=%v", needed, err)
	}
	if _, convert := classifyImages(next, payloadTargets, payloadNames); !slices.Equal(convert, []string{app}) {
		t.Errorf("next boot converts %v, want only %s", convert, app)
	}
}

// Neither mkfs.erofs nor containerd's EROFS differ syncs a layer file. A
// label cleared before the layer is on disk would leave, after a power
// loss, an image the next boot neither converts nor can run.
func TestMigrationSyncsBeforeClearingLabel(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	nginx := imageFacts{Name: "docker.io/library/nginx:1.27", Target: digest.FromString("nginx manifest"),
		Config: digest.FromString("nginx config"), OnOverlayfs: true}
	facts := []imageFacts{app, nginx}
	f := newMigrationFixture(t, facts)
	syncs := 0
	f.m.syncfs = func() error {
		f.log("syncfs")
		if syncs++; syncs == 2 {
			return errors.New("input/output error")
		}
		return nil
	}

	res, err := f.m.run(f.ctx, facts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"gc",
		"unpack " + app.Name, "syncfs", "clear " + app.Config.String(),
		"unpack " + nginx.Name, "syncfs"}
	if !slices.Equal(f.events, want) {
		t.Errorf("events %v, want %v", f.events, want)
	}
	if res.Converted != 1 || res.ConvertFailed != 1 {
		t.Errorf("converted %d, failed %d; want 1 and 1", res.Converted, res.ConvertFailed)
	}
	if !f.labelled(nginx.Config) {
		t.Error("a conversion whose sync failed lost its label")
	}
}

// The overlayfs label is on the config, which records of different targets
// share: the payload's record of an image must not clear the label of the
// same image under a tag that still has to be converted.
func TestMigrationKeepsSharedLabelUntilConverted(t *testing.T) {
	p := digest.FromString("payload multus manifest, uncompressed layers")
	m := digest.FromString("mirrored multus manifest, gzip layers")
	c := digest.FromString("multus config")
	const multus = multusCNI + ":v3.9.3"
	facts := []imageFacts{
		{Name: multus, Target: p, Config: c, OnOverlayfs: true},
		{Name: "registry.local/multus-cni:mirror", Target: m, Config: c, OnOverlayfs: true},
	}
	f := newMigrationFixture(t, facts)
	f.m.unpack = func(context.Context, string) error {
		return errors.New("layer content missing")
	}

	res, err := f.m.run(f.ctx, facts, map[digest.Digest]struct{}{p: {}}, map[string]struct{}{multus: {}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ConvertFailed != 1 {
		t.Errorf("failed %d conversions, want 1", res.ConvertFailed)
	}
	if !f.labelled(c) {
		t.Error("a failed conversion lost its label through the payload record sharing its config")
	}
}

// The anchor goes last: a drop cut short after it would leave its digest
// names, which the next boot no longer sees as superseded, to be converted.
func TestMigrationDropsAliasesBeforeAnchors(t *testing.T) {
	o1, c1 := digest.FromString("old cdi manifest"), digest.FromString("old cdi config")
	const anchor = cdiOperator + ":v1.66.1"
	facts := []imageFacts{
		{Name: anchor, Target: o1, Config: c1, OnOverlayfs: true},
		{Name: cdiOperator + "@" + o1.String(), Target: o1, Config: c1, OnOverlayfs: true},
		{Name: c1.String(), Target: o1, Config: c1, OnOverlayfs: true},
	}
	f := newMigrationFixture(t, facts)

	if _, err := f.m.run(f.ctx, facts, nil, map[string]struct{}{anchor: {}}); err != nil {
		t.Fatal(err)
	}
	if deletes := f.eventsWith("delete "); len(deletes) != 3 || deletes[2] != "delete k8s.io "+anchor {
		t.Errorf("deletes %v, want both digest names before %s", deletes, anchor)
	}
}

// A record whose drop failed keeps its record and its label, and the next
// boot drops it again.
func TestMigrationFailedDropKeepsLabel(t *testing.T) {
	o1, c1 := digest.FromString("old cdi manifest"), digest.FromString("old cdi config")
	const anchor = cdiOperator + ":v1.66.1"
	facts := []imageFacts{
		{Name: anchor, Target: o1, Config: c1, OnOverlayfs: true},
		{Name: c1.String(), Target: o1, Config: c1, OnOverlayfs: true},
	}
	payloadNames := map[string]struct{}{anchor: {}}
	f := newMigrationFixture(t, facts)
	f.deleteErr[anchor] = errors.New("context deadline exceeded")

	res, err := f.m.run(f.ctx, facts, nil, payloadNames)
	if err != nil {
		t.Fatal(err)
	}
	if res.SystemImagesDropped != 1 {
		t.Errorf("dropped %d, want 1", res.SystemImagesDropped)
	}
	if !f.labelled(c1) {
		t.Error("the record whose drop failed lost its label")
	}
	next := f.nextBootFacts(facts)
	if needed, err := f.m.needed(f.ctx, next); err != nil || !needed {
		t.Errorf("failed drop not retried: needed=%v err=%v", needed, err)
	}
	if drop, _ := classifyImages(next, nil, payloadNames); !slices.Equal(drop, []string{anchor}) {
		t.Errorf("next boot drops %v, want %s", drop, anchor)
	}
}

// Converting writes each image's EROFS copy: with an overlayfs snapshot
// still held the node may not have room for both, so nothing is converted
// and the labels bring the next boot back.
func TestMigrationSkipsConversionsWhenSweepLeftSnapshots(t *testing.T) {
	for _, ns := range []string{k8sNamespace, "eve-user-apps"} {
		t.Run(ns, func(t *testing.T) {
			app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest",
				Target: digest.FromString("app manifest"), Config: digest.FromString("app config"),
				OnOverlayfs: true}
			f := newMigrationFixture(t, []imageFacts{app})
			sn := f.overlayfs[ns]
			sn.committed = map[string]string{"held": "", "free": ""}
			sn.removeErr = map[string]error{"held": errors.New("device or resource busy")}

			res, err := f.m.run(f.ctx, []imageFacts{app}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.SnapshotsRemoved != 1 {
				t.Errorf("removed %d snapshots, want 1", res.SnapshotsRemoved)
			}
			if unpacked := f.eventsWith("unpack "); len(unpacked) != 0 || res.Converted+res.ConvertFailed != 0 {
				t.Errorf("converted with a snapshot left: %v, %+v", unpacked, res)
			}
			if !f.labelled(app.Config) {
				t.Error("label cleared with the image not converted")
			}
			if needed, err := f.m.needed(f.ctx, f.nextBootFacts([]imageFacts{app})); err != nil || !needed {
				t.Errorf("next boot skips the migration: needed=%v err=%v", needed, err)
			}
		})
	}
}

// Seen on a device: while the migration swept, something created a child
// of a snapshot the sweep had listed, so that snapshot could not go, and
// the GC that followed removed the child. Whether the space is free is
// decided after the GC, from what is left: the sweep runs again, and the
// images are converted.
func TestMigrationSweepsAgainAfterTheGC(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	f := newMigrationFixture(t, []imageFacts{app})
	sn := f.overlayfs[k8sNamespace]
	sn.committed = map[string]string{"base": ""}
	sn.usage = map[string]int64{"base": 100}
	f.beforeRemove = func(ns, key string) {
		if ns == k8sNamespace && key == "base" && len(f.eventsWith("gc")) == 0 {
			sn.prepared["child"] = "base"
		}
	}
	f.m.gc = func(context.Context) error {
		f.log("gc")
		delete(sn.prepared, "child")
		return nil
	}

	res, err := f.m.run(f.ctx, []imageFacts{app}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"gc", "gc", "unpack " + app.Name}; !slices.Equal(f.eventsWith("gc", "unpack "), want) {
		t.Errorf("events %v, want %v", f.eventsWith("gc", "unpack "), want)
	}
	if res.Converted != 1 || res.SnapshotsRemoved != 1 || res.BytesFreed != 100 {
		t.Errorf("result %+v, want 1 converted and base's 100 bytes counted", res)
	}
}

// A snapshot still held after the second sweep and GC keeps every image
// unconverted, and each one left is logged with what its own Remove said:
// a parent's "has a child" must not hide the child's real error.
func TestMigrationLogsEachSnapshotLeft(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	f := newMigrationFixture(t, []imageFacts{app})
	sn := f.overlayfs[k8sNamespace]
	sn.committed = map[string]string{"base": ""}
	sn.prepared = map[string]string{"ctr": "base"}
	sn.removeErr = map[string]error{"ctr": errors.New("device or resource busy")}
	buf := captureLog(t)

	res, err := f.m.run(f.ctx, []imageFacts{app}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.eventsWith("gc", "unpack "); !slices.Equal(got, []string{"gc", "gc"}) {
		t.Errorf("events %v, want two GC passes and no conversion", got)
	}
	if res.Converted+res.ConvertFailed != 0 || !f.labelled(app.Config) {
		t.Errorf("result %+v, label kept %v: want no conversion and the label kept", res, f.labelled(app.Config))
	}
	lines := strings.Split(buf.String(), "\n")
	for name, want := range map[string][]string{
		"ctr":  {"active", "parent base", "device or resource busy"},
		"base": {"committed", "has a child"},
	} {
		found := false
		for _, l := range lines {
			if strings.Contains(l, "snapshot "+name+" ") {
				found = true
				for _, w := range want {
					if !strings.Contains(l, w) {
						t.Errorf("line for %s lacks %q: %q", name, w, l)
					}
				}
			}
		}
		if !found {
			t.Errorf("%s not logged; log: %q", name, buf.String())
		}
	}
}

// At most 20 of the snapshots left are named, then how many more.
func TestMigrationLogsAtMost20SnapshotsLeft(t *testing.T) {
	f := newMigrationFixture(t, nil)
	sn := f.overlayfs[k8sNamespace]
	sn.removeErr = map[string]error{}
	for i := range 25 {
		name := fmt.Sprintf("s%02d", i)
		sn.committed[name] = ""
		sn.removeErr[name] = errors.New("held")
	}
	buf := captureLog(t)

	if _, err := f.m.run(f.ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), " left: held"); n != 20 {
		t.Errorf("%d snapshots named, want 20; log: %q", n, buf.String())
	}
	if !strings.Contains(buf.String(), "5 more") {
		t.Errorf("the 5 not named are not counted; log: %q", buf.String())
	}
}

// A GC that fails after a sweep that left snapshots ends the attempt: no
// second sweep and no conversion.
func TestMigrationGCFailureAfterHeldSweep(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	f := newMigrationFixture(t, []imageFacts{app})
	sn := f.overlayfs[k8sNamespace]
	sn.committed = map[string]string{"held": ""}
	sn.removeErr = map[string]error{"held": errors.New("device or resource busy")}
	removes := 0
	f.beforeRemove = func(string, string) { removes++ }
	f.m.gc = func(context.Context) error {
		f.log("gc")
		return errors.New("context deadline exceeded")
	}
	buf := captureLog(t)

	res, err := f.m.run(f.ctx, []imageFacts{app}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.eventsWith("gc", "unpack "); !slices.Equal(got, []string{"gc"}) || removes != 1 {
		t.Errorf("events %v after %d removes, want one GC after one sweep", got, removes)
	}
	if res.Converted+res.ConvertFailed != 0 || !f.labelled(app.Config) {
		t.Errorf("result %+v, want no conversion and the label kept", res)
	}
	// What is left is logged on a GC failure too.
	if !strings.Contains(buf.String(), "snapshot held (committed, parent none) left: device or resource busy") {
		t.Errorf("the snapshot left is not logged; log: %q", buf.String())
	}
}

// Without the GC pass, the space of what the migration deleted is still
// taken: nothing is converted and every label stays.
func TestMigrationSkipsConversionsWhenGCFails(t *testing.T) {
	p, cp := digest.FromString("payload multus manifest"), digest.FromString("payload multus config")
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true, EVEDownloaded: true}
	facts := []imageFacts{{Name: multusCNI + ":v3.9.3", Target: p, Config: cp, OnOverlayfs: true}, app}
	f := newMigrationFixture(t, facts)
	f.m.gc = func(context.Context) error {
		f.log("gc")
		return errors.New("context deadline exceeded")
	}

	res, err := f.m.run(f.ctx, facts, map[digest.Digest]struct{}{p: {}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The pin does not wait for the space: it comes before the GC pass.
	if want := []string{"update k8s.io " + app.Name + " labels.io.cri-containerd.pinned", "gc"}; !slices.Equal(f.events, want) {
		t.Errorf("events %v, want %v", f.events, want)
	}
	if res.Converted+res.ConvertFailed != 0 {
		t.Errorf("result %+v, want no conversion", res)
	}
	for _, cfg := range []digest.Digest{cp, app.Config} {
		if !f.labelled(cfg) {
			t.Errorf("config %s lost its label", cfg)
		}
	}
}

// Converting a node from EVE-kvm copies its image records into k8s.io and
// deletes nothing: the kvm apps' snapshots, and the records and containers
// that hold them, would stay on /persist for good. They go before the GC
// pass, and only from their own namespace.
func TestMigrationCleansEveUserApps(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	const ctr = "0123456789abcdef-app.1.1"
	f := newMigrationFixture(t, []imageFacts{app})
	kvmImages := f.images[eveUserAppsNamespace].images
	kvmImages[app.Name] = ctrdimages.Image{Name: app.Name, Target: ocispec.Descriptor{Digest: app.Target}}
	kvmImages["docker.io/library/nginx:1.27"] = ctrdimages.Image{Name: "docker.io/library/nginx:1.27"}
	f.containers[eveUserAppsNamespace][ctr] = containers.Container{ID: ctr, Image: app.Name}
	sn := f.overlayfs[eveUserAppsNamespace]
	sn.committed = map[string]string{"l1": "", "l2": "l1"}
	sn.prepared = map[string]string{ctr: "l2"}
	sn.usage = map[string]int64{"l1": 100, "l2": 200, ctr: 50}
	f.m.gc = func(context.Context) error {
		if n := len(kvmImages) + len(f.containers[eveUserAppsNamespace]) +
			len(sn.committed) + len(sn.prepared); n != 0 {
			t.Errorf("GC with %d %s record(s) or snapshot(s) left", n, eveUserAppsNamespace)
		}
		f.log("gc")
		return nil
	}

	res, err := f.m.run(f.ctx, []imageFacts{app}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := MigrateResult{SystemImagesDropped: 2, SnapshotsRemoved: 3, BytesFreed: 350, Converted: 1}
	if res != want {
		t.Errorf("result = %+v, want %+v", res, want)
	}
	if deletes := f.eventsWith("delete k8s.io "); len(deletes) != 0 {
		t.Errorf("deleted in k8s.io: %v", deletes)
	}
	if _, ok := f.images[k8sNamespace].images[app.Name]; !ok {
		t.Error("the ported k8s.io record of the app was removed")
	}
}

// A node that ran only VMs under EVE-kvm has no overlayfs snapshot at all,
// but pillar recorded an image in eve-user-apps for every content tree, VM
// disks included, and those records would keep every kvm-era blob alive.
// The migration runs for them alone, removes them, and is done.
func TestMigrationCleansEveUserAppsOfVMOnlyNode(t *testing.T) {
	disk := imageFacts{Name: "docker.io/0123456789abcdef-vm-disk:latest",
		Target: digest.FromString("disk manifest"), Config: digest.FromString("disk config")}
	facts := []imageFacts{disk}
	f := newMigrationFixture(t, facts)
	f.images[eveUserAppsNamespace].images[disk.Name] = ctrdimages.Image{Name: disk.Name,
		Target: ocispec.Descriptor{Digest: disk.Target}}

	if needed, err := f.m.needed(f.ctx, facts); err != nil || !needed {
		t.Fatalf("EVE-kvm records not picked up: needed=%v err=%v", needed, err)
	}
	res, err := f.m.run(f.ctx, facts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := (MigrateResult{SystemImagesDropped: 1}); res != want {
		t.Errorf("result = %+v, want %+v", res, want)
	}
	if n := len(f.images[eveUserAppsNamespace].images); n != 0 {
		t.Errorf("%d %s record(s) left", n, eveUserAppsNamespace)
	}
	if _, ok := f.images[k8sNamespace].images[disk.Name]; !ok {
		t.Error("the ported k8s.io record of the disk was removed")
	}
	if needed, err := f.m.needed(f.ctx, f.nextBootFacts(facts)); err != nil || needed {
		t.Errorf("finished migration runs again: needed=%v err=%v", needed, err)
	}
}

// Pillar labels the records of the images it creates eve-downloaded=true
// and pins them; a 17.x pillar did not pin, so kubelet's image GC could
// delete such a PullNever app image for good. The migration pins exactly
// those records, after the drops, and changes nothing else on them.
func TestMigrationPinsAppImages(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true, EVEDownloaded: true}
	// Pulled by kubelet for a ZKS workload: kubelet's to collect.
	zks := imageFacts{Name: "docker.io/library/nginx:1.27", Target: digest.FromString("nginx manifest"),
		Config: digest.FromString("nginx config"), OnOverlayfs: true}
	pinned := imageFacts{Name: "docker.io/fedcba9876543210-app:latest", Target: digest.FromString("pinned manifest"),
		Config: digest.FromString("pinned config"), EVEDownloaded: true, Pinned: true}
	// Superseded, so dropped, whatever it carries.
	oldEBI := imageFacts{Name: ExternalBootImageName + ":17.0.0", Target: digest.FromString("17.x boot image"),
		Config: digest.FromString("17.x boot image config"), OnOverlayfs: true, EVEDownloaded: true}
	facts := []imageFacts{app, zks, pinned, oldEBI}
	f := newMigrationFixture(t, facts)

	if _, err := f.m.run(f.ctx, facts, nil, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"delete k8s.io " + oldEBI.Name,
		"update k8s.io " + app.Name + " labels.io.cri-containerd.pinned",
	}
	if got := f.eventsWith("delete ", "update "); !slices.Equal(got, want) {
		t.Errorf("deletes and updates %v, want %v", got, want)
	}
	got := f.images[k8sNamespace].images[app.Name]
	wantLabels := map[string]string{"io.cri-containerd.image": "managed", "eve-downloaded": "true",
		"io.cri-containerd.pinned": "pinned"}
	if !maps.Equal(got.Labels, wantLabels) || got.Target.Digest != app.Target {
		t.Errorf("app record = %+v, want target %s and labels %v", got, app.Target, wantLabels)
	}
}

// An unpinned app record alone opens the gate, so a pin that failed is
// retried, and the gate closes once it is pinned.
func TestMigrationNeededForUnpinnedAppImage(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), EVEDownloaded: true}
	facts := []imageFacts{app}
	f := newMigrationFixture(t, facts)

	if needed, err := f.m.needed(f.ctx, facts); err != nil || !needed {
		t.Fatalf("unpinned app image not picked up: needed=%v err=%v", needed, err)
	}
	if _, err := f.m.run(f.ctx, facts, nil, nil); err != nil {
		t.Fatal(err)
	}
	if needed, err := f.m.needed(f.ctx, f.nextBootFacts(facts)); err != nil || needed {
		t.Errorf("pinned app image runs the migration again: needed=%v err=%v", needed, err)
	}
}

// A failed pin costs only the pin: it is logged, the conversions still run,
// and the next boot pins again.
func TestMigrationPinFailureDoesNotStopConversions(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true, EVEDownloaded: true}
	facts := []imageFacts{app}
	f := newMigrationFixture(t, facts)
	f.updateErr[app.Name] = errors.New("context deadline exceeded")
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	res, err := f.m.run(f.ctx, facts, nil, nil)
	if err != nil {
		t.Fatalf("a failed pin failed the migration: %v", err)
	}
	if res.Converted != 1 {
		t.Errorf("converted %d, want 1", res.Converted)
	}
	if out := buf.String(); !strings.Contains(out, "WARNING") || !strings.Contains(out, app.Name) {
		t.Errorf("failed pin not logged; log: %q", out)
	}
	if needed, err := f.m.needed(f.ctx, f.nextBootFacts(facts)); err != nil || !needed {
		t.Errorf("failed pin not retried: needed=%v err=%v", needed, err)
	}
}

// unreachableSockets returns, by kind, a containerd socket path nothing
// answers on: one that does not exist, and a stale one, whose listener has
// gone and left the file behind. servingTimeout is shortened for the test.
func unreachableSockets(t *testing.T) map[string]string {
	t.Helper()
	prev := servingTimeout
	servingTimeout = 200 * time.Millisecond
	t.Cleanup(func() { servingTimeout = prev })
	dir := t.TempDir()
	stale := filepath.Join(dir, "stale.sock")
	l, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"missing": filepath.Join(dir, "missing.sock"), "stale": stale}
}

// returnsWithin fails the test unless fn returns within d.
func returnsWithin(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("still blocked after %s", d)
		return nil
	}
}

// IMPORTING's context has no deadline, and containerd's health check
// waits for the connection to become ready: against a dead containerd
// the probe must give up on its own, so that IMPORTING sees the error and
// restarts containerd.
func TestMigrateFromOverlayfsUnreachableContainerd(t *testing.T) {
	for kind, socket := range unreachableSockets(t) {
		t.Run(kind, func(t *testing.T) {
			err := returnsWithin(t, 10*time.Second, func() error {
				_, err := MigrateFromOverlayfs(context.Background(), socket, "testdata/layout", "")
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "containerd not reachable") {
				t.Errorf("err = %v, want containerd not reachable", err)
			}
		})
	}
}

// kube-init holds the upgrade while an overlayfs snapshot is left, so an
// answer that cannot be read must say so, never "none left".
func TestOverlayfsSnapshotsLeftUnreachableContainerd(t *testing.T) {
	for kind, socket := range unreachableSockets(t) {
		t.Run(kind, func(t *testing.T) {
			err := returnsWithin(t, 10*time.Second, func() error {
				_, err := OverlayfsSnapshotsLeft(context.Background(), socket)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "containerd not reachable") {
				t.Errorf("err = %v, want containerd not reachable", err)
			}
		})
	}
}

// stallingSnapshots answers the snapshot walk only once the caller gives up.
type stallingSnapshots struct {
	snapshotsapi.UnimplementedSnapshotsServer
}

func (stallingSnapshots) List(_ *snapshotsapi.ListSnapshotsRequest, stream snapshotsapi.Snapshots_ListServer) error {
	<-stream.Context().Done()
	return stream.Context().Err()
}

// servingHealth reports SERVING, as containerd's health service does.
type servingHealth struct {
	grpc_health_v1.UnimplementedHealthServer
}

func (servingHealth) Check(context.Context, *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
}

// A containerd that passes the health check and then stalls on the walk
// must not hold the caller: the whole call is bounded, and the error says
// the answer is unknown.
func TestOverlayfsSnapshotsLeftStalledWalk(t *testing.T) {
	prev := servingTimeout
	servingTimeout = 300 * time.Millisecond
	t.Cleanup(func() { servingTimeout = prev })
	socket := filepath.Join(t.TempDir(), "containerd.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	grpc_health_v1.RegisterHealthServer(srv, servingHealth{})
	snapshotsapi.RegisterSnapshotsServer(srv, stallingSnapshots{})
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)

	err = returnsWithin(t, 10*time.Second, func() error {
		_, err := OverlayfsSnapshotsLeft(context.Background(), socket)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "walk overlayfs snapshots") {
		t.Errorf("err = %v, want the walk's error", err)
	}
}

// Only an overlayfs snapshot counts: the rest of the migration's gate (a
// record EVE-kvm left, an image still labelled, an unpinned app image) is
// no snapshot an overlayfs release needs.
func TestOverlayfsLeft(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest",
		Target: digest.FromString("m"), Config: digest.FromString("c"), OnOverlayfs: true, EVEDownloaded: true}
	f := newMigrationFixture(t, []imageFacts{app})
	left := func(why string, want bool) {
		t.Helper()
		if got, err := overlayfsLeft(f.ctx, f.m.overlayfs); err != nil || got != want {
			t.Errorf("%s: left=%v err=%v, want %v", why, got, err, want)
		}
	}

	f.images[eveUserAppsNamespace].images[app.Name] = ctrdimages.Image{Name: app.Name}
	left("records and labels, no snapshot", false)
	f.overlayfs[eveUserAppsNamespace].committed["a"] = ""
	left("a snapshot EVE-kvm left", true)
	delete(f.overlayfs[eveUserAppsNamespace].committed, "a")
	f.overlayfs[k8sNamespace].committed["a"] = ""
	left("a snapshot in k8s.io", true)
}

// A containerd that dies mid-migration fails every later unpack at once:
// the loop stops at the first such failure and returns it, so IMPORTING
// restarts containerd instead of going on to registration. The summary
// keeps the counts so far.
func TestMigrationStopsWhenContainerdGoes(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	nginx := imageFacts{Name: "docker.io/library/nginx:1.27", Target: digest.FromString("nginx manifest"),
		Config: digest.FromString("nginx config"), OnOverlayfs: true}
	alpine := imageFacts{Name: "docker.io/library/alpine:3", Target: digest.FromString("alpine manifest"),
		Config: digest.FromString("alpine config"), OnOverlayfs: true}
	facts := []imageFacts{app, nginx, alpine}
	f := newMigrationFixture(t, facts)
	f.m.unpack = func(_ context.Context, name string) error {
		f.log("unpack " + name)
		if name == nginx.Name {
			return fmt.Errorf("apply layer: %w", errdefs.ErrUnavailable)
		}
		return nil
	}

	res, err := f.m.run(f.ctx, facts, nil, nil)
	if !errdefs.IsUnavailable(err) {
		t.Errorf("err = %v, want containerd unavailable", err)
	}
	if got, want := f.eventsWith("unpack "), []string{"unpack " + app.Name, "unpack " + nginx.Name}; !slices.Equal(got, want) {
		t.Errorf("unpacked %v, want %v and nothing after", got, want)
	}
	if res.Converted != 1 || res.ConvertFailed != 1 {
		t.Errorf("result %+v, want 1 converted and 1 failed", res)
	}
	for _, img := range []imageFacts{nginx, alpine} {
		if !f.labelled(img.Config) {
			t.Errorf("%s lost its label", img.Name)
		}
	}
}

// captureLog sends the standard logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// The free space is logged once, before the first conversion: with a
// conversion that runs out of space, the log shows what the migration had.
func TestMigrationLogsFreeSpaceBeforeConverting(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	alpine := imageFacts{Name: "docker.io/library/alpine:3", Target: digest.FromString("alpine manifest"),
		Config: digest.FromString("alpine config"), OnOverlayfs: true}
	facts := []imageFacts{app, alpine}
	f := newMigrationFixture(t, facts)
	f.m.freeSpace = func() (uint64, error) {
		f.log("free")
		return 5 << 30, nil
	}
	buf := captureLog(t)

	if _, err := f.m.run(f.ctx, facts, nil, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"free", "unpack " + app.Name, "unpack " + alpine.Name}
	if got := f.eventsWith("free", "unpack "); !slices.Equal(got, want) {
		t.Errorf("events %v, want %v", got, want)
	}
	if out := buf.String(); !strings.Contains(out, fmt.Sprint(uint64(5<<30))) {
		t.Errorf("free space not logged; log: %q", out)
	}
}

// pillar's upgradeconverter copies eve-user-apps' records into k8s.io and
// then writes its sentinel. Until it has, those records are the only ones
// that keep the EVE-kvm blobs: they stay, and the next boot tries again.
func TestMigrationKeepsEveUserAppsUntilPorted(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	const ctr = "0123456789abcdef-app.1.1"
	facts := []imageFacts{app}
	f := newMigrationFixture(t, facts)
	f.ported = false
	f.images[eveUserAppsNamespace].images[app.Name] = ctrdimages.Image{Name: app.Name,
		Target: ocispec.Descriptor{Digest: app.Target}}
	f.containers[eveUserAppsNamespace][ctr] = containers.Container{ID: ctr, Image: app.Name}
	buf := captureLog(t)

	res, err := f.m.run(f.ctx, facts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.eventsWith("delete eve-user-apps ", "delete-container "); len(got) != 0 {
		t.Errorf("deleted before the port: %v", got)
	}
	if res.SystemImagesDropped != 0 || res.Converted != 1 {
		t.Errorf("result %+v, want nothing dropped and the app converted", res)
	}
	if n := strings.Count(buf.String(), eveUserAppsNamespace); n != 1 {
		t.Errorf("%d log lines name %s, want 1; log: %q", n, eveUserAppsNamespace, buf.String())
	}
	if needed, err := f.m.needed(f.ctx, f.nextBootFacts(facts)); err != nil || !needed {
		t.Errorf("next boot skips the migration: needed=%v err=%v", needed, err)
	}

	f.ported = true
	if _, err := f.m.run(f.ctx, f.nextBootFacts(facts), nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(f.images[eveUserAppsNamespace].images) + len(f.containers[eveUserAppsNamespace]); n != 0 {
		t.Errorf("%d %s record(s) left after the port", n, eveUserAppsNamespace)
	}
}

// With a join in flight, the join watchdog reboots a node that makes no
// progress for five minutes; each image the migration finishes is
// progress.
func TestMigrationReportsProgressPerImage(t *testing.T) {
	app := imageFacts{Name: "docker.io/0123456789abcdef-app:latest", Target: digest.FromString("app manifest"),
		Config: digest.FromString("app config"), OnOverlayfs: true}
	nginx := imageFacts{Name: "docker.io/library/nginx:1.27", Target: digest.FromString("nginx manifest"),
		Config: digest.FromString("nginx config"), OnOverlayfs: true}
	facts := []imageFacts{app, nginx}
	f := newMigrationFixture(t, facts)
	f.m.unpack = func(_ context.Context, name string) error {
		f.log("unpack " + name)
		if name == app.Name {
			return errors.New("layer content missing")
		}
		return nil
	}
	f.m.progress = func(stage string) { f.log("progress " + stage) }

	if _, err := f.m.run(f.ctx, facts, nil, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"unpack " + app.Name, "progress image conversion 1/2",
		"unpack " + nginx.Name, "progress image conversion 2/2"}
	if got := f.eventsWith("unpack ", "progress "); !slices.Equal(got, want) {
		t.Errorf("events %v, want %v", got, want)
	}
}

// An image whose config cannot be read is left alone, and said so only
// on a boot that migrates: on every other boot the gate stays shut and
// nothing is logged.
func TestMigrationLogsUnreadableImagesWhenItRuns(t *testing.T) {
	f := newMigrationFixture(t, nil)
	f.m.unreadable = []string{"docker.io/library/broken:1: read config: content digest sha256:00: not found"}
	buf := captureLog(t)

	if needed, err := f.m.needed(f.ctx, nil); err != nil || needed {
		t.Fatalf("needed=%v err=%v, want false", needed, err)
	}
	if buf.Len() != 0 {
		t.Errorf("logged with the gate shut: %q", buf.String())
	}
	if _, err := f.m.run(f.ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "WARNING") || !strings.Contains(out, "docker.io/library/broken:1") {
		t.Errorf("unreadable image not logged; log: %q", out)
	}
}

// A digest name whose drop failed keeps its image's tags, so the next boot
// still sees them as superseded and drops them all, rather than converting
// the digest name left alone. That matters for a tag that registration
// does not create again, such as an older release's external-boot-image.
func TestMigrationKeepsTagsWhenADigestNameStays(t *testing.T) {
	b1, cb := digest.FromString("17.x boot image manifest"), digest.FromString("17.x boot image config")
	tag := ExternalBootImageName + ":17.0.0"
	alias := ExternalBootImageName + "@" + b1.String()
	facts := []imageFacts{
		{Name: tag, Target: b1, Config: cb, OnOverlayfs: true},
		{Name: alias, Target: b1, Config: cb, OnOverlayfs: true},
	}
	f := newMigrationFixture(t, facts)
	f.deleteErr[alias] = errors.New("context deadline exceeded")

	res, err := f.m.run(f.ctx, facts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.SystemImagesDropped != 0 {
		t.Errorf("dropped %d, want 0", res.SystemImagesDropped)
	}
	if _, ok := f.images[k8sNamespace].images[tag]; !ok {
		t.Errorf("%s dropped while its digest name stays", tag)
	}
	next := f.nextBootFacts(facts)
	drop, convert := classifyImages(next, nil, nil)
	if !slices.Equal(drop, []string{alias, tag}) || len(convert) != 0 {
		t.Errorf("next boot drops %v and converts %v, want both dropped", drop, convert)
	}
}

// The summary counts the containers deleted, not those listed.
func TestMigrationCountsDeletedContainers(t *testing.T) {
	f := newMigrationFixture(t, nil)
	f.containers[eveUserAppsNamespace]["a"] = containers.Container{ID: "a"}
	f.containers[eveUserAppsNamespace]["b"] = containers.Container{ID: "b"}
	f.ctrDeleteErr = map[string]error{"b": errors.New("context deadline exceeded")}
	buf := captureLog(t)

	if _, err := f.m.run(f.ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "deleted 1 container(s)") {
		t.Errorf("want 1 container counted as deleted; log: %q", out)
	}
}

func TestDialContainerdUnreachable(t *testing.T) {
	for kind, socket := range unreachableSockets(t) {
		t.Run(kind, func(t *testing.T) {
			err := returnsWithin(t, 10*time.Second, func() error {
				cc, err := DialContainerd(context.Background(), socket)
				if err == nil {
					_ = cc.Close()
				}
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "health check") {
				t.Errorf("err = %v, want a failed health check", err)
			}
		})
	}
}
