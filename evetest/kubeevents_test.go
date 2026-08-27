// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetest

import (
	"testing"
	"time"
)

const kubeEventsJSON = `{"items":[
 {"reason":"Pulling","message":"Pulling image \"rancher/mirrored-pause:3.6\"",
  "lastTimestamp":"2026-12-22T12:00:00Z","involvedObject":{"name":"coredns-1"},
  "metadata":{"namespace":"kube-system","creationTimestamp":"2026-12-22T12:00:00Z"}},
 {"reason":"Pulling","message":"Pulling image \"quay.io/kubevirt/virt-api:v1.8.4\"",
  "eventTime":"2026-12-22T13:00:00.000001Z","involvedObject":{"name":"virt-api-1"},
  "metadata":{"namespace":"kubevirt","creationTimestamp":"2026-12-22T13:00:00Z"}},
 {"reason":"Pulled","message":"Container image already present on machine",
  "involvedObject":{"name":"longhorn-manager-1"},
  "metadata":{"namespace":"longhorn-system","creationTimestamp":"2026-12-22T13:30:00Z"}}
]}`

// TestParseKubeEvents: an event's time is its last occurrence, else its event
// time, else its creation, and only those at or after since are returned.
func TestParseKubeEvents(t *testing.T) {
	since := time.Date(2026, 12, 22, 12, 30, 0, 0, time.UTC)
	events, err := parseKubeEvents(kubeEventsJSON, since)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Object != "virt-api-1" || events[1].Object != "longhorn-manager-1" {
		t.Fatalf("events since %v = %+v, want virt-api-1 and longhorn-manager-1", since, events)
	}
	if !events[1].At.Equal(time.Date(2026, 12, 22, 13, 30, 0, 0, time.UTC)) {
		t.Errorf("an event with only a creation time is at %v", events[1].At)
	}
	pulls := imagePulls(events)
	want := `kubevirt/virt-api-1: Pulling image "quay.io/kubevirt/virt-api:v1.8.4"`
	if len(pulls) != 1 || pulls[0] != want {
		t.Errorf("image pulls = %q, want [%q]", pulls, want)
	}
	all, err := parseKubeEvents(kubeEventsJSON, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(imagePulls(all)) != 2 {
		t.Errorf("all image pulls = %q, want two", imagePulls(all))
	}
}
