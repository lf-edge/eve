// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetest

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// kubeEventsTimeout bounds the kubectl call that lists the cluster's events.
const kubeEventsTimeout = 2 * time.Minute

// KubeEvent is one event of the device's Kubernetes cluster.
type KubeEvent struct {
	Namespace string
	// Object is the name of the object the event is about, such as a pod.
	Object  string
	Reason  string
	Message string
	// At is the event's last occurrence, else its event time, else its
	// creation, by the device's clock.
	At time.Time
}

// KubeEventsSince returns the cluster's events that last happened at or
// after since, by the device's clock. Events outlive a reboot in the cluster
// for their time to live (an hour by default), so since is how a test leaves
// out an earlier boot's.
func (d *EdgeDevice) KubeEventsSince(since time.Time) ([]KubeEvent, error) {
	stdout, _, err := d.RunShellScript(
		`eve exec kube kubectl get events -A -o json`, kubeEventsTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("listing events: %w", err)
	}
	return parseKubeEvents(stdout, since)
}

// parseKubeEvents returns the events of a `kubectl get events -o json` list
// that last happened at or after since.
func parseKubeEvents(stdout string, since time.Time) ([]KubeEvent, error) {
	var list struct {
		Items []struct {
			Reason         string `json:"reason"`
			Message        string `json:"message"`
			LastTimestamp  string `json:"lastTimestamp"`
			EventTime      string `json:"eventTime"`
			InvolvedObject struct {
				Name string `json:"name"`
			} `json:"involvedObject"`
			Metadata struct {
				Namespace         string `json:"namespace"`
				CreationTimestamp string `json:"creationTimestamp"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(stdout), &list); err != nil {
		return nil, fmt.Errorf("parsing events: %w", err)
	}
	var events []KubeEvent
	for _, ev := range list.Items {
		stamp := ev.LastTimestamp
		if stamp == "" {
			stamp = ev.EventTime
		}
		if stamp == "" {
			stamp = ev.Metadata.CreationTimestamp
		}
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return nil, fmt.Errorf("parsing the time %q of a %s event: %w", stamp, ev.Reason, err)
		}
		if at.Before(since) {
			continue
		}
		events = append(events, KubeEvent{
			Namespace: ev.Metadata.Namespace,
			Object:    ev.InvolvedObject.Name,
			Reason:    ev.Reason,
			Message:   ev.Message,
			At:        at,
		})
	}
	return events, nil
}

// ImagePullsSince returns every image pull kubelet started at or after since,
// as "namespace/pod: message". EVE-K ships the images of its system pods, and
// pillar hands an app its image, so a pull means an image the node does not
// have and fetches from a registry.
func (d *EdgeDevice) ImagePullsSince(since time.Time) ([]string, error) {
	events, err := d.KubeEventsSince(since)
	if err != nil {
		return nil, err
	}
	return imagePulls(events), nil
}

// imagePulls returns the image pulls among events, as ImagePullsSince does.
func imagePulls(events []KubeEvent) []string {
	var pulls []string
	for _, ev := range events {
		if ev.Reason == "Pulling" {
			pulls = append(pulls, fmt.Sprintf("%s/%s: %s",
				ev.Namespace, ev.Object, strings.TrimSpace(ev.Message)))
		}
	}
	return pulls
}
