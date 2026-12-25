// Copyright (c) 2025 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Masterminds/semver"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	multusNamespace     = "kube-system"
	compMultusDaemonset = "kube-multus-ds"
)

type multusComponent struct {
	commonComponent
}

func (ctx *multusComponent) daemonSet() (*appsv1.DaemonSet, error) {
	ds, err := ctx.cs.AppsV1().DaemonSets(multusNamespace).
		Get(context.Background(), compMultusDaemonset, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get daemonset/%s: %v", compMultusDaemonset, err)
	}
	return ds, nil
}

// multusVersion returns the image tag of the multus DaemonSet spec.
func multusVersion(ds *appsv1.DaemonSet) (string, error) {
	containers := ds.Spec.Template.Spec.Containers
	if len(containers) == 0 {
		return "", fmt.Errorf("daemonset/%s has no containers", ds.Name)
	}
	imageParts := strings.Split(containers[0].Image, ":")
	if len(imageParts) < 2 {
		return "", fmt.Errorf("failed to parse multus image: %v", containers[0].Image)
	}
	return imageParts[len(imageParts)-1], nil
}

// ConfiguredVersion returns the image tag in the multus DaemonSet spec.
func (ctx *multusComponent) ConfiguredVersion() (string, error) {
	ds, err := ctx.daemonSet()
	if err != nil {
		return "", err
	}
	return multusVersion(ds)
}

// DeployedVersion is the configured version: multus has no operator that
// records a rollout. Ready checks that every pod runs it.
func (ctx *multusComponent) DeployedVersion() (string, error) {
	return ctx.ConfiguredVersion()
}

func (ctx *multusComponent) UpgradeSupported(sourceVer string, destVer string) error {
	destV, err := semver.NewVersion(destVer)
	if err != nil {
		return err
	}
	c, err := semver.NewConstraint(">=" + sourceVer)
	if err != nil {
		return err
	}
	if !c.Check(destV) {
		return fmt.Errorf("version constraints deny %s->%s", sourceVer, destVer)
	}
	return nil
}

func (ctx *multusComponent) Uptime(version string) (time.Time, error) {
	cs := ctx.cs
	lowestRdyTime := time.Time{}
	pods, err := cs.CoreV1().Pods(multusNamespace).List(context.Background(), metav1.ListOptions{
		LabelSelector: "app=multus",
	})
	if pods == nil || err != nil {
		return lowestRdyTime, fmt.Errorf("failed to get pods by selector %s: %v", "app=multus", err)
	}

	for _, pod := range pods.Items {
		for _, condition := range pod.Status.Conditions {
			if condition.Type == "Ready" && condition.Status == "True" {
				if condition.LastTransitionTime.Time.After(lowestRdyTime) {
					lowestRdyTime = condition.LastTransitionTime.Time
				}
			}
		}
	}
	if time.Time.IsZero(lowestRdyTime) {
		return lowestRdyTime, fmt.Errorf("failed to get uptime for app=multus pods")
	}
	return lowestRdyTime, nil
}

// Ready reports whether every multus pod runs version and is ready.
func (ctx *multusComponent) Ready(version string) error {
	ds, err := ctx.daemonSet()
	if err != nil {
		return err
	}
	return multusReady(ds, version)
}

func multusReady(ds *appsv1.DaemonSet, version string) error {
	running, err := multusVersion(ds)
	if err != nil {
		return err
	}
	st := ds.Status
	switch {
	case running != version:
		return fmt.Errorf("multus is at version %s, not %s", running, version)
	case st.ObservedGeneration < ds.Generation || st.UpdatedNumberScheduled != st.DesiredNumberScheduled:
		return fmt.Errorf("multus rollout to %s is not complete", version)
	case st.NumberReady != st.DesiredNumberScheduled:
		return fmt.Errorf("insufficient multus readiness for daemonset %s", compMultusDaemonset)
	}
	return nil
}

func (ctx *multusComponent) UpgradeStart(version string) error {
	// Lookup table for custom multus yaml from version string to absolute file path in kube service container
	var multusInstallYamlTable = map[string]string{
		"v3.9.3": "/etc/multus-daemonset-new.yaml",
	}
	return ctx.KubectlApply(multusInstallYamlTable[version])
}
