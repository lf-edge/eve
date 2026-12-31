// Copyright (c) 2025 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Masterminds/semver"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	cdiNamespace              = "cdi"
	compCdiDeploymentOperator = "cdi-operator"
	cdiCRName                 = "cdi"
	cdiOperatorVersionEnv     = "OPERATOR_VERSION"
	// cdiOperatorReleaseURLFmt is the release copy of a CDI version's
	// operator manifest, used only when the kube container does not
	// ship that version.
	cdiOperatorReleaseURLFmt = "https://github.com/kubevirt/containerized-data-importer/releases/download/%s/cdi-operator.yaml"
)

// cdiOperatorPathFmt is where the kube container ships the CDI operator
// manifest of the version it targets.
var cdiOperatorPathFmt = "/etc/cdi-operator-%s.yaml"

// cdiOperatorManifest returns the CDI operator manifest of version: the
// copy the kube container ships, or the release's for a version it does
// not ship, such as one installed apart from an EVE update.
func cdiOperatorManifest(version string) string {
	path := fmt.Sprintf(cdiOperatorPathFmt, version)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return fmt.Sprintf(cdiOperatorReleaseURLFmt, version)
	}
	return path
}

type cdiComponent struct {
	commonComponent
}

// ConfiguredVersion returns the version in the cdi-operator Deployment,
// the one the manifest applied last asks for.
func (ctx *cdiComponent) ConfiguredVersion() (string, error) {
	dep, err := ctx.cs.AppsV1().Deployments(cdiNamespace).
		Get(context.Background(), compCdiDeploymentOperator, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("failed to get cdi deployment/%s: %v", compCdiDeploymentOperator, err)
	}
	return containerEnv(dep.Spec.Template.Spec.Containers, cdiOperatorVersionEnv), nil
}

// DeployedVersion returns the version the CDI operator reports as
// observed in the CDI CR, "" before its first deployment completes. Like
// KubeVirt's, it keeps the old version until a rollout completes. A
// missing CR is an error, not "": kube-init applies the operator before
// the CR, and a pass must wait for the CR rather than resume without it.
func (ctx *cdiComponent) DeployedVersion() (string, error) {
	kvClient, err := kubevirtClient()
	if err != nil {
		return "", err
	}
	cr, err := kvClient.CdiClient().CdiV1beta1().CDIs().
		Get(context.Background(), cdiCRName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("failed to get cdi/%s: %v", cdiCRName, err)
	}
	return cr.Status.ObservedVersion, nil
}

func (ctx *cdiComponent) UpgradeSupported(sourceVer string, destVer string) error {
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

func (ctx *cdiComponent) Uptime(version string) (time.Time, error) {
	cs := ctx.cs
	cdiDeployment, err := cs.AppsV1().Deployments(cdiNamespace).Get(context.Background(), compCdiDeploymentOperator, metav1.GetOptions{})
	if cdiDeployment == nil || err != nil {
		return time.Time{}, fmt.Errorf("failed to get cdi deployment/%s: %v", compCdiDeploymentOperator, err)
	}
	for _, condition := range cdiDeployment.Status.Conditions {
		if condition.Reason == "MinimumReplicasAvailable" && condition.Status == v1.ConditionTrue {
			return condition.LastTransitionTime.Time, nil
		}
	}
	return time.Time{}, fmt.Errorf("failed to get uptime for cdi deployment/%s", compCdiDeploymentOperator)
}

func (ctx *cdiComponent) Ready(version string) error {
	cs := ctx.cs
	cdiDeployment, err := cs.AppsV1().Deployments(cdiNamespace).Get(context.Background(), compCdiDeploymentOperator, metav1.GetOptions{})
	if cdiDeployment == nil || err != nil {
		return fmt.Errorf("failed to get deployment/%s: %v", compCdiDeploymentOperator, err)
	}
	for _, cdiContainer := range cdiDeployment.Spec.Template.Spec.Containers {
		imageTagParts := strings.Split(cdiContainer.Image, ":")
		imageVersion := imageTagParts[len(imageTagParts)-1]
		if version != imageVersion {
			return fmt.Errorf("CDI not yet online at version: %s", version)
		}
	}
	if cdiDeployment.Status.ReadyReplicas != cdiDeployment.Status.Replicas {
		return fmt.Errorf("insufficient cdi readiness for deployment: %s", compCdiDeploymentOperator)
	}
	deployed, err := ctx.DeployedVersion()
	if err != nil {
		return err
	}
	if deployed != version {
		return fmt.Errorf("cdi has deployed version %q, not %s", deployed, version)
	}
	return nil
}

func (ctx *cdiComponent) UpgradeStart(version string) error {
	return ctx.KubectlApply(cdiOperatorManifest(version))
}
