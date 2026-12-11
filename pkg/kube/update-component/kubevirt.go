// Copyright (c) 2025 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kvv1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"
)

const (
	kubevirtNamespace                = "kubevirt"
	compKubevirtDeploymentOperator   = "virt-operator"
	compKubevirtDeploymentController = "virt-controller"
)

type kubevirtComponent struct {
	commonComponent
}

// getKubeVirt reads the KubeVirt CR.
func getKubeVirt() (*kvv1.KubeVirt, error) {
	kubeConfig, err := GetKubeConfig()
	if err != nil {
		return nil, fmt.Errorf("can't get kubeconfig %v", err)
	}
	kvClient, err := kubecli.GetKubevirtClientFromRESTConfig(kubeConfig)
	if err != nil {
		return nil, fmt.Errorf("can't get kubevirt client %v", err)
	}
	kv, err := kvClient.KubeVirt(kubevirtNamespace).Get(context.Background(), "kubevirt", metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("can't fetch kubevirt %v", err)
	}
	return kv, nil
}

// GetVersion returns the version KubeVirt has rolled out. The operator
// version moves as soon as the new operator runs, before the rollout.
func (ctx *kubevirtComponent) GetVersion() (string, error) {
	kv, err := getKubeVirt()
	if err != nil {
		return "", err
	}
	return kubevirtVersion(kv), nil
}

func kubevirtVersion(kv *kvv1.KubeVirt) string {
	if kv.Status.ObservedKubeVirtVersion != "" {
		return kv.Status.ObservedKubeVirtVersion
	}
	return kv.Status.OperatorVersion
}

// Applied reports whether virt-operator already deploys version, that is
// an earlier run applied its manifest before the rollout completed.
func (ctx *kubevirtComponent) Applied(version string) (bool, error) {
	kv, err := getKubeVirt()
	if err != nil {
		return false, err
	}
	return kv.Status.TargetKubeVirtVersion == version, nil
}

func (ctx *kubevirtComponent) UpgradeSupported(sourceVer string, destVer string) error {
	return kubevirtUpgradeAllowed(sourceVer, destVer, validatedKubevirtSteps)
}

func (ctx *kubevirtComponent) Uptime(version string) (time.Time, error) {
	cs := ctx.cs
	lowestRdyTime := time.Time{}
	selector := "kubevirt.io=" + compKubevirtDeploymentController
	pods, err := cs.CoreV1().Pods(kubevirtNamespace).List(context.Background(), metav1.ListOptions{
		LabelSelector: selector,
	})
	if pods == nil || err != nil {
		return lowestRdyTime, fmt.Errorf("failed to get pods by selector %s: %v", selector, err)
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
		return lowestRdyTime, fmt.Errorf("failed to get uptime for kubevirt deployment/%s", compKubevirtDeploymentController)
	}

	return lowestRdyTime, nil
}

// Ready reports whether KubeVirt has completed its rollout at version.
func (ctx *kubevirtComponent) Ready(version string) error {
	kv, err := getKubeVirt()
	if err != nil {
		return err
	}
	return kubevirtReady(kv, version)
}

// kubevirtReady checks the CR status that virt-operator sets once every
// component runs at the target version. During a rollout the phase stays
// Deployed and Degraded is true with reason UpdateInProgress.
func kubevirtReady(kv *kvv1.KubeVirt, version string) error {
	st := kv.Status
	if st.ObservedKubeVirtVersion != version {
		return fmt.Errorf("kubevirt is at version %q, not %s",
			st.ObservedKubeVirtVersion, version)
	}
	if st.TargetDeploymentID == "" || st.ObservedDeploymentID != st.TargetDeploymentID {
		return fmt.Errorf("kubevirt rollout to %s is not complete", version)
	}
	if st.Phase != kvv1.KubeVirtPhaseDeployed {
		return fmt.Errorf("kubevirt phase is %q", st.Phase)
	}
	want := []struct {
		t      kvv1.KubeVirtConditionType
		status corev1.ConditionStatus
	}{
		{kvv1.KubeVirtConditionAvailable, corev1.ConditionTrue},
		{kvv1.KubeVirtConditionProgressing, corev1.ConditionFalse},
		{kvv1.KubeVirtConditionDegraded, corev1.ConditionFalse},
	}
	for _, w := range want {
		c := kubevirtCondition(st.Conditions, w.t)
		if c == nil {
			return fmt.Errorf("kubevirt has no condition %s", w.t)
		}
		if c.Status != w.status {
			return fmt.Errorf("kubevirt condition %s is %s, reason %s",
				w.t, c.Status, c.Reason)
		}
	}
	return nil
}

func kubevirtCondition(conds []kvv1.KubeVirtCondition,
	t kvv1.KubeVirtConditionType) *kvv1.KubeVirtCondition {
	for i := range conds {
		if conds[i].Type == t {
			return &conds[i]
		}
	}
	return nil
}

func (ctx *kubevirtComponent) UpgradeStart(version string) error {
	yamlPath := "/etc/kubevirt-operator.yaml"
	return ctx.KubectlApply(yamlPath)
}
