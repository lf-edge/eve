// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"os"
	"reflect"
	"testing"

	"sigs.k8s.io/yaml"
)

// TestExpectedVersionsFile checks that the versions file the kube
// container ships matches the consts here.
func TestExpectedVersionsFile(t *testing.T) {
	data, err := os.ReadFile("../../update-component/expected_versions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"k3s":      K3s,
		"multus":   Multus,
		"kubevirt": KubeVirt,
		"cdi":      CDI,
		"longhorn": Longhorn,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expected_versions.yaml = %v, want %v", got, want)
	}
}
