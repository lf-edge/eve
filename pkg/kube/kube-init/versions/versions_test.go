// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"os"
	"reflect"
	"strings"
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

// TestShippedManifests checks that the kube container ships the
// component manifests of these versions: kube-init and update-component
// apply them from /etc by these names, and each one names its own
// version's image, or, for a CR, comes from that version's release.
func TestShippedManifests(t *testing.T) {
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	copied := func(file string) bool {
		for _, line := range strings.Split(string(dockerfile), "\n") {
			if strings.HasPrefix(line, "COPY "+file+" ") {
				return true
			}
		}
		return false
	}
	for file, image := range map[string]string{
		"kubevirt-operator.yaml":             "virt-operator:" + KubeVirt,
		"kubevirt-cr-" + KubeVirt + ".yaml":  "/" + KubeVirt + "/kubevirt-cr.yaml",
		"cdi-operator-" + CDI + ".yaml":      "cdi-operator:" + CDI,
		"cdi-cr-" + CDI + ".yaml":            "/" + CDI + "/cdi-cr.yaml",
		"lh-cfg-" + Longhorn + ".yaml":       "longhorn-manager:" + Longhorn,
		"lh-uninstall-" + Longhorn + ".yaml": "longhorn-manager:" + Longhorn,
	} {
		data, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Error(err)
			continue
		}
		if !strings.Contains(string(data), image) {
			t.Errorf("%s does not name %s", file, image)
		}
		if !copied(file) {
			t.Errorf("Dockerfile does not copy %s", file)
		}
	}
}
