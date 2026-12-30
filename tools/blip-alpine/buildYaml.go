// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type buildYAML struct {
	Image string `yaml:"image"`
	Org   string `yaml:"org"`
}

func parseBuildYaml(path string) *buildYAML {
	bs, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	var by buildYAML

	if err := yaml.Unmarshal(bs, &by); err != nil {
		panic(fmt.Errorf("%s: %w", path, err))
	}

	return &by
}
