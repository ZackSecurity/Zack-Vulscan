// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package util

import (
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Fingerprint struct {
	Name  string
	Rules []string
}

func LoadFingerprints(path string) ([]Fingerprint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var raw map[string][]string
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	var fps []Fingerprint
	for name, rules := range raw {
		fps = append(fps, Fingerprint{
			Name:  name,
			Rules: rules,
		})
	}
	return fps, nil
}

type blacklistFile struct {
	Blacklist []string `yaml:"blacklist"`
}

// LoadIDList reads a newline-separated list of template IDs, ignoring blank
// lines and lines starting with '#'.
func LoadIDList(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ids = append(ids, line)
	}
	return ids, nil
}

func LoadBlacklist(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var raw blacklistFile
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	bl := make(map[string]bool)
	for _, item := range raw.Blacklist {
		bl[strings.ToLower(item)] = true
	}
	return bl, nil
}
