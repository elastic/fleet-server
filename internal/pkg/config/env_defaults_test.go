// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package config

import (
	"io"
	"io/fs"
	"math"
	"reflect"
	"strings"
	"testing"

	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goyaml "gopkg.in/yaml.v3"
)

func TestLoadLimits(t *testing.T) {
	testCases := []struct {
		Name                 string
		ConfiguredAgentLimit int
		ExpectedAgentLimit   int
	}{
		{"default", -1, math.MaxInt},
		{"few agents", 5, 500},
		{"512", 512, 1000},
		{"lte2500 lower bound", 1001, 2500},
		{"lesser bound", 5001, 10000},
		{"upper bound", 10000, 10000},
		{"above max", 40001, math.MaxInt},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			log := testlog.SetLogger(t)
			zerolog.DefaultContextLogger = &log
			l := loadLimits(&log, &Input{Server: Server{Limits: ServerLimits{MaxAgents: tc.ConfiguredAgentLimit}}})

			require.Equal(t, tc.ExpectedAgentLimit, l.Agents.Max)
		})
	}
}

func TestLoadLimitsMaxAgentsPrecedence(t *testing.T) {
	log := testlog.SetLogger(t)
	in := memInput(Runtime{MemoryLimit: 4096 * mib})
	in.Server.Limits.MaxAgents = 2500

	l := loadLimits(&log, in)

	assert.Equal(t, int64(2500), l.Server.CheckinLimit.Max)
	assert.Equal(t, 7000, l.Server.MaxConnections)
}

func TestEnvLimitsClone(t *testing.T) {
	size := uint64(100)
	l := defaultEnvLimits()
	l.Server.MaxFileStorageByteSize = &size
	want := *l.Server
	wantCache := *l.Cache

	c := l.clone()
	c.Server.CheckinLimit.Max = 1
	*c.Server.MaxFileStorageByteSize = 1
	c.Cache.MaxCost = 1

	require.Equal(t, want, *l.Server, "changing the clone changed the server limits")
	require.Equal(t, uint64(100), *l.Server.MaxFileStorageByteSize, "changing the clone changed max_file_storage_size")
	require.Equal(t, wantCache, *l.Cache, "changing the clone changed the cache limits")
}

// TestDefaultLimitsYAML keys verifies that all embedded .yml files have keys that match go struct tags.
// A typo in a yml key, e.g. "pgp_retieval_limit" instead of "pgp_retrieval_limit" causes a test failure.
func TestDefaultLimitsYAMLKeys(t *testing.T) {
	rt := reflect.TypeFor[serverLimitDefaults]()
	validTags := make([]string, 0, rt.NumField())
	for field := range rt.Fields() {
		if tag := field.Tag.Get("config"); tag != "" {
			validTags = append(validTags, tag)
		}
	}

	require.NotEmpty(t, defaults, "embedded defaults should be loaded")
	err := fs.WalkDir(defaultsFS, ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}

		name := strings.TrimSuffix(strings.TrimPrefix(path, "defaults/"), "_limits.yml")
		t.Run(name, func(t *testing.T) {
			f, err := defaultsFS.Open(path)
			require.NoError(t, err)
			data, err := io.ReadAll(f)
			require.NoError(t, err)

			var raw map[string]any
			require.NoError(t, goyaml.Unmarshal(data, &raw))

			require.Containsf(t, raw, "server_limits", "%s does not contain server_limits attribute", path)
			serverLimits, ok := raw["server_limits"].(map[string]any)
			require.Truef(t, ok, "server_limits in %s is not type map[string]any detected type: %T", path, raw["server_limits"])

			for key := range serverLimits {
				assert.Contains(t, validTags, key, "YAML key %q in %s has no matching config struct tag on serverLimitDefaults", key, path)
			}
		})
		return nil
	})
	require.NoError(t, err)
}
