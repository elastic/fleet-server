// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package fleet

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// envValidateEnvHelper marks a test process as the child started by runValidateEnv.
const envValidateEnvHelper = "FLEET_SERVER_TEST_VALIDATE_ENV_HELPER"

// TestValidateEnvHelper is not a test by itself.
// It is the body of the child process started by runValidateEnv, and fails if validateEnv returns an error.
func TestValidateEnvHelper(t *testing.T) {
	if os.Getenv(envValidateEnvHelper) != "1" {
		t.Skip("only runs in the child process started by runValidateEnv")
	}
	require.NoError(t, validateEnv())
}

// runValidateEnv runs validateEnv in a child process that has GODEBUG set to godebug, or unset if godebug is empty.
// A child process is needed because the Go runtime reads the fips140 setting once, when the process starts.
// It returns the combined output of the child, and a non-nil error if validateEnv failed.
func runValidateEnv(t *testing.T, godebug string) (string, error) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestValidateEnvHelper$")
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GODEBUG=")
	})
	cmd.Env = append(cmd.Env, envValidateEnvHelper+"=1")
	if godebug != "" {
		cmd.Env = append(cmd.Env, "GODEBUG="+godebug)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
