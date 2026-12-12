// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !requirefips

package fleet

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestValidateEnv ensures that builds that are not FIPS-capable start with any fips140 setting.
func TestValidateEnv(t *testing.T) {
	tests := []struct {
		name    string
		godebug string
	}{
		{name: "default", godebug: ""},
		{name: "fips140=off", godebug: "fips140=off"},
		{name: "fips140=on", godebug: "fips140=on"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runValidateEnv(t, tc.godebug)
			require.NoError(t, err, out)
		})
	}
}
