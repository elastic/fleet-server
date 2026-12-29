// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build requirefips

package fleet

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateEnv_FIPSEnabled(t *testing.T) {
	for _, godebug := range []string{"fips140=on", "fips140=only"} {
		t.Run(godebug, func(t *testing.T) {
			out, err := runValidateEnv(t, godebug)
			require.NoError(t, err, out)
		})
	}
}

func TestValidateEnv_FIPSDisabled(t *testing.T) {
	out, err := runValidateEnv(t, "fips140=off")
	require.Error(t, err, out)
	assert.Contains(t, out, "fips disabled")
}
