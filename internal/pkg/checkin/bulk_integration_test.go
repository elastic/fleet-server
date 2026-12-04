// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package checkin

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/sqn"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLocalMetadataReplacesRemovedFields verifies that a key the agent no longer sends in local_metadata
// (for example after a downgrade) is removed from the stored document, and that other fields are kept.
func TestLocalMetadataReplacesRemovedFields(t *testing.T) {
	ctx := testlog.SetLogger(t).WithContext(t.Context())

	// The agent ID is unique, so the index is not cleaned afterwards.
	index := dl.FleetAgents
	bulker := ftesting.SetupBulk(ctx, t)
	agentID := uuid.Must(uuid.NewV7()).String()

	const oldTS = "2020-01-01T00:00:00Z"
	initialDoc, err := json.Marshal(model.Agent{
		Active:               true,
		Agent:                &model.AgentMetadata{ID: agentID, Version: "9.4.0"},
		EnrolledAt:           oldTS,
		LastCheckin:          oldTS,
		LastCheckinStatus:    "online",
		LastCheckinMessage:   "old message",
		UpdatedAt:            oldTS,
		PolicyID:             "policy-1",
		Tags:                 []string{"tag-1"},
		Components:           json.RawMessage(`[{"id":"old-component"}]`),
		UserProvidedMetadata: json.RawMessage(`{"owner":"team-a"}`),
		LocalMetadata:        json.RawMessage(`{"elastic":{"agent":{"version":"9.4.0","fips":true,"limits":{"cpu":{"max":2}}}},"host":{"hostname":"host-1"}}`),
	})
	require.NoError(t, err)
	_, err = bulker.Create(ctx, index, agentID, initialDoc, bulk.WithRefresh())
	require.NoError(t, err)

	// The downgraded agent does not know about elastic.agent.fips and elastic.agent.limits.
	reqMeta := []byte(`{"elastic":{"agent":{"version":"9.3.0"}},"host":{"hostname":"host-1"}}`)
	start := time.Now()
	bc := NewBulk(bulker)
	err = bc.CheckIn(agentID, "degraded", "new message", reqMeta, []byte(`[{"id":"new-component"}]`), sqn.SeqNo{1}, "9.3.0", &[]string{"input"}, false)
	require.NoError(t, err)
	require.NoError(t, bc.flush(ctx))

	data, err := bulker.Read(ctx, index, agentID)
	require.NoError(t, err)
	var agent model.Agent
	require.NoError(t, json.Unmarshal(data, &agent))

	// The stored copy must equal the request exactly, with no leftover keys.
	assert.JSONEq(t, string(reqMeta), string(agent.LocalMetadata))

	// Fields written by the check-in.
	validateTimestamp(t, start.Truncate(time.Second), agent.LastCheckin)
	validateTimestamp(t, start.Truncate(time.Second), agent.UpdatedAt)
	assert.Equal(t, "degraded", agent.LastCheckinStatus)
	assert.Equal(t, "new message", agent.LastCheckinMessage)
	assert.Equal(t, []string{"input"}, agent.UnhealthyReason)
	assert.JSONEq(t, `[{"id":"new-component"}]`, string(agent.Components))
	require.NotNil(t, agent.Agent)
	assert.Equal(t, "9.3.0", agent.Agent.Version)
	assert.Equal(t, []int64{1}, agent.ActionSeqNo)

	// Fields not written by the check-in.
	assert.Equal(t, agentID, agent.Agent.ID)
	assert.Equal(t, oldTS, agent.EnrolledAt)
	assert.Equal(t, "policy-1", agent.PolicyID)
	assert.Equal(t, []string{"tag-1"}, agent.Tags)
	assert.JSONEq(t, `{"owner":"team-a"}`, string(agent.UserProvidedMetadata))
}

// TestLocalMetadataAcrossCheckins runs consecutive check-ins, each flushed on its own, against one agent
// document. It verifies that local_metadata is replaced when sent and kept when omitted.
func TestLocalMetadataAcrossCheckins(t *testing.T) {
	ctx := testlog.SetLogger(t).WithContext(t.Context())

	index := dl.FleetAgents
	bulker := ftesting.SetupBulk(ctx, t)
	agentID := uuid.Must(uuid.NewV7()).String()

	now := time.Now().UTC().Format(time.RFC3339)
	initialDoc, err := json.Marshal(model.Agent{
		Active:      true,
		EnrolledAt:  now,
		LastCheckin: now,
		UpdatedAt:   now,
	})
	require.NoError(t, err)
	_, err = bulker.Create(ctx, index, agentID, initialDoc, bulk.WithRefresh())
	require.NoError(t, err)

	steps := []struct {
		name     string
		meta     []byte
		wantMeta string
	}{{
		name:     "meta is written",
		meta:     []byte(`{"a":{"x":1,"y":2},"b":1}`),
		wantMeta: `{"a":{"x":1,"y":2},"b":1}`,
	}, {
		name:     "meta with fewer keys replaces the stored meta",
		meta:     []byte(`{"a":{"x":1}}`),
		wantMeta: `{"a":{"x":1}}`,
	}, {
		name:     "omitted meta is kept",
		wantMeta: `{"a":{"x":1}}`,
	}}

	bc := NewBulk(bulker)
	for _, step := range steps {
		require.NoError(t, bc.CheckIn(agentID, "online", "", step.meta, nil, nil, "", nil, false), step.name)
		require.NoError(t, bc.flush(ctx), step.name)

		data, err := bulker.Read(ctx, index, agentID)
		require.NoError(t, err, step.name)
		var agent model.Agent
		require.NoError(t, json.Unmarshal(data, &agent), step.name)
		assert.JSONEq(t, step.wantMeta, string(agent.LocalMetadata), step.name)
	}
}
