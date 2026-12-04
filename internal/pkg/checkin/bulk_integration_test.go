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

// TestEffectiveConfigReplacesRemovedFields verifies that when a collector
// removes a pipeline from its configuration, the effective_config stored in
// Elasticsearch no longer contains the removed pipeline.
//
// Reproduces https://github.com/elastic/fleet-server/issues/6877
func TestEffectiveConfigReplacesRemovedFields(t *testing.T) {
	ctx := testlog.SetLogger(t).WithContext(t.Context())

	index, bulker := ftesting.SetupCleanIndex(ctx, t, dl.FleetAgents)
	agentID := uuid.Must(uuid.NewV7()).String()

	// Step 1: Create a document with effective_config containing 2 pipelines.
	now := time.Now().UTC().Format(time.RFC3339)
	initialConfig := json.RawMessage(`{"service":{"pipelines":{"traces":{"receivers":["otlp"],"exporters":["logging"]},"metrics":{"receivers":["otlp"],"exporters":["logging"]}}}}`)
	initialDoc, err := json.Marshal(model.Agent{
		Active:            true,
		EnrolledAt:        now,
		LastCheckin:       now,
		LastCheckinStatus: "online",
		UpdatedAt:         now,
		EffectiveConfig:   initialConfig,
	})
	require.NoError(t, err)

	_, err = bulker.Create(ctx, index, agentID, initialDoc, bulk.WithRefresh())
	require.NoError(t, err)

	// Step 2: Check in with effective_config containing only 1 pipeline
	// (metrics removed), then flush to ES.
	updatedConfig := []byte(`{"service":{"pipelines":{"traces":{"receivers":["otlp"],"exporters":["logging"]}}}}`)

	bc := NewBulk(bulker)
	err = bc.CheckIn(agentID,
		WithStatus("online"),
		WithEffectiveConfig(updatedConfig),
	)
	require.NoError(t, err)

	err = bc.flush(ctx)
	require.NoError(t, err)

	// Step 3: Read the document back and verify the removed pipeline is gone.
	data, err := bulker.Read(ctx, index, agentID)
	require.NoError(t, err)

	var doc map[string]any
	require.NoError(t, json.Unmarshal(data, &doc))

	ec, ok := doc["effective_config"].(map[string]any)
	require.True(t, ok, "effective_config should be present")

	service, ok := ec["service"].(map[string]any)
	require.True(t, ok)

	pipelines, ok := service["pipelines"].(map[string]any)
	require.True(t, ok)

	assert.Len(t, pipelines, 1, "effective_config should only contain the pipelines reported by the collector")
	assert.Contains(t, pipelines, "traces")
	assert.NotContains(t, pipelines, "metrics", "removed pipeline should not persist after update")
}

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
		AgentPolicyID:        "policy-1",
		PolicyRevisionIdx:    1,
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
	err = bc.CheckIn(agentID,
		WithStatus("degraded"),
		WithMessage("new message"),
		WithUnhealthyReason(&[]string{"input"}),
		WithMeta(reqMeta),
		WithComponents([]byte(`[{"id":"new-component"}]`)),
		WithVer("9.3.0"),
		WithAgentPolicyID("policy-2"),
		WithPolicyRevisionIDX(3),
		WithSequenceNum(7),
		WithAvailableRollbacks([]byte(`[{"version":"9.4.0"}]`)),
		WithSeqNo(sqn.SeqNo{1}),
	)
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
	assert.Equal(t, "policy-2", agent.AgentPolicyID)
	assert.Equal(t, int64(3), agent.PolicyRevisionIdx)
	assert.Equal(t, int64(7), agent.SequenceNum)
	assert.Equal(t, []int64{1}, agent.ActionSeqNo)
	require.NotNil(t, agent.Upgrade)
	assert.Equal(t, []model.AvailableRollback{{Version: "9.4.0"}}, agent.Upgrade.Rollbacks)

	// Fields not written by the check-in.
	assert.Equal(t, agentID, agent.Agent.ID)
	assert.Equal(t, oldTS, agent.EnrolledAt)
	assert.Equal(t, "policy-1", agent.PolicyID)
	assert.Equal(t, []string{"tag-1"}, agent.Tags)
	assert.JSONEq(t, `{"owner":"team-a"}`, string(agent.UserProvidedMetadata))
	assert.Empty(t, agent.EffectiveConfig)
}

// TestLocalMetadataAndRollbacksAcrossCheckins runs consecutive check-ins, each flushed on its own, against
// one agent document. It verifies that local_metadata is replaced when sent and kept when omitted, and that
// upgrade.rollbacks is written, cleared by [] or null, and kept when omitted, on both the script and the
// partial doc write paths.
func TestLocalMetadataAndRollbacksAcrossCheckins(t *testing.T) {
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

	// wantMeta and wantRollbacks are the values expected in the document after the check-in.
	steps := []struct {
		name          string
		opts          []Option
		wantMeta      string
		wantRollbacks []model.AvailableRollback
	}{{
		name: "meta and rollbacks are written",
		opts: []Option{
			WithMeta([]byte(`{"a":{"x":1,"y":2},"b":1}`)),
			WithAvailableRollbacks([]byte(`[{"version":"9.4.0"}]`)),
		},
		wantMeta:      `{"a":{"x":1,"y":2},"b":1}`,
		wantRollbacks: []model.AvailableRollback{{Version: "9.4.0"}},
	}, {
		name:          "meta with fewer keys replaces the stored meta, omitted rollbacks are kept",
		opts:          []Option{WithMeta([]byte(`{"a":{"x":1}}`))},
		wantMeta:      `{"a":{"x":1}}`,
		wantRollbacks: []model.AvailableRollback{{Version: "9.4.0"}},
	}, {
		name:          "omitted meta and rollbacks are kept",
		opts:          []Option{WithStatus("online")},
		wantMeta:      `{"a":{"x":1}}`,
		wantRollbacks: []model.AvailableRollback{{Version: "9.4.0"}},
	}, {
		name: "empty rollbacks clear the stored rollbacks on the script path",
		opts: []Option{
			WithMeta([]byte(`{"a":{"x":2}}`)),
			WithAvailableRollbacks([]byte(`[]`)),
		},
		wantMeta: `{"a":{"x":2}}`,
	}, {
		name:     "rollbacks are written again on the doc path, omitted meta is kept",
		opts:     []Option{WithAvailableRollbacks([]byte(`[{"version":"9.5.0"}]`))},
		wantMeta: `{"a":{"x":2}}`,
		wantRollbacks: []model.AvailableRollback{
			{Version: "9.5.0"},
		},
	}, {
		name:     "null rollbacks clear the stored rollbacks on the script path",
		opts:     []Option{WithMeta([]byte(`{"c":1}`)), WithAvailableRollbacks([]byte(`null`))},
		wantMeta: `{"c":1}`,
	}}

	bc := NewBulk(bulker)
	for _, step := range steps {
		require.NoError(t, bc.CheckIn(agentID, step.opts...), step.name)
		require.NoError(t, bc.flush(ctx), step.name)

		data, err := bulker.Read(ctx, index, agentID)
		require.NoError(t, err, step.name)
		var agent model.Agent
		require.NoError(t, json.Unmarshal(data, &agent), step.name)

		assert.JSONEq(t, step.wantMeta, string(agent.LocalMetadata), step.name)
		if step.wantRollbacks == nil {
			if agent.Upgrade != nil {
				assert.Empty(t, agent.Upgrade.Rollbacks, step.name)
			}
		} else {
			require.NotNil(t, agent.Upgrade, step.name)
			assert.Equal(t, step.wantRollbacks, agent.Upgrade.Rollbacks, step.name)
		}
	}
}
