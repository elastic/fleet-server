// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/cache"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"
)

func TestHandleUpgrade(t *testing.T) {
	bulker := ftesting.SetupBulk(t.Context(), t)
	initialAttempts := []string{"2026-12-16T10:00:00Z"}

	tests := []struct {
		name               string
		event              UpgradeEvent
		upgradeDetails     *model.UpgradeDetails
		wantStartedCleared bool
		wantUpgradedAt     bool
		wantAttemptsClear  bool
	}{
		{
			name: "retry event keeps the in-progress upgrade state",
			event: UpgradeEvent{
				ActionId: "upgrade-action-retry",
				Error:    new("temporary download failure"),
				Payload: &struct {
					Retry        bool `json:"retry"`
					RetryAttempt int  `json:"retry_attempt"`
				}{
					Retry:        true,
					RetryAttempt: 1,
				},
			},
		},
		{
			name: "failure event without payload clears the upgrade start time",
			event: UpgradeEvent{
				ActionId: "upgrade-action-fail-nil",
				Error:    new("upgrade failed"),
			},
			wantStartedCleared: true,
		},
		{
			name: "failure event with non-retry payload clears the upgrade start time",
			event: UpgradeEvent{
				ActionId: "upgrade-action-fail-noretry",
				Error:    new("upgrade failed"),
				Payload: &struct {
					Retry        bool `json:"retry"`
					RetryAttempt int  `json:"retry_attempt"`
				}{
					RetryAttempt: 3,
				},
			},
			wantStartedCleared: true,
		},
		{
			name: "success event records completion and clears start time and attempts",
			event: UpgradeEvent{
				ActionId: "upgrade-action-ok",
			},
			wantStartedCleared: true,
			wantUpgradedAt:     true,
			wantAttemptsClear:  true,
		},
		{
			name: "success event keeps upgrade attempts when upgrade details exist",
			event: UpgradeEvent{
				ActionId: "upgrade-action-ok-with-details",
			},
			upgradeDetails:     &model.UpgradeDetails{},
			wantStartedCleared: true,
			wantUpgradedAt:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			logger := testlog.SetLogger(t)

			c, err := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
			require.NoError(t, err)

			ack := NewAckT(&config.Server{}, bulker, c)

			id, err := uuid.NewV4()
			require.NoError(t, err)

			agentID := id.String()
			now := time.Now().UTC().Format(time.RFC3339)

			agent := &model.Agent{
				ESDocument:       model.ESDocument{Id: agentID},
				Active:           true,
				EnrolledAt:       now,
				LastCheckin:      now,
				UpdatedAt:        now,
				UpgradeStartedAt: now,
				UpgradeAttempts:  initialAttempts,
				UpgradeDetails:   tt.upgradeDetails,
				Agent: &model.AgentMetadata{
					ID:      agentID,
					Version: "8.19.0",
				},
			}

			body, err := json.Marshal(agent)
			require.NoError(t, err)

			_, err = bulker.Create(ctx, dl.FleetAgents, agentID, body)
			require.NoError(t, err)

			t.Cleanup(func() {
				cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()

				err := bulker.Delete(cleanCtx, dl.FleetAgents, agentID)
				assert.NoError(t, err)
			})

			before := time.Now().UTC().Truncate(time.Second)

			err = ack.handleUpgrade(ctx, logger, agent, tt.event)
			require.NoError(t, err)

			after := time.Now().UTC().Add(time.Second)

			got, err := dl.GetAgent(ctx, bulker, agentID)
			require.NoError(t, err)

			if tt.wantStartedCleared {
				assert.Empty(t, got.UpgradeStartedAt)
			} else {
				assert.Equal(t, agent.UpgradeStartedAt, got.UpgradeStartedAt)
			}

			if tt.wantUpgradedAt {
				require.NotEmpty(t, got.UpgradedAt)

				upgradedAt, parseErr := time.Parse(time.RFC3339, got.UpgradedAt)
				require.NoError(t, parseErr)

				inRange := !upgradedAt.Before(before) && !upgradedAt.After(after)
				assert.True(t, inRange)
			} else {
				assert.Empty(t, got.UpgradedAt)
			}

			if tt.wantAttemptsClear {
				assert.Empty(t, got.UpgradeAttempts)
			} else {
				assert.Equal(t, initialAttempts, got.UpgradeAttempts)
			}

			assert.True(t, got.Active)
			assert.Equal(t, agent.Agent.Version, got.Agent.Version)
			assert.Equal(t, tt.upgradeDetails, got.UpgradeDetails)
		})
	}
}

func TestUpdateAgentDoc(t *testing.T) {
	tests := []struct {
		name             string
		storedPolicyID   string
		storedRevisionID int64
		updatePolicyID   string
		updateRevision   int64
		wantPolicyID     string
		wantRevision     int64
	}{
		{
			name:             "matching policy_id updates revision",
			storedPolicyID:   "policy1",
			storedRevisionID: 1,
			updatePolicyID:   "policy1",
			updateRevision:   3,
			wantPolicyID:     "policy1",
			wantRevision:     3,
		},
		{
			name:             "mismatched policy_id is a no-op",
			storedPolicyID:   "policy1",
			storedRevisionID: 1,
			updatePolicyID:   "policy2",
			updateRevision:   3,
			wantPolicyID:     "policy1",
			wantRevision:     1,
		},
	}

	ctx := t.Context()
	// The bulker must outlive t.Context() (cancelled before t.Cleanup runs) so cleanup can delete documents.
	bulkerCtx, cancelBulker := context.WithCancel(context.Background())
	t.Cleanup(cancelBulker) // registered first, so it runs last
	bulker := ftesting.SetupBulk(bulkerCtx, t)

	c, err := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	require.NoError(t, err)
	ack := NewAckT(&config.Server{}, bulker, c)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := testlog.SetLogger(t)
			agentID := uuid.Must(uuid.NewV4()).String()
			agent := &model.Agent{
				ESDocument:        model.ESDocument{Id: agentID},
				Active:            true,
				EnrolledAt:        time.Now().UTC().Format(time.RFC3339),
				PolicyID:          tc.storedPolicyID,
				PolicyRevisionIdx: tc.storedRevisionID,
				Agent:             &model.AgentMetadata{ID: agentID, Version: "9.0.0"},
			}
			body, err := json.Marshal(agent)
			require.NoError(t, err)
			_, err = bulker.Create(ctx, dl.FleetAgents, agentID, body)
			require.NoError(t, err)
			t.Cleanup(func() {
				cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				assert.NoError(t, bulker.Delete(cleanCtx, dl.FleetAgents, agentID))
			})

			require.NoError(t, ack.updateAgentDoc(ctx, logger, agentID, tc.updateRevision, tc.updatePolicyID))

			// Agent documents are read by ID (realtime get), so the update must be visible without a refresh.
			got, err := dl.GetAgent(ctx, bulker, agentID)
			require.NoError(t, err)
			assert.Equal(t, tc.wantPolicyID, got.PolicyID)
			assert.Equal(t, tc.wantRevision, got.PolicyRevisionIdx)
			assert.True(t, got.Active)
		})
	}
}

func TestHandleActionResultNonUpgrade(t *testing.T) {
	ctx := t.Context()
	bulker := ftesting.SetupBulk(ctx, t)
	logger := testlog.SetLogger(t)

	c, err := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	require.NoError(t, err)
	ack := NewAckT(&config.Server{}, bulker, c)

	agentID := uuid.Must(uuid.NewV4()).String()
	actionID := uuid.Must(uuid.NewV4()).String()
	agent := &model.Agent{
		ESDocument: model.ESDocument{Id: agentID},
		Agent:      &model.AgentMetadata{ID: agentID, Version: "9.0.0"},
	}
	action := model.Action{
		ESDocument: model.ESDocument{Id: "doc"},
		ActionID:   actionID,
		Type:       "SETTINGS",
	}

	rawEvent, err := json.Marshal(map[string]any{"action_id": actionID, "agent_id": agentID})
	require.NoError(t, err)

	require.NoError(t, ack.handleActionResult(ctx, logger, agent, action, AckRequest_Events_Item{rawEvent}))

	// .fleet-actions-results is a data stream, so documents cannot be read by ID. Force a refresh from the
	// test (the code under test does not) and confirm the result document was created.
	cli := bulker.Client()
	res, err := cli.Indices.Refresh(
		cli.Indices.Refresh.WithContext(ctx),
		cli.Indices.Refresh.WithIndex(dl.FleetActionsResults),
	)
	require.NoError(t, err)
	assert.NoError(t, res.Body.Close())
	require.False(t, res.IsError())

	query := fmt.Sprintf(`{"query":{"ids":{"values":[%q]}}}`, actionID+":"+agentID)
	hits, err := bulker.Search(ctx, dl.FleetActionsResults, []byte(query))
	require.NoError(t, err)
	require.Len(t, hits.Hits, 1)
	var result model.ActionResult
	require.NoError(t, hits.Hits[0].Unmarshal(&result))
	assert.Equal(t, actionID, result.ActionID)
	assert.Equal(t, agentID, result.AgentID)
}
