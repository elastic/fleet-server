// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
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

type storedUpgradeMetadata struct {
	ErrorMsg string `json:"error_msg,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type storedUpgradeDetails struct {
	ActionID string                 `json:"action_id,omitempty"`
	State    string                 `json:"state,omitempty"`
	Metadata *storedUpgradeMetadata `json:"metadata,omitempty"`
}

func refreshTestIndex(ctx context.Context, t *testing.T, client *elasticsearch.Client, index string) {
	t.Helper()

	res, err := client.Indices.Refresh(
		client.Indices.Refresh.WithContext(ctx),
		client.Indices.Refresh.WithIndex(index),
	)
	require.NoError(t, err)

	closeErr := res.Body.Close()
	require.NoError(t, closeErr)

	isErr := res.IsError()
	require.False(t, isErr, res.String())
}

func getStoredUpgradeDetails(ctx context.Context, t *testing.T, client *elasticsearch.Client, agentID string) *storedUpgradeDetails {
	t.Helper()

	res, err := client.Get(
		dl.FleetAgents,
		agentID,
		client.Get.WithContext(ctx),
	)
	require.NoError(t, err)

	var envelope struct {
		Source struct {
			UpgradeDetails *storedUpgradeDetails `json:"upgrade_details"`
		} `json:"_source"`
	}
	decodeErr := json.NewDecoder(res.Body).Decode(&envelope)
	closeErr := res.Body.Close()
	require.NoError(t, decodeErr)
	require.NoError(t, closeErr)

	isErr := res.IsError()
	require.False(t, isErr, res.String())

	return envelope.Source.UpgradeDetails
}

func TestCheckinProcessUpgradeDetails(t *testing.T) {
	parentCtx := t.Context()
	bulker := ftesting.SetupBulk(parentCtx, t)
	initialAttempts := []string{"2026-12-16T10:00:00Z"}

	tests := []struct {
		name               string
		startedAtAge       time.Duration
		seedAction         bool
		initialDetails     *model.UpgradeDetails
		details            *UpgradeDetails
		ver                string
		wantDetails        *storedUpgradeDetails
		wantStartedCleared bool
		wantUpgradedAt     bool
		wantAttemptsClear  bool
	}{
		{
			name:       "in-progress upgrade details persist without clearing start time or attempts",
			seedAction: true,
			details: &UpgradeDetails{
				State: UpgradeDetailsStateUPGDOWNLOADING,
			},
			wantDetails: &storedUpgradeDetails{
				State: string(UpgradeDetailsStateUPGDOWNLOADING),
			},
		},
		{
			name:       "watching upgrade details persist and clear upgrade attempts",
			seedAction: true,
			details: &UpgradeDetails{
				State: UpgradeDetailsStateUPGWATCHING,
			},
			wantDetails: &storedUpgradeDetails{
				State: string(UpgradeDetailsStateUPGWATCHING),
			},
			wantAttemptsClear: true,
		},
		{
			name:       "failed upgrade details persist without clearing the upgrade start time",
			seedAction: true,
			details: &UpgradeDetails{
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"download failed"}`)},
			},
			wantDetails: &storedUpgradeDetails{
				State:    string(UpgradeDetailsStateUPGFAILED),
				Metadata: &storedUpgradeMetadata{ErrorMsg: "download failed"},
			},
		},
		{
			name:       "rollback upgrade details persist without clearing the upgrade start time",
			seedAction: true,
			details: &UpgradeDetails{
				State:    UpgradeDetailsStateUPGROLLBACK,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"reason":"watch failed"}`)},
			},
			wantDetails: &storedUpgradeDetails{
				State:    string(UpgradeDetailsStateUPGROLLBACK),
				Metadata: &storedUpgradeMetadata{Reason: "watch failed"},
			},
		},
		{
			name:               "stale upgrade start time without details clears without setting upgraded_at",
			startedAtAge:       3 * time.Hour,
			wantStartedCleared: true,
		},
		{
			name:               "completed upgrade with stored details clears upgrade state and records upgraded_at",
			initialDetails:     &model.UpgradeDetails{},
			ver:                "8.20.0",
			wantStartedCleared: true,
			wantUpgradedAt:     true,
		},
		{
			name:               "completed upgrade without stored details clears start time and records upgraded_at",
			ver:                "8.20.0",
			wantStartedCleared: true,
			wantUpgradedAt:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testlog.SetLogger(t).WithContext(t.Context())

			c, err := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
			require.NoError(t, err)

			ct := &CheckinT{
				bulker: bulker,
				cache:  c,
			}

			id, err := uuid.NewV4()
			require.NoError(t, err)

			actionUUID, err := uuid.NewV4()
			require.NoError(t, err)

			agentID := id.String()
			actionID := actionUUID.String()
			now := time.Now().UTC()
			nowRFC3339 := now.Format(time.RFC3339)

			startedAt := nowRFC3339
			if tt.startedAtAge > 0 {
				startedAt = now.Add(-tt.startedAtAge).Format(time.RFC3339)
			}

			var reqDetails *UpgradeDetails
			if tt.details != nil {
				copied := *tt.details
				copied.ActionId = actionID
				reqDetails = &copied
			}

			var wantDetails *storedUpgradeDetails
			if tt.wantDetails != nil {
				copied := *tt.wantDetails
				copied.ActionID = actionID
				wantDetails = &copied
			}

			if tt.seedAction {
				actionDocID := actionID + "-doc"
				actionDoc := model.Action{
					ActionID:   actionID,
					Agents:     []string{agentID},
					Type:       string(UPGRADE),
					Expiration: now.Add(24 * time.Hour).Format(time.RFC3339),
					Namespaces: []string{"default"},
					Timestamp:  nowRFC3339,
					Data:       json.RawMessage(`{"version":"8.20.0"}`),
				}

				actionBody, marshalErr := json.Marshal(actionDoc)
				require.NoError(t, marshalErr)

				_, createErr := bulker.Create(ctx, dl.FleetActions, actionDocID, actionBody)
				require.NoError(t, createErr)

				t.Cleanup(func() {
					delErr := bulker.Delete(parentCtx, dl.FleetActions, actionDocID)
					assert.NoError(t, delErr)
				})

				refreshTestIndex(ctx, t, bulker.Client(), dl.FleetActions)
			}

			agent := &model.Agent{
				ESDocument:       model.ESDocument{Id: agentID},
				Active:           true,
				PolicyID:         "test-policy",
				EnrolledAt:       nowRFC3339,
				LastCheckin:      nowRFC3339,
				UpdatedAt:        nowRFC3339,
				UpgradeStartedAt: startedAt,
				UpgradeAttempts:  initialAttempts,
				UpgradeDetails:   tt.initialDetails,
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
				delErr := bulker.Delete(parentCtx, dl.FleetAgents, agentID)
				assert.NoError(t, delErr)
			})

			before := time.Now().UTC().Truncate(time.Second)

			err = ct.processUpgradeDetails(ctx, agent, reqDetails, tt.ver)
			require.NoError(t, err)

			after := time.Now().UTC().Add(time.Second)

			gotDetails := getStoredUpgradeDetails(ctx, t, bulker.Client(), agentID)
			assert.Equal(t, wantDetails, gotDetails)

			got, err := dl.GetAgent(ctx, bulker, agentID)
			require.NoError(t, err)

			if tt.wantStartedCleared {
				assert.Empty(t, got.UpgradeStartedAt)
			} else {
				assert.Equal(t, startedAt, got.UpgradeStartedAt)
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
			assert.Equal(t, agent.PolicyID, got.PolicyID)
			assert.Equal(t, agent.Agent.Version, got.Agent.Version)
		})
	}
}
