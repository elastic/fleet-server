// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package api

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/cache"
	"github.com/elastic/fleet-server/v7/internal/pkg/checkin"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	mockmonitor "github.com/elastic/fleet-server/v7/internal/pkg/monitor/mock"
	"github.com/elastic/fleet-server/v7/internal/pkg/policy"
	"github.com/elastic/fleet-server/v7/internal/pkg/sqn"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
	testcache "github.com/elastic/fleet-server/v7/internal/pkg/testing/cache"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"

	"github.com/hashicorp/go-version"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type mockPolicyMonitor struct {
	mock.Mock
}

func (m *mockPolicyMonitor) Run(ctx context.Context) error {
	args := m.Called(ctx)
	return args.Error(0)
}

func (m *mockPolicyMonitor) Subscribe(agentID, policyID string, revIDX int64) (policy.Subscription, error) {
	args := m.Called(agentID, policyID, revIDX)
	sub, _ := args.Get(0).(policy.Subscription)
	return sub, args.Error(1)
}

func (m *mockPolicyMonitor) Unsubscribe(sub policy.Subscription) error {
	args := m.Called(sub)
	return args.Error(0)
}

func (m *mockPolicyMonitor) GetPolicy(ctx context.Context, policyID string) (*model.Policy, error) {
	args := m.Called(ctx, policyID)
	p, _ := args.Get(0).(*model.Policy)
	return p, args.Error(1)
}

func TestConvertActionData(t *testing.T) {
	tests := []struct {
		name   string
		aType  ActionType
		raw    json.RawMessage
		expect Action_Data
		hasErr bool
	}{{
		name:   "nil input fails",
		aType:  CANCEL,
		raw:    nil,
		expect: Action_Data{},
		hasErr: true,
	}, {
		name:   "empty input succeeds",
		aType:  CANCEL,
		raw:    json.RawMessage(`{}`),
		expect: Action_Data{json.RawMessage(`{"target_id":""}`)},
		hasErr: false,
	}, {
		name:   "cancel action",
		aType:  CANCEL,
		raw:    json.RawMessage(`{"target_id":"target"}`),
		expect: Action_Data{json.RawMessage(`{"target_id":"target"}`)},
		hasErr: false,
	}, {
		name:   "input action",
		aType:  INPUTACTION,
		raw:    json.RawMessage(`{"key":"value"}`),
		expect: Action_Data{json.RawMessage(`{"key":"value"}`)},
		hasErr: false,
	}, {
		name:   "policy reassign action",
		aType:  POLICYREASSIGN,
		raw:    json.RawMessage(`{"policy_id":"policy"}`),
		expect: Action_Data{json.RawMessage(`{"policy_id":"policy"}`)},
		hasErr: false,
	}, {
		name:   "settings action",
		aType:  SETTINGS,
		raw:    json.RawMessage(`{"log_level":"error"}`),
		expect: Action_Data{json.RawMessage(`{"log_level":"error"}`)},
		hasErr: false,
	}, {
		name:   "settings action trace level",
		aType:  SETTINGS,
		raw:    json.RawMessage(`{"log_level":"trace"}`),
		expect: Action_Data{json.RawMessage(`{"log_level":"trace"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"source_uri":"https://localhost:8080","version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"source_uri":"https://localhost:8080","version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "request diagnostics action",
		aType:  REQUESTDIAGNOSTICS,
		expect: Action_Data{},
		hasErr: false,
	}, {
		name:   "request diagnostics action empty data",
		aType:  REQUESTDIAGNOSTICS,
		raw:    json.RawMessage(`{}`),
		expect: Action_Data{json.RawMessage(`{}`)},
		hasErr: false,
	}, {
		name:   "request diagnostics with additional cpu metric",
		aType:  REQUESTDIAGNOSTICS,
		raw:    json.RawMessage(`{"additional_metrics": ["CPU"]}`),
		expect: Action_Data{json.RawMessage(`{"additional_metrics":["CPU"]}`)},
		hasErr: false,
	}, {
		name:   "unenroll action",
		aType:  UNENROLL,
		expect: Action_Data{},
		hasErr: false,
	}, {
		name:   "unknown action type",
		aType:  ActionType("UNKNOWN"),
		expect: Action_Data{},
		hasErr: true,
	}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ad, err := convertActionData(tc.aType, tc.raw)
			if tc.hasErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.expect, ad)
		})
	}
}

func TestConvertActions(t *testing.T) {
	tests := []struct {
		name    string
		actions []model.Action
		resp    []Action
		token   string
	}{{
		name:    "empty actions",
		actions: nil,
		resp:    []Action{},
		token:   "",
	}, {
		name:    "single action",
		actions: []model.Action{{ActionID: "1234", Type: "REQUEST_DIAGNOSTICS", Data: json.RawMessage(`{}`)}},
		resp: []Action{{
			AgentId: "agent-id",
			Id:      "1234",
			Type:    REQUESTDIAGNOSTICS,
			Data:    Action_Data{json.RawMessage(`{}`)},
		}},
		token: "",
	}, {
		name:    "single action signed",
		actions: []model.Action{{ActionID: "1234", Signed: &model.Signed{Data: "eyJAdGltZXN0YW==", Signature: "U6NOg4ssxpFV="}, Type: "REQUEST_DIAGNOSTICS", Data: json.RawMessage(`{}`)}},
		resp: []Action{{
			AgentId: "agent-id",
			Id:      "1234",
			Type:    REQUESTDIAGNOSTICS,
			Signed:  &ActionSignature{Data: "eyJAdGltZXN0YW==", Signature: "U6NOg4ssxpFV="},
			Data:    Action_Data{json.RawMessage(`{}`)},
		}},
		token: "",
	}, {name: "multiple actions",
		actions: []model.Action{
			{
				ActionID: "1234",
				Type:     "REQUEST_DIAGNOSTICS",
				Data:     json.RawMessage(`{}`),
			},
			{
				ActionID: "5678",
				Type:     "REQUEST_DIAGNOSTICS",
				Data:     json.RawMessage(`{}`),
				Signed:   &model.Signed{Data: "eyJAdGltZXN0YX==", Signature: "U6NOg4ssxpFQ="},
			},
		},
		resp: []Action{{
			AgentId: "agent-id",
			Id:      "1234",
			Type:    REQUESTDIAGNOSTICS,
			Data:    Action_Data{json.RawMessage(`{}`)},
		}, {
			AgentId: "agent-id",
			Id:      "5678",
			Signed:  &ActionSignature{Data: "eyJAdGltZXN0YX==", Signature: "U6NOg4ssxpFQ="},
			Type:    REQUESTDIAGNOSTICS,
			Data:    Action_Data{json.RawMessage(`{}`)},
		}},
		token: "",
	}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := testlog.SetLogger(t)
			resp, token := convertActions(logger, "agent-id", tc.actions)
			assert.Equal(t, tc.resp, resp)
			assert.Equal(t, tc.token, token)
		})
	}
}

func TestFilterActions(t *testing.T) {
	tests := []struct {
		name    string
		actions []model.Action
		resp    []model.Action
	}{{
		name:    "empty list",
		actions: []model.Action{},
		resp:    []model.Action{},
	}, {
		name: "nothing filtered",
		actions: []model.Action{{
			ActionID: "1234",
			Type:     "UPGRADE",
		}, {
			ActionID: "5678",
			Type:     "UNENROLL",
		}},
		resp: []model.Action{{
			ActionID: "1234",
			Type:     "UPGRADE",
		}, {
			ActionID: "5678",
			Type:     "UNENROLL",
		}},
	}, {
		name: "filter POLICY_CHANGE action",
		actions: []model.Action{{
			ActionID: "1234",
			Type:     "POLICY_CHANGE",
		}, {
			ActionID: "5678",
			Type:     "UNENROLL",
		}},
		resp: []model.Action{{
			ActionID: "5678",
			Type:     "UNENROLL",
		}},
	}, {
		name: "filter UPDATE_TAGS action",
		actions: []model.Action{{
			ActionID: "1234",
			Type:     "UPDATE_TAGS",
		}},
		resp: []model.Action{},
	}, {
		name: "filter FORCE_UNENROLL action",
		actions: []model.Action{{
			ActionID: "1234",
			Type:     "FORCE_UNENROLL",
		}},
		resp: []model.Action{},
	}, {
		name: "No type is filtered",
		actions: []model.Action{{
			ActionID: "1234",
		}},
		resp: []model.Action{},
	}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := testlog.SetLogger(t)
			resp := filterActions(logger, "agent-id", tc.actions)
			assert.Equal(t, tc.resp, resp)
		})
	}
}

func TestResolveSeqNo(t *testing.T) {
	tests := []struct {
		name  string
		req   CheckinRequest
		agent *model.Agent
		resp  sqn.SeqNo
	}{{
		name: "empty ackToken",
		req: CheckinRequest{
			AckToken: new(string),
		},
		agent: &model.Agent{
			ActionSeqNo: []int64{sqn.UndefinedSeqNo},
		},
		resp: []int64{sqn.UndefinedSeqNo},
	}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// setup mock CheckinT
			logger := testlog.SetLogger(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			verCon := mustBuildConstraints("8.0.0")
			cfg := &config.Server{}
			c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
			bc := checkin.NewBulk(nil)
			bulker := ftesting.NewMockBulk()
			pim := mockmonitor.NewMockMonitor()
			pm := policy.NewMonitor(bulker, pim, config.ServerLimits{PolicyLimit: config.Limit{Interval: 5 * time.Millisecond, Burst: 1}})
			ct, err := NewCheckinT(verCon, cfg, c, bc, pm, nil, nil, nil)
			assert.NoError(t, err)

			resp, _ := ct.resolveSeqNo(ctx, logger, tc.req, tc.agent)
			assert.Equal(t, tc.resp, resp)
		})
	}

}

func TestProcessUpgradeDetails(t *testing.T) {
	esd := model.ESDocument{Id: "doc-ID"}
	doc := bulk.UpdateFields{
		dl.FieldUpgradeDetails: &UpgradeDetails{
			ActionId: "test-action",
			State:    UpgradeDetailsStateUPGWATCHING,
		},
		dl.FieldUpgradeAttempts: nil,
	}
	body, err := doc.Marshal()
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	tests := []struct {
		name    string
		agent   *model.Agent
		details *UpgradeDetails
		ver     string
		bulk    func() *ftesting.MockBulk
		cache   func() *testcache.MockCache
		err     error
	}{{
		name:    "agent and checkin details are nil",
		agent:   &model.Agent{ESDocument: esd},
		details: nil,
		bulk: func() *ftesting.MockBulk {
			return ftesting.NewMockBulk()
		},
		cache: func() *testcache.MockCache {
			return testcache.NewMockCache()
		},
		err: nil,
	}, {
		name:    "agent has upgrade_started_at but no upgrade_details, checkin details are nil (fast upgrade race)",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent", Version: "8.19.0"}, UpgradeStartedAt: "2024-01-01T00:00:00Z"},
		details: nil,
		ver:     "8.20.0", // agent restarted at new version
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.MatchedBy(func(p []byte) bool {
				doc := struct {
					Doc map[string]any `json:"doc"`
				}{}
				if err := json.Unmarshal(p, &doc); err != nil {
					t.Logf("bulk match unmarshal error: %v", err)
					return false
				}
				upgradedAt, ok := doc.Doc[dl.FieldUpgradedAt]
				upgradedAtStr, isStr := upgradedAt.(string)
				return doc.Doc[dl.FieldUpgradeDetails] == nil && doc.Doc[dl.FieldUpgradeStartedAt] == nil && ok && isStr && upgradedAtStr != ""
			}), mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			return testcache.NewMockCache()
		},
		err: nil,
	}, {
		name:    "agent has upgrade_started_at but no upgrade_details, first checkin after dispatch (same version, upgrade not yet received)",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent", Version: "8.19.0"}, UpgradeStartedAt: time.Now().UTC().Format(time.RFC3339)},
		details: nil,
		ver:     "", // version unchanged — upgrade action not yet received by agent; upgrade_started_at is fresh so staleness guard applies
		bulk: func() *ftesting.MockBulk {
			return ftesting.NewMockBulk() // no Update call expected
		},
		cache: func() *testcache.MockCache {
			return testcache.NewMockCache()
		},
		err: nil,
	}, {
		name: "agent has stale upgrade_started_at but no upgrade_details, same version (self-heal after rolling fleet-server upgrade)",
		// upgrade_started_at older than 2× default CheckinMaxPoll (2h); cfg is nil in tests so fallback = 2h
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent", Version: "8.19.0"}, UpgradeStartedAt: time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339)},
		details: nil,
		ver:     "", // version matches stored — upgrade_started_at is stale so we clear it; upgraded_at NOT set (outcome unknown)
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.MatchedBy(func(p []byte) bool {
				doc := struct {
					Doc map[string]any `json:"doc"`
				}{}
				if err := json.Unmarshal(p, &doc); err != nil {
					t.Logf("bulk match unmarshal error: %v", err)
					return false
				}
				_, hasUpgradedAt := doc.Doc[dl.FieldUpgradedAt]
				return doc.Doc[dl.FieldUpgradeDetails] == nil && doc.Doc[dl.FieldUpgradeStartedAt] == nil && !hasUpgradedAt
			}), mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			return testcache.NewMockCache()
		},
		err: nil,
	}, {
		name: "agent has stale upgrade_started_at with fractional seconds (RFC3339Nano), same version (self-heal)",
		// upgrade_started_at uses fractional seconds as Kibana may produce; must still parse and self-heal
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent", Version: "8.19.0"}, UpgradeStartedAt: time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339Nano)},
		details: nil,
		ver:     "",
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.MatchedBy(func(p []byte) bool {
				doc := struct {
					Doc map[string]any `json:"doc"`
				}{}
				if err := json.Unmarshal(p, &doc); err != nil {
					t.Logf("bulk match unmarshal error: %v", err)
					return false
				}
				_, hasUpgradedAt := doc.Doc[dl.FieldUpgradedAt]
				return doc.Doc[dl.FieldUpgradeDetails] == nil && doc.Doc[dl.FieldUpgradeStartedAt] == nil && !hasUpgradedAt
			}), mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			return testcache.NewMockCache()
		},
		err: nil,
	}, {
		name:    "agent has details checkin details are nil",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeDetails: &model.UpgradeDetails{}},
		details: nil,
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.MatchedBy(func(p []byte) bool {
				doc := struct {
					Doc map[string]interface{} `json:"doc"`
				}{}
				if err := json.Unmarshal(p, &doc); err != nil {
					t.Logf("bulk match unmarshal error: %v", err)
					return false
				}
				upgradedAt, ok := doc.Doc[dl.FieldUpgradedAt]
				upgradedAtStr, isStr := upgradedAt.(string)
				return doc.Doc[dl.FieldUpgradeDetails] == nil && doc.Doc[dl.FieldUpgradeStartedAt] == nil && doc.Doc[dl.FieldUpgradeStatus] == nil && ok && isStr && upgradedAtStr != ""
			}), mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			return testcache.NewMockCache()
		},
		err: nil,
	}, {
		name:    "upgrade requested action in cache",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{ActionId: "test-action", State: UpgradeDetailsStateUPGREQUESTED},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, true)
			return mCache
		},
		err: nil,
	}, {
		name:    "upgrade requested action not in cache",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{ActionId: "test-action", State: UpgradeDetailsStateUPGREQUESTED},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Search", mock.Anything, dl.FleetActions, mock.Anything, mock.Anything).Return(
				&es.ResultT{
					HitsT: es.HitsT{
						Hits: []es.HitT{
							{Source: []byte(`{"action_id": "test-action"}`)},
						},
					},
				}, nil)
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, false)
			mCache.On("SetAction", mock.Anything)
			return mCache
		},
		err: nil,
	}, {
		name:    "upgrade requested action invalid",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{ActionId: "test-action", State: UpgradeDetailsStateUPGREQUESTED},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Search", mock.Anything, dl.FleetActions, mock.Anything, mock.Anything).Return(&es.ResultT{}, es.ErrNotFound)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, false)
			return mCache
		},
		err: es.ErrNotFound,
	}, {
		name:  "upgrade scheduled action in cache",
		agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{
			ActionId: "test-action",
			State:    UpgradeDetailsStateUPGSCHEDULED,
			Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"scheduled_at":"2023-01-02T12:00:00Z"}`)},
		},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, true)
			return mCache
		},
		err: nil,
	}, {
		name:  "upgrade scheduled action in cache invalid time",
		agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{
			ActionId: "test-action",
			State:    UpgradeDetailsStateUPGSCHEDULED,
			Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"scheduled_at":"2023:01:02T12:00:00Z"}`)},
		},
		bulk: func() *ftesting.MockBulk {
			return ftesting.NewMockBulk()
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, true)
			return mCache
		},
		err: ErrInvalidUpgradeMetadata,
	}, {
		name:  "upgrade scheduled action in cache empty time",
		agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{
			ActionId: "test-action",
			State:    UpgradeDetailsStateUPGSCHEDULED,
			Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"scheduled_at":""}`)},
		},
		bulk: func() *ftesting.MockBulk {
			return ftesting.NewMockBulk()
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, true)
			return mCache
		},
		err: ErrInvalidUpgradeMetadata,
	}, {
		name:  "upgrade scheduled action in cache no metadata",
		agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{
			ActionId: "test-action",
			State:    UpgradeDetailsStateUPGSCHEDULED,
		},
		bulk: func() *ftesting.MockBulk {
			return ftesting.NewMockBulk()
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, true)
			return mCache
		},
		err: ErrInvalidUpgradeMetadata,
	}, {
		name:  "upgrade scheduled action in cache with additional metadata attribute",
		agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{
			ActionId: "test-action",
			State:    UpgradeDetailsStateUPGSCHEDULED,
			Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"scheduled_at":"2023-01-02T12:00:00Z","download_percent":12.3}`)},
		},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, true)
			return mCache
		},
		err: nil,
	}, {
		name:  "upgrade downloading action in cache",
		agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{
			ActionId: "test-action",
			State:    UpgradeDetailsStateUPGDOWNLOADING,
			Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"download_percent":12.3}`)},
		},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, true)
			return mCache
		},
		err: nil,
	},
		{
			name:  "upgrade downloading action in cache, download rate in bytes",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGDOWNLOADING,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"download_percent":12.3, "download_rate": 1000000}`)},
			},
			bulk: func() *ftesting.MockBulk {
				mBulk := ftesting.NewMockBulk()
				mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.MatchedBy(func(p []byte) bool {
					// match doc that gets sent to ES
					doc := struct {
						Doc struct {
							UpgradeDetails struct {
								Metadata UpgradeMetadataDownloading `json:"metadata"`
							} `json:"upgrade_details"`
						} `json:"doc"`
					}{}
					err := json.Unmarshal(p, &doc)
					if err != nil {
						t.Logf("Unmarshal update body failed: %v", err)
						return false
					}
					require.Equal(t, float64(12.3), doc.Doc.UpgradeDetails.Metadata.DownloadPercent, "download_percent does not match")
					require.Equal(t, float64(1000000), *doc.Doc.UpgradeDetails.Metadata.DownloadRate, "download_rate does not match")
					return true
				}), mock.Anything, mock.Anything).Return(nil)
				return mBulk
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}, {
			name:  "upgrade downloading action in cache, download rate in Human MB",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGDOWNLOADING,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"download_percent":12.3, "download_rate": "1MBps"}`)},
			},
			bulk: func() *ftesting.MockBulk {
				mBulk := ftesting.NewMockBulk()
				mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.MatchedBy(func(p []byte) bool {
					// match doc that gets sent to ES
					doc := struct {
						Doc struct {
							UpgradeDetails struct {
								Metadata UpgradeMetadataDownloading `json:"metadata"`
							} `json:"upgrade_details"`
						} `json:"doc"`
					}{}
					t.Logf("Attempting to match %s", string(p))
					err := json.Unmarshal(p, &doc)
					if err != nil {
						t.Logf("Unmarshal update body failed: %v", err)
						return false
					}
					require.Equal(t, float64(12.3), doc.Doc.UpgradeDetails.Metadata.DownloadPercent, "download_percent does not match")
					require.Equal(t, float64(1000000), *doc.Doc.UpgradeDetails.Metadata.DownloadRate, "download_rate does not match")
					return true
				}), mock.Anything, mock.Anything).Return(nil)
				return mBulk
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}, {
			name:  "upgrade downloading action in cache no metadata",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGDOWNLOADING,
			},
			bulk: func() *ftesting.MockBulk {
				mBulk := ftesting.NewMockBulk()
				mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
				return mBulk
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}, {
			name:  "upgrade downloading action in cache wrong metadata attribute present",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGDOWNLOADING,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"scheduled_at":"2023-01-02T12:00:00Z"}`)},
			},
			bulk: func() *ftesting.MockBulk {
				mBulk := ftesting.NewMockBulk()
				mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
				return mBulk
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}, {
			name:  "upgrade failed action in cache",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed"}`)},
			},
			bulk: func() *ftesting.MockBulk {
				mBulk := ftesting.NewMockBulk()
				mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
				return mBulk
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}, {
			name:  "upgrade failed action in cache empty error_msg",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":""}`)},
			},
			bulk: func() *ftesting.MockBulk {
				return ftesting.NewMockBulk()
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: ErrInvalidUpgradeMetadata,
		}, {
			name:  "clear upgrade attempts when watching",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeAttempts: make([]string, 0)},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGWATCHING,
			},
			bulk: func() *ftesting.MockBulk {
				mBulk := ftesting.NewMockBulk()
				mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", body, mock.Anything, mock.Anything).Return(nil)
				return mBulk
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mBulk := tc.bulk()
			mCache := tc.cache()

			ct := &CheckinT{
				cache:  mCache,
				bulker: mBulk,
			}

			err := ct.processUpgradeDetails(context.Background(), tc.agent, tc.details, tc.ver)
			if tc.err == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.err)
			}
			mBulk.AssertExpectations(t)
			mCache.AssertExpectations(t)
		})
	}
}

func Test_CheckinT_writeResponse(t *testing.T) {
	tests := []struct {
		name       string
		req        *http.Request
		respHeader string
	}{{
		name:       "no compression",
		req:        &http.Request{},
		respHeader: "",
	}, {
		name: "with compression",
		req: &http.Request{
			Header: http.Header{
				"Accept-Encoding": []string{"gzip"},
			},
		},
		respHeader: "gzip",
	}}

	verCon := mustBuildConstraints("8.0.0")
	cfg := &config.Server{
		CompressionLevel:  flate.BestSpeed,
		CompressionThresh: 1,
	}

	ct, err := NewCheckinT(verCon, cfg, nil, nil, nil, nil, nil, ftesting.NewMockBulk())
	require.NoError(t, err)

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wr := httptest.NewRecorder()
			err := ct.writeResponse(testlog.SetLogger(t), wr, test.req, &model.Agent{}, CheckinResponse{
				Action: "checkin",
			})
			resp := wr.Result()
			defer resp.Body.Close()
			require.NoError(t, err)
			assert.Equal(t, test.respHeader, resp.Header.Get("Content-Encoding"))
		})
	}
}

func Benchmark_CheckinT_writeResponse(b *testing.B) {
	verCon := mustBuildConstraints("8.0.0")
	cfg := &config.Server{
		CompressionLevel:  flate.BestSpeed,
		CompressionThresh: 1,
	}
	ct, err := NewCheckinT(verCon, cfg, nil, nil, nil, nil, nil, ftesting.NewMockBulk())
	require.NoError(b, err)

	logger := zerolog.Nop()
	req := &http.Request{
		Header: http.Header{
			"Accept-Encoding": []string{"gzip"},
		},
	}
	agent := &model.Agent{}
	resp := CheckinResponse{
		Action: "checkin",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := ct.writeResponse(logger, httptest.NewRecorder(), req, agent, resp)
		require.NoError(b, err)
	}
}

func BenchmarkParallel_CheckinT_writeResponse(b *testing.B) {
	verCon := mustBuildConstraints("8.0.0")
	cfg := &config.Server{
		CompressionLevel:  flate.BestSpeed,
		CompressionThresh: 1,
	}
	ct, err := NewCheckinT(verCon, cfg, nil, nil, nil, nil, nil, ftesting.NewMockBulk())
	require.NoError(b, err)

	logger := zerolog.Nop()
	req := &http.Request{
		Header: http.Header{
			"Accept-Encoding": []string{"gzip"},
		},
	}
	agent := &model.Agent{}
	resp := CheckinResponse{
		Action: "checkin",
	}

	b.ResetTimer()
	b.SetParallelism(100)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			err := ct.writeResponse(logger, httptest.NewRecorder(), req, agent, resp)
			require.NoError(b, err)
		}
	})
}

func mustBuildConstraints(verStr string) version.Constraints {
	con, err := BuildVersionConstraint(verStr)
	if err != nil {
		panic(err)
	}
	return con
}

func TestCalcUnhealthyReason(t *testing.T) {
	tests := []struct {
		name            string
		components      []model.ComponentsItems
		unhealthyReason []string
	}{{
		name: "healthy",
		components: []model.ComponentsItems{{
			Status: "HEALTHY",
			Units: []model.UnitsItems{{
				Status: "HEALTHY", Type: "input",
			}},
		}},
		unhealthyReason: []string{},
	}, {
		name: "input",
		components: []model.ComponentsItems{{
			Status: "FAILED",
			Units: []model.UnitsItems{{
				Status: "FAILED", Type: "input",
			}},
		}},
		unhealthyReason: []string{"input"},
	},
		{
			name: "output",
			components: []model.ComponentsItems{{
				Status: "DEGRADED",
				Units: []model.UnitsItems{{
					Status: "HEALTHY", Type: "input",
				},
					{
						Status: "DEGRADED", Type: "output",
					}},
			}},
			unhealthyReason: []string{"output"},
		},
		{
			name: "other",
			components: []model.ComponentsItems{{
				Status: "DEGRADED",
				Units:  []model.UnitsItems{},
			}},
			unhealthyReason: []string{"other"},
		},
		{
			name: "input,output in one component",
			components: []model.ComponentsItems{{
				Status: "DEGRADED",
				Units: []model.UnitsItems{{
					Status: "FAILED", Type: "input",
				},
					{
						Status: "DEGRADED", Type: "output",
					}},
			}},
			unhealthyReason: []string{"input", "output"},
		},
		{
			name: "input,output in different components",
			components: []model.ComponentsItems{{
				Status: "DEGRADED",
				Units: []model.UnitsItems{
					{
						Status: "DEGRADED", Type: "input",
					}},
			},
				{
					Status: "FAILED",
					Units: []model.UnitsItems{{
						Status: "FAILED", Type: "output",
					}},
				}},
			unhealthyReason: []string{"input", "output"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			unhealthyReason := calcUnhealthyReason(tc.components)
			assert.Equal(t, tc.unhealthyReason, unhealthyReason)
		})
	}
}

func TestParseComponents(t *testing.T) {
	var unhealthyReasonNil []string
	degradedInputReqComponents := json.RawMessage(`[{"status":"DEGRADED","units":[{"status":"DEGRADED","type":"input"}]}]`)
	tests := []struct {
		name            string
		agent           *model.Agent
		req             *CheckinRequest
		outComponents   []byte
		unhealthyReason *[]string
		err             error
	}{{
		name:            "unchanged components healthy",
		agent:           &model.Agent{},
		req:             &CheckinRequest{},
		outComponents:   nil,
		unhealthyReason: &unhealthyReasonNil,
		err:             nil,
	},
		{
			name: "unchanged components unhealthy",
			agent: &model.Agent{
				LastCheckinStatus: FailedStatus,
			},
			req:             &CheckinRequest{},
			outComponents:   nil,
			unhealthyReason: &[]string{"other"},
			err:             nil,
		},
		{
			name: "unchanged components",
			agent: &model.Agent{
				LastCheckinStatus: FailedStatus,
				UnhealthyReason:   []string{"input"},
				Components: requireMarshalJSON(t, []model.ComponentsItems{{
					Status: "DEGRADED",
					Units: []model.UnitsItems{{
						Status: "DEGRADED", Type: "input",
					}},
				}}),
			},
			req: &CheckinRequest{
				Components: &degradedInputReqComponents,
			},
			outComponents:   nil,
			unhealthyReason: &[]string{"input"},
			err:             nil,
		},
		{
			name: "changed components",
			agent: &model.Agent{
				LastCheckinStatus: "online",
				UnhealthyReason:   nil,
				Components: requireMarshalJSON(t, []model.ComponentsItems{{
					Status: "HEALTHY",
					Units: []model.UnitsItems{{
						Status: "HEALTHY", Type: "input",
					}},
				}}),
			},
			req: &CheckinRequest{
				Status:     "DEGRADED",
				Components: &degradedInputReqComponents,
			},
			outComponents:   degradedInputReqComponents,
			unhealthyReason: &[]string{"input"},
			err:             nil,
		}, {
			name: "bad stored components",
			agent: &model.Agent{
				LastCheckinStatus: "online",
				UnhealthyReason:   nil,
				Components:        requireMarshalJSON(t, "string stored in components incorrectly"),
			},
			req: &CheckinRequest{
				Status:     "DEGRADED",
				Components: &degradedInputReqComponents,
			},
			outComponents:   degradedInputReqComponents,
			unhealthyReason: &[]string{"input"},
			err:             nil,
		}, {
			name: "invalid JSON ignored",
			agent: &model.Agent{
				LastCheckinStatus: "online",
				UnhealthyReason:   nil,
				Components:        json.RawMessage("{s"),
			},
			req: &CheckinRequest{
				Status:     "DEGRADED",
				Components: &degradedInputReqComponents,
			},
			outComponents:   degradedInputReqComponents,
			unhealthyReason: &[]string{"input"},
			err:             nil,
		}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := testlog.SetLogger(t)
			outComponents, unhealthyReason, err := parseComponents(logger, tc.agent, tc.req)
			assert.Equal(t, tc.outComponents, outComponents)
			assert.Equal(t, tc.unhealthyReason, unhealthyReason)
			assert.Equal(t, tc.err, err)
		})
	}
}

func TestParseMetaKeepsStoredMetaOnEmptyRequest(t *testing.T) {
	storedMeta := json.RawMessage(`{"elastic":{"agent":{"version":"9.3.0"}}}`)
	tests := []struct {
		name    string
		reqMeta json.RawMessage
		want    []byte
	}{{
		name:    "null",
		reqMeta: json.RawMessage(`null`),
		want:    nil,
	}, {
		name:    "empty object",
		reqMeta: json.RawMessage(`{}`),
		want:    nil,
	}, {
		name:    "empty object with spaces",
		reqMeta: json.RawMessage(`{ }`),
		want:    nil,
	}, {
		name:    "changed object",
		reqMeta: json.RawMessage(`{"elastic":{"agent":{"version":"9.4.0"}}}`),
		want:    []byte(`{"elastic":{"agent":{"version":"9.4.0"}}}`),
	}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMeta(testlog.SetLogger(t), &model.Agent{LocalMetadata: storedMeta}, &CheckinRequest{LocalMetadata: &tc.reqMeta})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func requireMarshalJSON(t *testing.T, obj interface{}) json.RawMessage {
	data, err := json.Marshal(obj)
	require.NoError(t, err)
	return data
}

<<<<<<< HEAD
=======
func TestIsInvalidAPIKeyErr(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{name: "ErrAPIKeyNotFound", err: apikey.ErrAPIKeyNotFound, expected: true},
		{name: "ErrUnauthorized", err: apikey.ErrUnauthorized, expected: true},
		{name: "ErrAPIKeyNotEnabled", err: ErrAPIKeyNotEnabled, expected: true},
		{name: "ErrAgentInactive", err: ErrAgentInactive, expected: true},
		{name: "wrapped ErrAPIKeyNotFound", err: fmt.Errorf("outer: %w", apikey.ErrAPIKeyNotFound), expected: true},
		{name: "wrapped ErrAgentInactive", err: fmt.Errorf("outer: %w", ErrAgentInactive), expected: true},
		{name: "ErrNoAuthHeader", err: apikey.ErrNoAuthHeader, expected: false},
		{name: "ErrMalformedHeader", err: apikey.ErrMalformedHeader, expected: false},
		{name: "ErrAgentCorrupted", err: ErrAgentCorrupted, expected: false},
		{name: "ErrAgentIdentity", err: ErrAgentIdentity, expected: false},
		{name: "generic error", err: errors.New("some other error"), expected: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, isInvalidAPIKeyErr(tc.err))
		})
	}
}

func TestGetAgentAndVerifyAPIKeyID(t *testing.T) {
	const (
		agentID         = "agent-id"
		requestAPIKeyID = "request-api-key-id"
	)
	tests := []struct {
		name           string
		storedAPIKeyID string
		readErr        error
		wantAgent      *model.Agent
		wantErr        error
	}{
		{
			name:           "an agent with the API key of the request is returned",
			storedAPIKeyID: requestAPIKeyID,
			wantAgent:      &model.Agent{Id: agentID, AccessAPIKeyID: requestAPIKeyID},
		},
		{
			name:           "an agent with another API key is a wrong identity",
			storedAPIKeyID: "other-api-key-id",
			wantErr:        ErrAgentIdentity,
		},
		{
			name:    "a missing agent is a wrong identity",
			readErr: es.ErrElasticNotFound,
			wantErr: ErrAgentIdentity,
		},
		{
			name:    "a rejected read keeps the error of the read",
			readErr: bulk.ErrTooManyBulkDispatches,
			wantErr: bulk.ErrTooManyBulkDispatches,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source, err := json.Marshal(model.Agent{AccessAPIKeyID: tt.storedAPIKeyID})
			require.NoError(t, err)
			bulker := ftesting.NewMockBulk()
			bulker.On("ReadRaw", mock.Anything, dl.FleetAgents, agentID, mock.Anything).
				Return(&bulk.MgetResponseItem{Found: true, Source: source}, tt.readErr)

			agent, err := getAgentAndVerifyAPIKeyID(t.Context(), bulker, agentID, requestAPIKeyID)
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.wantAgent, agent)
		})
	}
}

func TestWriteEmptyPolicyChangeResponse(t *testing.T) {
	verCon := mustBuildConstraints("8.0.0")
	cfg := &config.Server{}
	ct, err := NewCheckinT(verCon, cfg, nil, nil, nil, nil, nil, ftesting.NewMockBulk())
	require.NoError(t, err)

	agentID := "test-agent-id"
	wr := httptest.NewRecorder()
	logger := testlog.SetLogger(t)

	err = ct.writeEmptyPolicyChangeResponse(logger, wr, agentID)
	require.NoError(t, err)

	resp := wr.Result()
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var checkinResp CheckinResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&checkinResp))

	assert.Equal(t, "checkin", checkinResp.Action)
	require.Len(t, checkinResp.Actions, 1)

	action := checkinResp.Actions[0]
	assert.Equal(t, agentID, action.AgentId)
	assert.Equal(t, POLICYCHANGE, action.Type)
	assert.NotEmpty(t, action.Id)
	assert.NotEmpty(t, action.CreatedAt)

	pc, err := action.Data.AsActionPolicyChange()
	require.NoError(t, err)
	assert.Empty(t, pc.Policy.Inputs)
}

// TestHandleInvalidAPIKey_Escalation verifies the three-step state machine:
//
//	1st invalid checkin → POLICY_CHANGE
//	2nd invalid checkin → UNENROLL
//	3rd+ invalid checkin → original 401 error
//	after 1 hour → state resets
func TestHandleInvalidAPIKey_Escalation(t *testing.T) {
	verCon := mustBuildConstraints("8.0.0")
	cfg := &config.Server{}
	ct, err := NewCheckinT(verCon, cfg, nil, nil, nil, nil, nil, ftesting.NewMockBulk())
	require.NoError(t, err)

	const agentID = "escalation-agent"
	logger := testlog.SetLogger(t)
	origErr := apikey.ErrUnauthorized

	call := func() (ActionType, error) {
		wr := httptest.NewRecorder()
		herr := ct.handleInvalidAPIKey(logger, wr, agentID, origErr)
		if herr != nil {
			return "", herr
		}
		var resp CheckinResponse
		require.NoError(t, json.NewDecoder(wr.Body).Decode(&resp))
		require.Len(t, resp.Actions, 1)
		return resp.Actions[0].Type, nil
	}

	// 1st call → POLICY_CHANGE
	actionType, err := call()
	require.NoError(t, err)
	assert.Equal(t, POLICYCHANGE, actionType)

	// 2nd call → UNENROLL
	actionType, err = call()
	require.NoError(t, err)
	assert.Equal(t, UNENROLL, actionType)

	// 3rd call → original error (401)
	_, err = call()
	assert.ErrorIs(t, err, origErr)

	// 4th call → still original error
	_, err = call()
	assert.ErrorIs(t, err, origErr)

	// Simulate state expiry by backdating firstSeen.
	state, ok := ct.invalidKeyStates.Load(agentID)
	require.True(t, ok)
	state.firstSeen = time.Now().Add(-(invalidKeyStateReset + time.Second))
	ct.invalidKeyStates.Store(agentID, state)

	// After reset → back to POLICY_CHANGE
	actionType, err = call()
	require.NoError(t, err)
	assert.Equal(t, POLICYCHANGE, actionType)
}

// makeAPIKeyAuthHeader returns an Authorization header value for the given key id and secret.
func makeAPIKeyAuthHeader(id, secret string) string {
	token := base64.StdEncoding.EncodeToString([]byte(id + ":" + secret))
	return "ApiKey " + token
}

func TestHandleCheckin_GracefulForceUnenroll(t *testing.T) {
	const agentID = "test-agent-id"

	tests := []struct {
		name        string
		authErr     error
		flagEnabled bool
		wantStatus  int
		wantAction  ActionType
	}{
		{
			name:        "flag enabled, ErrAPIKeyNotFound returns POLICY_CHANGE on first occurrence",
			authErr:     apikey.ErrAPIKeyNotFound,
			flagEnabled: true,
			wantStatus:  http.StatusOK,
			wantAction:  POLICYCHANGE,
		},
		{
			name:        "flag enabled, ErrUnauthorized returns POLICY_CHANGE on first occurrence",
			authErr:     apikey.ErrUnauthorized,
			flagEnabled: true,
			wantStatus:  http.StatusOK,
			wantAction:  POLICYCHANGE,
		},
		{
			name:        "flag enabled, ErrAPIKeyNotEnabled returns POLICY_CHANGE on first occurrence",
			authErr:     ErrAPIKeyNotEnabled,
			flagEnabled: true,
			wantStatus:  http.StatusOK,
			wantAction:  POLICYCHANGE,
		},
		{
			name:        "flag disabled, ErrAPIKeyNotFound returns 401",
			authErr:     apikey.ErrAPIKeyNotFound,
			flagEnabled: false,
			wantStatus:  http.StatusUnauthorized,
		},
		{
			name:        "flag enabled, ErrNoAuthHeader is not intercepted",
			authErr:     apikey.ErrNoAuthHeader,
			flagEnabled: true,
			wantStatus:  http.StatusUnauthorized,
		},
	}

	verCon := mustBuildConstraints("8.0.0")

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Server{
				Features: config.FeatureFlags{
					GracefulForceUnenroll: config.GracefulForceUnenrollConfig{
						Enabled: tc.flagEnabled,
					},
				},
			}

			mCache := testcache.NewMockCache()
			mBulk := ftesting.NewMockBulk()

			var req *http.Request
			if errors.Is(tc.authErr, apikey.ErrNoAuthHeader) {
				// no Authorization header — triggers ErrNoAuthHeader before any bulker call
				req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
			} else if errors.Is(tc.authErr, ErrAPIKeyNotEnabled) {
				// ErrAPIKeyNotEnabled is produced by authAPIKey after APIKeyAuth returns
				// a disabled key (Enabled: false, nil error). SetAPIKey is then called
				// to update the cache before the error is surfaced.
				req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
				req.Header.Set("Authorization", makeAPIKeyAuthHeader("key-id", "key-secret"))
				mCache.On("ValidAPIKey", mock.Anything).Return(false)
				mBulk.On("APIKeyAuth", mock.Anything, mock.Anything).Return(&bulk.SecurityInfo{Enabled: false}, nil)
				mCache.On("SetAPIKey", mock.Anything, false)
			} else {
				req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
				req.Header.Set("Authorization", makeAPIKeyAuthHeader("key-id", "key-secret"))
				mCache.On("ValidAPIKey", mock.Anything).Return(false)
				mBulk.On("APIKeyAuth", mock.Anything, mock.Anything).Return((*bulk.SecurityInfo)(nil), tc.authErr)
			}

			ct, err := NewCheckinT(verCon, cfg, mCache, nil, nil, nil, nil, mBulk)
			require.NoError(t, err)

			logger := testlog.SetLogger(t)
			wr := httptest.NewRecorder()

			handleErr := ct.handleCheckin(logger, wr, req, agentID, "elastic-agent/8.0.0")

			if tc.wantStatus == http.StatusOK {
				// On success the handler writes the response itself and returns nil.
				require.NoError(t, handleErr)
				resp := wr.Result()
				defer resp.Body.Close()
				assert.Equal(t, http.StatusOK, resp.StatusCode)

				var checkinResp CheckinResponse
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&checkinResp))
				require.Len(t, checkinResp.Actions, 1)
				assert.Equal(t, tc.wantAction, checkinResp.Actions[0].Type)
				assert.Equal(t, agentID, checkinResp.Actions[0].AgentId)
				assert.NotEmpty(t, checkinResp.Actions[0].Id)
			} else {
				// On 401 the handler returns the error; the API layer writes the status.
				require.Error(t, handleErr)
				assert.ErrorIs(t, handleErr, tc.authErr)
			}

			mBulk.AssertExpectations(t)
			mCache.AssertExpectations(t)
		})
	}
}

>>>>>>> 8d12848 (Return the agent read error during authentication (#8395))
func TestValidateCheckinRequest(t *testing.T) {
	verCon := mustBuildConstraints("8.0.0")

	tests := []struct {
		name     string
		req      *http.Request
		cfg      *config.Server
		expErr   error
		expValid validatedCheckin
	}{
		{
			name: "Invalid JSON",
			req: &http.Request{
				Body: io.NopCloser(strings.NewReader(`{"invalidJson":}`)),
			},
			expErr: &BadRequestErr{msg: "unable to decode checkin request", nextErr: errors.New("invalid character '}' looking for beginning of value")},
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expValid: validatedCheckin{},
		},
		{
			name: "Missing checkin status",
			req: &http.Request{
				Body: io.NopCloser(strings.NewReader(`{"validJson": "test"}`)),
			},
			expErr: &BadRequestErr{msg: "checkin status missing"},
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expValid: validatedCheckin{},
		},
		{
			name: "Poll Timeout Parsing Error",
			req: &http.Request{
				Body: io.NopCloser(strings.NewReader(`{"validJson": "test", "status": "test", "poll_timeout": "not a timeout", "message": "test message"}`)),
			},
			expErr: &BadRequestErr{msg: "poll_timeout cannot be parsed as duration", nextErr: errors.New("time: invalid duration \"not a timeout\"")},
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expValid: validatedCheckin{},
		},
		{
			name: "gzip-compressed request body is decompressed before JSON decoding",
			req: func() *http.Request {
				var buf bytes.Buffer
				gz := gzip.NewWriter(&buf)
				_, _ = gz.Write([]byte(`{"status": "online", "message": "test message"}`))
				_ = gz.Close()
				return &http.Request{
					Header: http.Header{"Content-Encoding": []string{"gzip"}},
					Body:   io.NopCloser(&buf),
				}
			}(),
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expErr:   nil,
			expValid: validatedCheckin{},
		},
		{
			name: "invalid gzip request body returns bad request error",
			req: &http.Request{
				Header: http.Header{"Content-Encoding": []string{"gzip"}},
				Body:   io.NopCloser(strings.NewReader(`not gzip data`)),
			},
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expErr:   &BadRequestErr{msg: "unable to create gzip reader for request body", nextErr: gzip.ErrHeader},
			expValid: validatedCheckin{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkin, err := NewCheckinT(verCon, tc.cfg, nil, nil, nil, nil, nil, nil)
			assert.NoError(t, err)
			wr := httptest.NewRecorder()
			logger := testlog.SetLogger(t)
			valid, err := checkin.validateRequest(logger, wr, tc.req, time.Time{}, &model.Agent{LocalMetadata: json.RawMessage(`{}`)})
			if tc.expErr == nil {
				assert.NoError(t, err)
			} else {
				// Asserting error messages prior to ErrorAs because ErrorAs modifies
				// the target error. If we assert error messages after calling ErrorAs
				// we will end up with false positives.
				assert.Equal(t, tc.expErr.Error(), err.Error())
				assert.ErrorAs(t, err, &tc.expErr)
				assert.Equal(t, tc.expValid, valid)
			}
		})
	}
}

// TestProcessPolicySecretPathsConcurrentDispatch ensures processPolicy does not
// mutate the shared ParsedPolicy.SecretKeys when concurrent checkin goroutines
// process the same policy revision fan-out.
// Regression test for https://github.com/elastic/fleet-server/issues/7739
func TestProcessPolicySecretPathsConcurrentDispatch(t *testing.T) {
	logger := testlog.SetLogger(t)

	// Two input-level secrets so the sort in processPolicy has real work to do.
	const payload = `{
		"outputs": {
			"default": {
				"type": "logstash"
			}
		},
		"inputs": [
			{
				"type": "logfile",
				"vars": {
					"username": "$co.elastic.secret{SEC_A}",
					"password": "$co.elastic.secret{SEC_B}"
				}
			}
		],
		"secret_references": [
			{"id": "SEC_A"},
			{"id": "SEC_B"}
		]
	}`

	const agents = 2

	var d model.PolicyData
	err := json.Unmarshal([]byte(payload), &d)
	require.NoError(t, err)

	bulker := ftesting.NewMockBulk()
	pp, err := policy.NewParsedPolicy(t.Context(), bulker, model.Policy{
		PolicyID:    "policy1",
		RevisionIdx: 1,
		Data:        &d,
	})
	require.NoError(t, err)

	baseline := slices.Clone(pp.SecretKeys)
	require.Len(t, baseline, 2, "expected two input secret keys from NewParsedPolicy")

	var wg sync.WaitGroup
	secretPaths := make([][]string, agents)
	errs := make([]error, agents)
	for a := range agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			agent := &model.Agent{
				ESDocument: model.ESDocument{Id: fmt.Sprintf("agent%d", a)},
			}
			action, err := processPolicy(t.Context(), logger, bulker, agent, pp.Clone())
			if err != nil {
				errs[a] = err
				return
			}
			pc, err := action.Data.AsActionPolicyChange()
			if err != nil {
				errs[a] = err
				return
			}
			if pc.Policy.SecretPaths != nil {
				secretPaths[a] = *pc.Policy.SecretPaths
			}
		}()
	}
	wg.Wait()

	for a := range agents {
		require.NoError(t, errs[a], "agent %d processPolicy failed", a)
		assert.Equal(t, []string{"inputs.0.vars.password", "inputs.0.vars.username"}, secretPaths[a],
			"agent %d received incorrect secret paths", a)
	}
	assert.Equal(t, baseline, pp.SecretKeys, "shared ParsedPolicy.SecretKeys was mutated")
}
