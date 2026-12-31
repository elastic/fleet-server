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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elastic/fleet-server/v7/internal/pkg/apikey"
	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/cache"
	"github.com/elastic/fleet-server/v7/internal/pkg/checkin"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	monitormock "github.com/elastic/fleet-server/v7/internal/pkg/monitor/mock"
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

func (m *mockPolicyMonitor) LatestRev(ctx context.Context, id string) int64 {
	args := m.Called(ctx, id)
	rev, _ := args.Get(0).(int64)
	return rev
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
		raw:    json.RawMessage(`{"sources":["https://localhost:8080"],"version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"source_uri":"https://localhost:8080","sources":["https://localhost:8080"],"version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action populates source uri from sources",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"sources":["https://first.example.com","https://second.example.com"],"version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"source_uri":"https://first.example.com","sources":["https://first.example.com","https://second.example.com"],"version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action populates sources from source uri",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"source_uri":"https://legacy.example.com","version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"source_uri":"https://legacy.example.com","sources":["https://legacy.example.com"],"version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action uses sources over source uri",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"source_uri":"https://legacy.example.com","sources":["https://new.example.com"],"version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"source_uri":"https://new.example.com","sources":["https://new.example.com"],"version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action uses empty sources over source uri",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"source_uri":"https://legacy.example.com","sources":[],"version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"sources":[],"version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action does not populate sources from empty source uri",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"source_uri":"","version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"source_uri":"","sources":[],"version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action handles empty source_uri and sources",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"version":"1.2.3"}`),
		expect: Action_Data{json.RawMessage(`{"version":"1.2.3"}`)},
		hasErr: false,
	}, {
		name:   "upgrade action fails with too many sources",
		aType:  UPGRADE,
		raw:    json.RawMessage(`{"sources":["https://s1","https://s2","https://s3","https://s4","https://s5","https://s6","https://s7","https://s8","https://s9","https://s10","https://s11","https://s12","https://s13","https://s14","https://s15","https://s16","https://s17","https://s18","https://s19","https://s20","https://s21"],"version":"1.2.3"}`),
		expect: Action_Data{},
		hasErr: true,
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
		name:   "uninstall action (no data)",
		aType:  UNINSTALL,
		expect: Action_Data{},
		hasErr: false,
	}, {
		name:   "uninstall action ignores any data",
		aType:  UNINSTALL,
		raw:    json.RawMessage(`{"ignored":"value"}`),
		expect: Action_Data{},
		hasErr: false,
	}, {
		name:   "restart action",
		aType:  RESTART,
		expect: Action_Data{},
		hasErr: false,
	}, {
		name:   "migrate action - nil input fails",
		aType:  MIGRATE,
		raw:    nil,
		expect: Action_Data{},
		hasErr: true,
	}, {
		name:   "migrate action - missing required field",
		aType:  MIGRATE,
		raw:    json.RawMessage(`{}`),
		expect: Action_Data{json.RawMessage(`{"enrollment_token":"","target_uri":""}`)},
		hasErr: false,
	}, {
		name:   "migrate action",
		aType:  MIGRATE,
		raw:    json.RawMessage(`{"enrollment_token":"et","target_uri":"turi"}`),
		expect: Action_Data{json.RawMessage(`{"enrollment_token":"et","target_uri":"turi"}`)},
		hasErr: false,
	}, {
		name:   "privilege level change action - with data",
		aType:  PRIVILEGELEVELCHANGE,
		raw:    json.RawMessage(`{"unprivileged":true,"user_info":{"password":"1q2w3e","username":"demo"}}`),
		expect: Action_Data{json.RawMessage(`{"unprivileged":true,"user_info":{"password":"1q2w3e","username":"demo"}}`)},
		hasErr: false,
	}, {
		name:   "privilege level change action",
		aType:  PRIVILEGELEVELCHANGE,
		raw:    json.RawMessage(`{}`),
		expect: Action_Data{json.RawMessage(`{"unprivileged":false}`)},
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
	}, {
		name:    "upgrade action",
		actions: []model.Action{{ActionID: "1234", Type: "UPGRADE", Data: json.RawMessage(`{"sources":["https://first.example.com","https://second.example.com"],"version":"9.6.0"}`)}},
		resp: []Action{{
			AgentId: "agent-id",
			Id:      "1234",
			Type:    UPGRADE,
			Data:    Action_Data{json.RawMessage(`{"source_uri":"https://first.example.com","sources":["https://first.example.com","https://second.example.com"],"version":"9.6.0"}`)},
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
			{
				ActionID: "91011",
				Type:     "MIGRATE",
				Data:     json.RawMessage(`{"enrollment_token":"et","policy_id":"pid","target_uri":"turi"}`),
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
		}, {
			AgentId: "agent-id",
			Id:      "91011",
			Type:    MIGRATE,
			Data:    Action_Data{json.RawMessage(`{"enrollment_token":"et","target_uri":"turi"}`)},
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
		}, {
			ActionID: "9012",
			Type:     "RESTART",
		}, {
			ActionID: "3456",
			Type:     "UNINSTALL",
		}},
		resp: []model.Action{{
			ActionID: "1234",
			Type:     "UPGRADE",
		}, {
			ActionID: "5678",
			Type:     "UNENROLL",
		}, {
			ActionID: "9012",
			Type:     "RESTART",
		}, {
			ActionID: "3456",
			Type:     "UNINSTALL",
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
			ctx := t.Context()
			verCon := mustBuildConstraints("8.0.0")
			cfg := &config.Server{}
			c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
			bc := checkin.NewBulk(nil)
			pm := &mockPolicyMonitor{}
			ct, err := NewCheckinT(verCon, cfg, c, bc, pm, nil, nil, nil)
			assert.NoError(t, err)

			resp, _ := ct.resolveSeqNo(ctx, logger, tc.req, tc.agent)
			assert.Equal(t, tc.resp, resp)
			pm.AssertExpectations(t)
		})
	}

}

func TestProcessUpgradeDetails(t *testing.T) {
	errBoom := errors.New("boom")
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
	retryFuture := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	retryJustPassed := time.Now().Add(-10 * time.Second).UTC().Format(time.RFC3339)
	retryPast := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	// expectActionLookup serves the upgrade action from Elasticsearch; it is always read so the result
	// carries the action's namespaces, which the action cache does not retain.
	expectActionLookup := func(mBulk *ftesting.MockBulk) {
		mBulk.On("Search", mock.Anything, dl.FleetActions, mock.Anything, mock.Anything).Return(
			&es.ResultT{Hits: []es.HitT{{Source: []byte(`{"action_id": "test-action", "namespaces": ["default"]}`)}}}, nil).Once()
	}
	// resultMatches matches the JSON of a created action result; the create must not request a refresh.
	expectResult := func(mBulk *ftesting.MockBulk, wantErr string) {
		expectActionLookup(mBulk)
		mBulk.On("Create", mock.Anything, dl.FleetActionsResults, "test-action:doc-ID", mock.MatchedBy(func(p []byte) bool {
			var r model.ActionResult
			if err := json.Unmarshal(p, &r); err != nil {
				return false
			}
			return r.ActionID == "test-action" && r.AgentID == "doc-ID" && r.Error == wantErr && slices.Equal(r.Namespaces, []string{"default"})
		}), mock.MatchedBy(func(opts []bulk.Opt) bool { return len(opts) == 0 })).Return("", nil).Once()
	}
	// expectRollbackActionSuccess serves an UPGRADE action that requests a rollback and expects a
	// result without an error: UPG_ROLLBACK is the successful outcome of such an action.
	expectRollbackActionSuccess := func(mBulk *ftesting.MockBulk) {
		mBulk.On("Search", mock.Anything, dl.FleetActions, mock.Anything, mock.Anything).Return(
			&es.ResultT{Hits: []es.HitT{{Source: []byte(`{"action_id": "test-action", "namespaces": ["default"], "data": {"version": "9.3.0", "rollback": true}}`)}}}, nil).Once()
		mBulk.On("Create", mock.Anything, dl.FleetActionsResults, "test-action:doc-ID", mock.MatchedBy(func(p []byte) bool {
			var r model.ActionResult
			return json.Unmarshal(p, &r) == nil && r.ActionID == "test-action" && r.Error == "" && slices.Equal(r.Namespaces, []string{"default"})
		}), mock.Anything).Return("", nil).Once()
	}
	// updateClearsStartedAt matches an agent update that clears upgrade_started_at.
	updateClearsStartedAt := mock.MatchedBy(func(p []byte) bool {
		d := struct {
			Doc map[string]any `json:"doc"`
		}{}
		if err := json.Unmarshal(p, &d); err != nil {
			return false
		}
		v, ok := d.Doc[dl.FieldUpgradeStartedAt]
		return ok && v == nil
	})
	// withResultAt serves the upgrade action created at actionCreatedAt (Kibana also writes that
	// timestamp to the agent's upgrade_started_at) and expects the result without an error.
	withResultAt := func(actionCreatedAt string) func(*ftesting.MockBulk) {
		return func(mBulk *ftesting.MockBulk) {
			// The action ID can be shared by the batches of a bulk upgrade, so the lookup must be
			// limited to the action document addressed to this agent.
			forThisAgent := mock.MatchedBy(func(body []byte) bool {
				return bytes.Contains(body, []byte(`"test-action"`)) && bytes.Contains(body, []byte(`"agents"`)) && bytes.Contains(body, []byte(`"doc-ID"`))
			})
			mBulk.On("Search", mock.Anything, dl.FleetActions, forThisAgent, mock.Anything).Return(
				&es.ResultT{Hits: []es.HitT{{Source: []byte(`{"action_id": "test-action", "namespaces": ["default"], "@timestamp": "` + actionCreatedAt + `"}`)}}}, nil).Once()
			mBulk.On("Create", mock.Anything, dl.FleetActionsResults, "test-action:doc-ID", mock.Anything, mock.Anything).Return("", nil).Once()
		}
	}
	// updateClearsDetailsOnly matches an agent update that clears the stored upgrade_details but
	// keeps upgrade_started_at, and does not set upgraded_at.
	updateClearsDetailsOnly := mock.MatchedBy(func(p []byte) bool {
		d := struct {
			Doc map[string]any `json:"doc"`
		}{}
		if err := json.Unmarshal(p, &d); err != nil {
			return false
		}
		details, hasDetails := d.Doc[dl.FieldUpgradeDetails]
		_, clearsStartedAt := d.Doc[dl.FieldUpgradeStartedAt]
		_, setsUpgradedAt := d.Doc[dl.FieldUpgradedAt]
		return hasDetails && details == nil && !clearsStartedAt && !setsUpgradedAt
	})
	// updateKeepsStartedAt matches an agent update that stores the details without clearing
	// upgrade_started_at.
	updateKeepsStartedAt := mock.MatchedBy(func(p []byte) bool {
		d := struct {
			Doc map[string]any `json:"doc"`
		}{}
		if err := json.Unmarshal(p, &d); err != nil {
			return false
		}
		_, cleared := d.Doc[dl.FieldUpgradeStartedAt]
		return !cleared && d.Doc[dl.FieldUpgradeDetails] != nil
	})
	// Shared setup for the table cases below.
	bulkOf := func(setup ...func(*ftesting.MockBulk)) func() *ftesting.MockBulk {
		return func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			for _, f := range setup {
				f(mBulk)
			}
			return mBulk
		}
	}
	withResult := func(wantErr string) func(*ftesting.MockBulk) {
		return func(mBulk *ftesting.MockBulk) { expectResult(mBulk, wantErr) }
	}
	withUpdate := func(body any) func(*ftesting.MockBulk) {
		return func(mBulk *ftesting.MockBulk) {
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", body, mock.Anything).Return(nil)
		}
	}
	withResultError := func(mBulk *ftesting.MockBulk) {
		expectActionLookup(mBulk)
		mBulk.On("Create", mock.Anything, dl.FleetActionsResults, "test-action:doc-ID", mock.Anything, mock.Anything).Return("", errBoom).Once()
	}
	withRollbackSuccess := expectRollbackActionSuccess
	actionInCache := func() *testcache.MockCache {
		mCache := testcache.NewMockCache()
		mCache.On("GetAction", "test-action").Return(model.Action{}, true)
		return mCache
	}
	emptyCache := func() *testcache.MockCache { return testcache.NewMockCache() }
	// updateStoresRetrying matches an agent update that stores a retryable download failure as
	// UPG_DOWNLOADING, with the failure as retry_error_msg, and keeps upgrade_started_at.
	updateStoresRetrying := mock.MatchedBy(func(p []byte) bool {
		d := struct {
			Doc map[string]json.RawMessage `json:"doc"`
		}{}
		if err := json.Unmarshal(p, &d); err != nil {
			return false
		}
		if _, cleared := d.Doc[dl.FieldUpgradeStartedAt]; cleared {
			return false
		}
		var ud struct {
			State    string `json:"state"`
			Metadata struct {
				RetryErrorMsg string `json:"retry_error_msg"`
			} `json:"metadata"`
		}
		return json.Unmarshal(d.Doc[dl.FieldUpgradeDetails], &ud) == nil && ud.State == "UPG_DOWNLOADING" && ud.Metadata.RetryErrorMsg == "copy failed"
	})
	tests := []struct {
		name    string
		agent   *model.Agent
		details *UpgradeDetails
		ver     string
		wantVer *string // the version to save, when checked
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
					Hits: []es.HitT{
						{Source: []byte(`{"action_id": "test-action"}`)},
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
		name:    "upgrade requested action not found",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{ActionId: "test-action", State: UpgradeDetailsStateUPGREQUESTED},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Search", mock.Anything, dl.FleetActions, mock.Anything, mock.Anything).Return(&es.ResultT{}, es.ErrNotFound)
			mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", mock.Anything, mock.Anything, mock.Anything).Return(nil)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, false)
			return mCache
		},
		err: nil,
	}, {
		name:    "upgrade requested action failed to fetch",
		agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
		details: &UpgradeDetails{ActionId: "test-action", State: UpgradeDetailsStateUPGREQUESTED},
		bulk: func() *ftesting.MockBulk {
			mBulk := ftesting.NewMockBulk()
			mBulk.On("Search", mock.Anything, dl.FleetActions, mock.Anything, mock.Anything).Return(&es.ResultT{}, es.ErrTimeout)
			return mBulk
		},
		cache: func() *testcache.MockCache {
			mCache := testcache.NewMockCache()
			mCache.On("GetAction", "test-action").Return(model.Action{}, false)
			return mCache
		},
		err: es.ErrTimeout,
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
				expectResult(mBulk, "failed")
				mBulk.On("Update", mock.Anything, dl.FleetAgents, "doc-ID", updateClearsStartedAt, mock.Anything).Return(nil)
				return mBulk
			},
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "test-action").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}, {
			name:  "upgrade failed while download retries remain is stored as downloading, without a result",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"copy failed","failed_state":"UPG_DOWNLOADING","retry_until":"` + retryFuture + `"}`)},
			},
			bulk:  bulkOf(withUpdate(updateStoresRetrying)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade failed shortly after retry_until is still stored as downloading",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"copy failed","failed_state":"UPG_DOWNLOADING","retry_until":"` + retryJustPassed + `"}`)},
			},
			bulk:  bulkOf(withUpdate(updateStoresRetrying)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade failed after retry_until records the final failure",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed to get upgrade artifact","failed_state":"UPG_DOWNLOADING","retry_until":"` + retryPast + `"}`)},
			},
			bulk:  bulkOf(withResult("failed to get upgrade artifact"), withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade failed in extraction without retry_until records the failure immediately",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"extract failed","failed_state":"UPG_EXTRACTING"}`)},
			},
			bulk:  bulkOf(withResult("extract failed"), withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade failed after retry_until records the failure over stored download progress",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_DOWNLOADING"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed to get upgrade artifact","failed_state":"UPG_DOWNLOADING","retry_until":"` + retryPast + `"}`)},
			},
			bulk:  bulkOf(withResult("failed to get upgrade artifact"), withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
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
		}, {
			name:  "upgrade failed already recorded",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_FAILED"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed"}`)},
			},
			bulk:  bulkOf(withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade failed without action_id does not create a result",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed"}`)},
			},
			bulk: bulkOf(withUpdate(updateClearsStartedAt)),
			cache: func() *testcache.MockCache {
				mCache := testcache.NewMockCache()
				mCache.On("GetAction", "").Return(model.Action{}, true)
				return mCache
			},
			err: nil,
		}, {
			name:  "upgrade failed result create error stores the details, keeps upgrade_started_at and does not fail the check-in",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed"}`)},
			},
			bulk:  bulkOf(withResultError, withUpdate(updateKeepsStartedAt)),
			cache: actionInCache,
			err:   nil, // the check-in does not fail, the result is retried later
		}, {
			name:  "upgrade rollback result create error stores the rollback over a watched upgrade",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_WATCHING"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGROLLBACK,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"reason":"watch failed"}`)},
			},
			bulk:  bulkOf(withResultError, withUpdate(updateKeepsStartedAt)),
			cache: actionInCache,
			err:   nil, // the check-in does not fail, the result is retried later
		}, {
			name:  "upgrade failed re-reported with upgrade_started_at still set creates the missing result",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_FAILED"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed"}`)},
			},
			bulk:  bulkOf(withResult("failed"), withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade rollback with reason",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGROLLBACK,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"reason":"watch failed"}`)},
			},
			bulk:  bulkOf(withResult("upgrade rolled back: watch failed"), withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "requested rollback is recorded as a success",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGROLLBACK,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"reason":"manual rollback requested to version 9.3.0"}`)},
			},
			bulk:  bulkOf(withRollbackSuccess, withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade rollback without reason",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGROLLBACK,
			},
			bulk:  bulkOf(withResult("upgrade rolled back"), withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:  "upgrade rollback already recorded",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_ROLLBACK"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGROLLBACK,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"reason":"watch failed"}`)},
			},
			bulk:  bulkOf(withUpdate(updateClearsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:    "checkin details nil after a canceled scheduled upgrade records no result",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_SCHEDULED"}},
			details: nil,
			bulk:    bulkOf(withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil does not repeat a settled stored failure",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_FAILED"}},
			details: nil,
			bulk:    bulkOf(withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil records a failure whose result could not be created",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_FAILED"}},
			details: nil,
			bulk:    bulkOf(withResult("upgrade failed"), withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil records a rollback whose result could not be created",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_ROLLBACK"}},
			details: nil,
			ver:     "9.3.0",
			bulk:    bulkOf(withResult("upgrade rolled back"), withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil records a requested rollback whose result could not be created as a success",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_ROLLBACK"}},
			details: nil,
			ver:     "9.3.0",
			bulk:    bulkOf(withRollbackSuccess, withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil result create error keeps the stored details and does not fail the check-in",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_WATCHING"}},
			details: nil,
			bulk:    bulkOf(withResultError), // no update: the details are cleared once the result exists
			cache:   emptyCache,
			err:     nil,
		}, {
			name:  "upgrade failed re-reported while a later upgrade is scheduled keeps that upgrade_started_at",
			agent: &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-02T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_FAILED"}},
			details: &UpgradeDetails{
				ActionId: "test-action",
				State:    UpgradeDetailsStateUPGFAILED,
				Metadata: &UpgradeDetails_Metadata{json.RawMessage(`{"error_msg":"failed"}`)},
			},
			bulk:  bulkOf(withResultAt("2026-01-01T00:00:00Z"), withUpdate(updateKeepsStartedAt)),
			cache: actionInCache,
			err:   nil,
		}, {
			name:    "checkin details nil keeps the upgrade_started_at of a later upgrade scheduled after the completed one",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-02T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_WATCHING"}},
			details: nil,
			bulk:    bulkOf(withResultAt("2026-01-01T00:00:00Z"), withUpdate(updateClearsDetailsOnly)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil result create error keeps the stored version when the version change is the only sign of success",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_RESTARTING"}},
			details: nil,
			ver:     "9.4.0",
			wantVer: new(""),
			bulk:    bulkOf(withResultError),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil result create error saves the version when the stored state shows the upgrade completed",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_WATCHING"}},
			details: nil,
			ver:     "9.4.0",
			wantVer: new("9.4.0"),
			bulk:    bulkOf(withResultError),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil saves the version once the result is recorded",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_RESTARTING"}},
			details: nil,
			ver:     "9.4.0",
			wantVer: new("9.4.0"),
			bulk:    bulkOf(withResult(""), withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil records an unsettled failure with its stored error_msg",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_FAILED", Metadata: &model.Metadata{ErrorMsg: "failed to get upgrade artifact"}}},
			details: nil,
			bulk:    bulkOf(withResult("failed to get upgrade artifact"), withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil records an unsettled rollback with its stored reason",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeStartedAt: "2026-01-01T00:00:00Z", UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_ROLLBACK", Metadata: &model.Metadata{Reason: "watch failed"}}},
			details: nil,
			bulk:    bulkOf(withResult("upgrade rolled back: watch failed"), withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil completes a stored upgrade, success result created",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_WATCHING"}},
			details: nil,
			bulk:    bulkOf(withResult(""), withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}, {
			name:    "checkin details nil after rollback does not create a success result",
			agent:   &model.Agent{ESDocument: esd, Agent: &model.AgentMetadata{ID: "test-agent"}, UpgradeDetails: &model.UpgradeDetails{ActionID: "test-action", State: "UPG_ROLLBACK"}},
			details: nil,
			bulk:    bulkOf(withUpdate(mock.Anything)),
			cache:   emptyCache,
			err:     nil,
		}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mBulk := tc.bulk()
			mCache := tc.cache()

			ct := &CheckinT{
				cache:  mCache,
				bulker: mBulk,
			}

			gotVer, err := ct.processUpgradeDetails(context.Background(), tc.agent, tc.details, tc.ver)
			if tc.wantVer != nil {
				assert.Equal(t, *tc.wantVer, gotVer, "version to save")
			}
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
	con, _, err := BuildVersionConstraint(verStr, "")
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
				Components: degradedInputReqComponents,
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
				Components: degradedInputReqComponents,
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
				Components: degradedInputReqComponents,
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
				Components: degradedInputReqComponents,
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
			got, err := parseMeta(testlog.SetLogger(t), &model.Agent{LocalMetadata: storedMeta}, &CheckinRequest{LocalMetadata: tc.reqMeta})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func requireMarshalJSON(t *testing.T, obj any) json.RawMessage {
	data, err := json.Marshal(obj)
	require.NoError(t, err)
	return data
}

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
			name: "local metadata has fips attribute",
			req: &http.Request{
				Body: io.NopCloser(strings.NewReader(`{"status": "online", "message": "test message", "local_metadata": {"elastic": {"agent": {"id": "testid", "fips": true}}}}`)),
			},
			expErr: nil,
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expValid: validatedCheckin{
				rawMeta:               []byte(`{"elastic": {"agent": {"id": "testid", "fips": true}}}`),
				rawAvailableRollbacks: []byte(`[]`),
			},
		},
		{
			name: "Available rollbacks are correctly parsed",
			req: &http.Request{
				Body: io.NopCloser(strings.NewReader(`{"validJson": "test", "status": "test", "message": "test message", "upgrade":{ "rollbacks": [{"version": "1.2.3-SNAPSHOT", "valid_until": "2025-11-27T15:12:44Z"}]}}`)),
			},
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expErr: nil,
			expValid: validatedCheckin{
				rawAvailableRollbacks: []byte(`[{"version": "1.2.3-SNAPSHOT", "valid_until": "2025-11-27T15:12:44Z"}]`),
			},
		},
		{
			name: "Available rollbacks are incorrectly formatted (string instead of array): no error returned but the rawAvailableRollbacks are set to nil",
			req: &http.Request{
				Body: io.NopCloser(strings.NewReader(`{"validJson": "test", "status": "test", "message": "test message", "upgrade":{"rollbacks": "foobar"}}`)),
			},
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody: 0,
					},
				},
			},
			expErr: nil,
			expValid: validatedCheckin{
				rawAvailableRollbacks: nil,
			},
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
			expErr: nil,
			expValid: validatedCheckin{
				rawAvailableRollbacks: []byte(`[]`),
			},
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
		{
			name: "gzip compressed request body exceeds max agent doc size limit",
			req: func() *http.Request {
				var buf bytes.Buffer
				gz := gzip.NewWriter(&buf)
				_, _ = gz.Write([]byte(`{"status": "online", "message": "`))
				_, _ = gz.Write(bytes.Repeat([]byte("a"), 1024))
				_, _ = gz.Write([]byte(`"}`))
				_ = gz.Close()
				return &http.Request{
					Header: http.Header{"Content-Encoding": []string{"gzip"}},
					Body:   io.NopCloser(&buf),
				}
			}(),
			cfg: &config.Server{
				Limits: config.ServerLimits{
					CheckinLimit: config.Limit{
						MaxBody:             512, // compressed body is lower than doc size
						MaxBodyDecompressed: 1024,
					},
				},
			},
			expErr: &BadRequestErr{msg: "unable to decode checkin request", nextErr: &http.MaxBytesError{Limit: 1024}},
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
				assert.Equal(t, tc.expValid.rawMeta, valid.rawMeta)
				if tc.expValid.rawAvailableRollbacks == nil {
					assert.Nil(t, valid.rawAvailableRollbacks)
				} else {
					assert.JSONEq(t, string(tc.expValid.rawAvailableRollbacks), string(valid.rawAvailableRollbacks))
				}
			} else {
				// Asserting error messages prior to ErrorAs because ErrorAs modifies
				// the target error. If we assert error messages after calling ErrorAs
				// we will end up with false positives.
				assert.Equal(t, tc.expErr.Error(), err.Error())
				assert.ErrorAs(t, err, &tc.expErr)
			}
		})
	}
}

func TestProcessPolicyDetails(t *testing.T) {
	policyID := "policy-id"
	revIDX2 := int64(2)
	tests := []struct {
		name             string
		agent            *model.Agent
		req              *CheckinRequest
		getPolicyMonitor func() *mockPolicyMonitor
		revIDX           int64
		returnsOpts      bool
		err              error
	}{{
		name: "request has no policy details",
		agent: &model.Agent{
			PolicyRevisionIdx: 1,
		},
		req: &CheckinRequest{},
		getPolicyMonitor: func() *mockPolicyMonitor {
			return &mockPolicyMonitor{}
		},
		revIDX:      1,
		returnsOpts: false,
		err:         nil,
	}, {
		name: "policy reassign detected",
		agent: &model.Agent{
			Agent: &model.AgentMetadata{
				ID: "agent-id",
			},
			PolicyID:          "new-policy-id",
			AgentPolicyID:     policyID,
			PolicyRevisionIdx: 2,
		},
		req: &CheckinRequest{
			AgentPolicyId:     &policyID,
			PolicyRevisionIdx: &revIDX2,
		},
		getPolicyMonitor: func() *mockPolicyMonitor {
			return &mockPolicyMonitor{}
		},
		revIDX:      0,
		returnsOpts: false,
		err:         nil,
	}, {
		name: "revision updated",
		agent: &model.Agent{
			Agent: &model.AgentMetadata{
				ID: "agent-id",
			},
			PolicyID:          policyID,
			AgentPolicyID:     policyID,
			PolicyRevisionIdx: 1,
		},
		req: &CheckinRequest{
			AgentPolicyId:     &policyID,
			PolicyRevisionIdx: &revIDX2,
		},
		getPolicyMonitor: func() *mockPolicyMonitor {
			pm := &mockPolicyMonitor{}
			pm.On("LatestRev", mock.Anything, policyID).Return(int64(2)).Once()
			return pm
		},
		revIDX:      2,
		returnsOpts: true,
		err:         nil,
	}, {
		name: "checkin revision is greater than the policy's latest revision",
		agent: &model.Agent{
			Agent: &model.AgentMetadata{
				ID: "agent-id",
			},
			PolicyID:          policyID,
			AgentPolicyID:     policyID,
			PolicyRevisionIdx: 1,
		},
		req: &CheckinRequest{
			AgentPolicyId:     &policyID,
			PolicyRevisionIdx: &revIDX2,
		},
		getPolicyMonitor: func() *mockPolicyMonitor {
			pm := &mockPolicyMonitor{}
			pm.On("LatestRev", mock.Anything, policyID).Return(int64(1)).Once()
			return pm
		},
		revIDX:      0,
		returnsOpts: true,
		err:         nil,
	}, {
		name: "agent_policy_id has changed",
		agent: &model.Agent{
			Agent: &model.AgentMetadata{
				ID: "agent-id",
			},
			PolicyID:          policyID,
			AgentPolicyID:     "old-policy-id",
			PolicyRevisionIdx: 1,
		},
		req: &CheckinRequest{
			AgentPolicyId:     &policyID,
			PolicyRevisionIdx: &revIDX2,
		},
		getPolicyMonitor: func() *mockPolicyMonitor {
			pm := &mockPolicyMonitor{}
			pm.On("LatestRev", mock.Anything, policyID).Return(int64(2)).Once()
			return pm
		},
		revIDX:      2,
		returnsOpts: true,
		err:         nil,
	}, {
		name: "agent does not have agent_policy_id present",
		agent: &model.Agent{
			Agent: &model.AgentMetadata{
				ID: "agent-id",
			},
			PolicyID:          policyID,
			PolicyRevisionIdx: 2,
		},
		req: &CheckinRequest{
			AgentPolicyId:     &policyID,
			PolicyRevisionIdx: &revIDX2,
		},
		getPolicyMonitor: func() *mockPolicyMonitor {
			pm := &mockPolicyMonitor{}
			pm.On("LatestRev", mock.Anything, policyID).Return(int64(2)).Once()
			return pm
		},
		revIDX:      2,
		returnsOpts: true,
		err:         nil,
	}, {
		name: "details present with no changes from agent doc",
		agent: &model.Agent{
			Agent: &model.AgentMetadata{
				ID: "agent-id",
			},
			AgentPolicyID:     policyID,
			PolicyID:          policyID,
			PolicyRevisionIdx: revIDX2,
		},
		req: &CheckinRequest{
			AgentPolicyId:     &policyID,
			PolicyRevisionIdx: &revIDX2,
		},
		getPolicyMonitor: func() *mockPolicyMonitor {
			pm := &mockPolicyMonitor{}
			pm.On("LatestRev", mock.Anything, policyID).Return(int64(2)).Once()
			return pm
		},
		revIDX:      2,
		returnsOpts: false,
		err:         nil,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := testlog.SetLogger(t)
			pm := tc.getPolicyMonitor()
			checkin := &CheckinT{
				cfg:    &config.Server{},
				bulker: ftesting.NewMockBulk(),
				pm:     pm,
			}

			revIDX, opts, err := checkin.processPolicyDetails(t.Context(), logger, tc.agent, tc.req)
			assert.Equal(t, tc.revIDX, revIDX)
			if tc.returnsOpts {
				assert.NotEmpty(t, opts)
			} else {
				assert.Empty(t, opts)
			}
			if tc.err != nil {
				assert.ErrorIs(t, tc.err, err)
			} else {
				assert.NoError(t, err)
			}
			pm.AssertExpectations(t)
		})
	}

	t.Run("IgnoreCheckinPolicyID flag is set", func(t *testing.T) {
		logger := testlog.SetLogger(t)
		checkin := &CheckinT{
			cfg: &config.Server{
				Features: config.FeatureFlags{
					IgnoreCheckinPolicyID: true,
				},
			},
		}
		revIDX, opts, err := checkin.processPolicyDetails(t.Context(), logger,
			&model.Agent{
				PolicyID:          policyID,
				PolicyRevisionIdx: 1,
			},
			&CheckinRequest{
				AgentPolicyId:     &policyID,
				PolicyRevisionIdx: &revIDX2,
			},
		)
		assert.NoError(t, err)
		assert.Equal(t, int64(1), revIDX)
		assert.Empty(t, opts)
	})
}

// the agent doc records revision 1, the agent runs revision 2 with key1, and revision 3 parked
// key1. A check-in reporting revision 2 must not retire key1; one reporting revision 3 must.
func TestProcessPolicyDetailsRetirementGate(t *testing.T) {
	const policyID = "policy-id"
	newAgent := func() *model.Agent {
		return &model.Agent{
			Id:                "agent-id",
			Agent:             &model.AgentMetadata{ID: "agent-id"},
			PolicyID:          policyID,
			AgentPolicyID:     policyID,
			PolicyRevisionIdx: 1,
			Outputs: map[string]*model.PolicyOutput{
				"default": {
					ToRetireAPIKeyIds: []model.ToRetireAPIKeyIdsItems{
						{ID: "key1", SecretID: "secret1", PolicyID: policyID, RevisionIdx: 3},
					},
				},
			},
		}
	}
	newCheckin := func(bulker *ftesting.MockBulk, latestRev int64) *CheckinT {
		pm := &mockPolicyMonitor{}
		pm.On("LatestRev", mock.Anything, policyID).Return(latestRev)
		return &CheckinT{cfg: &config.Server{}, bulker: bulker, pm: pm}
	}
	reqFor := func(rev int64) *CheckinRequest {
		id := policyID
		return &CheckinRequest{AgentPolicyId: &id, PolicyRevisionIdx: &rev}
	}

	t.Run("recorded=1 reported=2 parked=3 keeps the key", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)

		_, _, err := newCheckin(bulker, 3).processPolicyDetails(t.Context(), testlog.SetLogger(t), newAgent(), reqFor(2))
		require.NoError(t, err)

		bulker.AssertNotCalled(t, "APIKeyInvalidate", mock.Anything, mock.Anything)
		bulker.AssertNotCalled(t, "DeleteSecret", mock.Anything, mock.Anything)
	})

	t.Run("reported revision reaching the parking revision retires the key", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1"}).Return([]string{"key1"}, nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret1").Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", mock.Anything, mock.Anything).Return(nil).Once()

		_, _, err := newCheckin(bulker, 3).processPolicyDetails(t.Context(), testlog.SetLogger(t), newAgent(), reqFor(3))
		require.NoError(t, err)

		bulker.AssertExpectations(t)
	})

	t.Run("reported revision ahead of the monitor forces a resend and still retires the key", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1"}).Return([]string{"key1"}, nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret1").Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", mock.Anything, mock.Anything).Return(nil).Once()

		revIDX, opts, err := newCheckin(bulker, 2).processPolicyDetails(t.Context(), testlog.SetLogger(t), newAgent(), reqFor(3))
		require.NoError(t, err)

		assert.Equal(t, policy.RevisionForce, revIDX)
		assert.Len(t, opts, 2)
		bulker.AssertExpectations(t)
	})
}

// A check-in reporting the policy and revision the agent doc already records retries the records
// that were parked for that policy at or before the reported revision, so a failed retirement is
// not left until the next policy change.
func TestProcessPolicyDetailsRetriesRetirementOnUnchangedRevision(t *testing.T) {
	const policyID = "policy-id"
	newAgent := func(records ...model.ToRetireAPIKeyIdsItems) *model.Agent {
		return &model.Agent{
			Id:                "agent-id",
			Agent:             &model.AgentMetadata{ID: "agent-id"},
			PolicyID:          policyID,
			AgentPolicyID:     policyID,
			PolicyRevisionIdx: 3,
			Outputs: map[string]*model.PolicyOutput{
				"default": {ToRetireAPIKeyIds: records},
			},
		}
	}
	pm := &mockPolicyMonitor{}
	pm.On("LatestRev", mock.Anything, policyID).Return(int64(3))
	id, rev := policyID, int64(3)
	req := &CheckinRequest{AgentPolicyId: &id, PolicyRevisionIdx: &rev}

	notDue := []model.ToRetireAPIKeyIdsItems{
		{ID: "parkedLater", PolicyID: policyID, RevisionIdx: 4},
		{ID: "otherPolicy", PolicyID: "other-policy", RevisionIdx: 1},
		{ID: "legacy"},
	}

	t.Run("retries records due at the reported revision", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"due"}).Return([]string{"due"}, nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret1").Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", mock.Anything, mock.Anything).Return(nil).Once()
		checkin := &CheckinT{cfg: &config.Server{}, bulker: bulker, pm: pm}

		records := append([]model.ToRetireAPIKeyIdsItems{{ID: "due", SecretID: "secret1", PolicyID: policyID, RevisionIdx: 3}}, notDue...)
		revIDX, opts, err := checkin.processPolicyDetails(t.Context(), testlog.SetLogger(t), newAgent(records...), req)
		require.NoError(t, err)

		assert.Equal(t, int64(3), revIDX)
		assert.Empty(t, opts)
		bulker.AssertExpectations(t)
	})

	t.Run("leaves records that are not due", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		checkin := &CheckinT{cfg: &config.Server{}, bulker: bulker, pm: pm}

		_, _, err := checkin.processPolicyDetails(t.Context(), testlog.SetLogger(t), newAgent(notDue...), req)
		require.NoError(t, err)

		bulker.AssertNotCalled(t, "APIKeyInvalidate", mock.Anything, mock.Anything)
		bulker.AssertNotCalled(t, "Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

// TestProcessPolicyRemoteESServiceTokenSecretPaths ensures secret_path does not
// contain service_token for remote ES output as they are stripped before sending the policy to the agents

func TestProcessPolicyRemoteESServiceTokenSecretPaths(t *testing.T) {
	logger := testlog.SetLogger(t)

	const policyPayload = `{
  "id": "remote-with-secrets",
  "revision": 1,
  "outputs": {
    "default": {
      "type": "elasticsearch",
      "hosts": ["https://local.es.example:443"]
    },
    "OUTPUT_ID": {
      "type": "remote_elasticsearch",
      "hosts": ["https://remote.es.example:443"],
      "service_token": null,
      "secrets": {
        "service_token": {"id": "SERVICE_TOKEN_ID"},
        "ssl": {"key": {"id": "SSL_KEY_ID"}}
      }
    }
  },
  "output_permissions": {
    "default": {
      "_fallback": {
        "cluster": ["monitor"],
        "indices": [{"names": ["logs-*", "metrics-*"], "privileges": ["auto_configure", "create_doc"]}]
      }
    },
    "OUTPUT_ID": {
      "_fallback": {
        "cluster": ["monitor"],
        "indices": [{"names": ["logs-*", "metrics-*"], "privileges": ["auto_configure", "create_doc"]}]
      }
    }
  },
  "inputs": [],
  "secret_references": [
    {"id": "SERVICE_TOKEN_ID"},
    {"id": "SSL_KEY_ID"}
  ],
  "agent": {
    "monitoring": {
      "enabled": true,
      "use_output": "OUTPUT_ID",
      "logs": true,
      "metrics": true
    }
  },
  "fleet": {
    "hosts": ["http://localhost:8220"]
  }
}`

	var d model.PolicyData
	err := json.Unmarshal([]byte(policyPayload), &d)
	require.NoError(t, err)

	bulker := ftesting.NewMockBulk()
	pp, err := policy.NewParsedPolicy(t.Context(), bulker, model.Policy{
		PolicyID:    "policy1",
		RevisionIdx: 1,
		Data:        &d,
	})
	require.NoError(t, err)

	defaultOut := pp.Outputs["default"]
	remoteOut := pp.Outputs["OUTPUT_ID"]
	require.NotNil(t, defaultOut.Role)
	require.NotNil(t, remoteOut.Role)

	outputBulker := ftesting.NewMockBulk()
	bulker.On("CreateAndGetBulker", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(outputBulker, false, nil)

	defaultKey := bulk.APIKey{ID: "default-id", Key: "default-key"}
	remoteKey := bulk.APIKey{ID: "remote-id", Key: "remote-key"}
	agent := &model.Agent{
		Id: "agent1",
		Outputs: map[string]*model.PolicyOutput{
			"default": {
				APIKey:          defaultKey.Agent(),
				APIKeyID:        defaultKey.ID,
				PermissionsHash: defaultOut.Role.Sha2,
				Type:            policy.OutputTypeElasticsearch,
			},
			"OUTPUT_ID": {
				APIKey:          remoteKey.Agent(),
				APIKeyID:        remoteKey.ID,
				PermissionsHash: remoteOut.Role.Sha2,
				Type:            policy.OutputTypeRemoteElasticsearch,
			},
		},
	}

	action, _, err := processPolicy(t.Context(), logger, bulker, agent, pp, true, nil)
	require.NoError(t, err)

	pc, err := action.Data.AsActionPolicyChange()
	require.NoError(t, err)

	assert.NotContains(t, pc.Policy.SecretPaths, "outputs.OUTPUT_ID.service_token")
	assert.Contains(t, pc.Policy.SecretPaths, "outputs.OUTPUT_ID.ssl.key")

	remotePolicy, ok := pc.Policy.Outputs["OUTPUT_ID"].(map[string]any)
	require.True(t, ok)
	_, hasServiceToken := remotePolicy["service_token"]
	assert.False(t, hasServiceToken, "service_token should be deleted by Prepare before delivery to agents")
	assert.Equal(t, policy.OutputTypeElasticsearch, remotePolicy["type"])
}

// This test ensures that we stop preparing the policy in case we find that the stored output API key has changed since the agent was read.
// It is prepared again on next check-in.
func TestProcessPolicyStopsWhenOutputAPIKeyChanged(t *testing.T) {
	const policyPayload = `{
		"id": "policy1",
		"revision": 2,
		"outputs": {"ls": {"type": "logstash", "hosts": ["logstash:5044"]}},
		"inputs": []
	}`

	tests := []struct {
		name    string
		outputs map[string]*model.PolicyOutput
	}{
		{
			name:    "output switched from elasticsearch to logstash",
			outputs: map[string]*model.PolicyOutput{"ls": {APIKey: "key1:secret", APIKeyID: "key1", Type: policy.OutputTypeElasticsearch}},
		},
		{
			name:    "elasticsearch output removed",
			outputs: map[string]*model.PolicyOutput{"es": {APIKey: "key1:secret", APIKeyID: "key1", Type: policy.OutputTypeElasticsearch}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var d model.PolicyData
			require.NoError(t, json.Unmarshal([]byte(policyPayload), &d))

			bulker := ftesting.NewMockBulk()
			pp, err := policy.NewParsedPolicy(t.Context(), bulker, model.Policy{PolicyID: "policy1", RevisionIdx: 2, Data: &d})
			require.NoError(t, err)

			bulker.On("Update", mock.Anything, dl.FleetAgents, "agent1", mock.Anything, mock.Anything).
				Return(errors.New("output API key changed since the agent was read")).Once()

			agent := &model.Agent{Id: "agent1", Outputs: tc.outputs}
			action, _, err := processPolicy(t.Context(), testlog.SetLogger(t), bulker, agent, pp, true, nil)
			require.ErrorContains(t, err, policy.StaleOutputMsg)
			assert.Nil(t, action, "the policy must not be delivered")
			bulker.AssertExpectations(t)
		})
	}
}

// TestProcessPolicyPrunesAgentPinnedInputsSecretPaths ensures inputs pinned to other
// agents are not delivered and that secret_paths follow the shifted input/stream indexes.
func TestProcessPolicyPrunesAgentPinnedInputsSecretPaths(t *testing.T) {
	logger := testlog.SetLogger(t)

	const policyPayload = `{
  "id": "pinned-inputs",
  "revision": 1,
  "outputs": {"default": {"type": "elasticsearch", "hosts": ["https://local.es.example:443"]}},
  "output_permissions": {"default": {"_fallback": {"cluster": ["monitor"]}}},
  "secret_references": [{"id": "P0"}, {"id": "P1"}, {"id": "T0"}, {"id": "T1"}],
  "inputs": [
    {
      "id": "pinned-elsewhere",
      "type": "synthetics/http",
      "condition": "${agent.id} == 'agent2'",
      "secrets": {"pw": {"id": "P0"}}
    },
    {
      "id": "mixed",
      "type": "synthetics/browser",
      "secrets": {"pw": {"id": "P1"}},
      "streams": [
        {"id": "s0", "condition": "${agent.id} == 'agent2'", "secrets": {"tok": {"id": "T0"}}},
        {"id": "s1", "condition": "${agent.id} == 'agent1'", "secrets": {"tok": {"id": "T1"}}}
      ]
    }
  ]
}`

	var d model.PolicyData
	require.NoError(t, json.Unmarshal([]byte(policyPayload), &d))

	bulker := ftesting.NewMockBulk()
	pp, err := policy.NewParsedPolicy(t.Context(), bulker, model.Policy{
		PolicyID:    "policy1",
		RevisionIdx: 1,
		Data:        &d,
	})
	require.NoError(t, err)

	outputBulker := ftesting.NewMockBulk()
	bulker.On("CreateAndGetBulker", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(outputBulker, false, nil)

	defaultOut := pp.Outputs["default"]
	require.NotNil(t, defaultOut.Role)
	key := bulk.APIKey{ID: "default-id", Key: "default-key"}
	agent := &model.Agent{
		Id: "agent1",
		Outputs: map[string]*model.PolicyOutput{
			"default": {
				APIKey:          key.Agent(),
				APIKeyID:        key.ID,
				PermissionsHash: defaultOut.Role.Sha2,
				Type:            policy.OutputTypeElasticsearch,
			},
		},
	}

	t.Run("enabled", func(t *testing.T) {
		action, _, err := processPolicy(t.Context(), logger, bulker, agent, pp.Clone(), true, nil)
		require.NoError(t, err)
		pc, err := action.Data.AsActionPolicyChange()
		require.NoError(t, err)

		require.Len(t, pc.Policy.Inputs, 1)
		assert.Equal(t, "mixed", pc.Policy.Inputs[0]["id"])
		assert.ElementsMatch(t, []string{"inputs.0.pw", "inputs.0.streams.0.tok"}, pc.Policy.SecretPaths)

		input := pc.Policy.Inputs[0]
		assert.Equal(t, "P1_value", input["pw"])
		streams, ok := input["streams"].([]any)
		require.True(t, ok)
		require.Len(t, streams, 1)
		stream, ok := streams[0].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "T1_value", stream["tok"])
	})

	// feature_flags.evaluate_conditions.agent_id: false delivers every input.
	t.Run("disabled", func(t *testing.T) {
		action, _, err := processPolicy(t.Context(), logger, bulker, agent, pp.Clone(), false, nil)
		require.NoError(t, err)
		pc, err := action.Data.AsActionPolicyChange()
		require.NoError(t, err)

		require.Len(t, pc.Policy.Inputs, 2)
		assert.Equal(t, "pinned-elsewhere", pc.Policy.Inputs[0]["id"])
		assert.Equal(t, "mixed", pc.Policy.Inputs[1]["id"])
		streams, ok := pc.Policy.Inputs[1]["streams"].([]any)
		require.True(t, ok)
		assert.Len(t, streams, 2)
		assert.ElementsMatch(t, []string{"inputs.0.pw", "inputs.1.pw", "inputs.1.streams.0.tok", "inputs.1.streams.1.tok"}, pc.Policy.SecretPaths)
	})
}

// TestProcessPolicyAgentTags ensures that processPolicy injects the agent tags and records their hash
// only when agent.features.include_tags_in_events.enabled is true.
func TestProcessPolicyAgentTags(t *testing.T) {
	logger := testlog.SetLogger(t)

	flagOn := func() map[string]any {
		return map[string]any{"features": map[string]any{"include_tags_in_events": map[string]any{"enabled": true}}}
	}

	abHash, err := (&model.Agent{Tags: []string{"a", "b"}}).ComputeTagsHash()
	require.NoError(t, err)

	tests := []struct {
		name         string
		agentSection map[string]any
		tags         []string
		tagsHash     string
		wantTags     []any
		wantUpdate   bulk.UpdateFields
	}{
		{
			name:       "no agent section",
			tags:       []string{"a", "b"},
			wantTags:   []any{"a", "b"},
			wantUpdate: bulk.UpdateFields{dl.FieldTagsHash: abHash},
		},
		{
			name:         "flag off",
			agentSection: map[string]any{},
			tags:         []string{"a", "b"},
			wantTags:     []any{"a", "b"},
			wantUpdate:   bulk.UpdateFields{dl.FieldTagsHash: abHash},
		},
		{
			name:         "flag on, same hash",
			agentSection: flagOn(),
			tags:         []string{"a", "b"},
			tagsHash:     abHash,
			wantTags:     []any{"a", "b"},
		},
		{
			name:         "unsorted duplicate tags",
			agentSection: flagOn(),
			tags:         []string{"b", "a", "b"},
			tagsHash:     abHash,
			wantTags:     []any{"a", "b"},
		},
		{
			name:         "tags removed",
			agentSection: flagOn(),
			tagsHash:     abHash,
			wantUpdate:   bulk.UpdateFields{dl.FieldTagsHash: ""},
		},
		{
			name:         "no tags, no hash",
			agentSection: flagOn(),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := model.PolicyData{
				Outputs: map[string]map[string]any{
					"default": {"type": "elasticsearch", "hosts": []any{"https://local.es.example:443"}},
				},
				OutputPermissions: json.RawMessage(`{"default": {"_fallback": {"cluster": ["monitor"]}}}`),
				Agent:             tc.agentSection,
			}

			bulker := ftesting.NewMockBulk()
			pp, err := policy.NewParsedPolicy(t.Context(), bulker, model.Policy{
				PolicyID:    "policy1",
				RevisionIdx: 1,
				Data:        &d,
			})
			require.NoError(t, err)
			defaultOut := pp.Outputs["default"]
			require.NotNil(t, defaultOut.Role)

			apiKey := bulk.APIKey{ID: "default-id", Key: "default-key"}
			agent := &model.Agent{
				Id:       "agent1",
				Tags:     tc.tags,
				TagsHash: tc.tagsHash,
				Outputs: map[string]*model.PolicyOutput{
					"default": {
						APIKey:          apiKey.Agent(),
						APIKeyID:        apiKey.ID,
						PermissionsHash: defaultOut.Role.Sha2,
						Type:            policy.OutputTypeElasticsearch,
					},
				},
			}

			action, agentUpdate, err := processPolicy(t.Context(), logger, bulker, agent, pp.Clone(), true, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.wantUpdate, agentUpdate)
			bulker.AssertNotCalled(t, "Update", mock.Anything, dl.FleetAgents, mock.Anything, mock.Anything, mock.Anything)
			_, cachedHasTags := pp.Policy.Data.Agent["tags"]
			assert.False(t, cachedHasTags, "processPolicy must not change the agent section of the cached policy")

			pc, err := action.Data.AsActionPolicyChange()
			require.NoError(t, err)
			assert.Equal(t, tc.agentSection["features"], pc.Policy.Agent["features"], "agent.features must reach the agent unchanged")
			tags, hasTags := pc.Policy.Agent["tags"]
			if tc.wantTags == nil {
				assert.False(t, hasTags, "agent.tags must be absent, got %v", tags)
				return
			}
			assert.Equal(t, tc.wantTags, tags)
		})
	}
}

// TestProcessPolicySecretPathsConcurrentDispatch ensures processPolicy does not
// mutate the shared ParsedPolicy.SecretKeys when concurrent checkin goroutines
// process the same policy fan-out.
// Regression test for https://github.com/elastic/fleet-server/issues/7739
func TestProcessPolicySecretPathsConcurrentDispatch(t *testing.T) {
	logger := testlog.SetLogger(t)

	const payload = `{
		"outputs": {
			"remote": {
				"type": "remote_elasticsearch",
				"secrets": {
					"service_token": {"id": "ST_ID"},
					"ssl": {"key": {"id": "SSL_KEY_ID"}}
				}
			}
		},
		"output_permissions": {
			"remote": {
				"_fallback": {
					"indices": [{"names": ["logs-*"], "privileges": ["auto_configure", "create_doc"]}]
				}
			}
		}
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

	remoteOut := pp.Outputs["remote"]
	require.NotNil(t, remoteOut.Role)

	bulker.On("CreateAndGetBulker", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(ftesting.NewMockBulk(), false, nil)

	baseline := slices.Clone(pp.SecretKeys)
	remoteKey := bulk.APIKey{ID: "remote-id", Key: "remote-key"}

	var wg sync.WaitGroup
	secretPaths := make([][]string, agents)
	errs := make([]error, agents)
	for a := range agents {
		agent := &model.Agent{
			Id: fmt.Sprintf("agent%d", a),
			Outputs: map[string]*model.PolicyOutput{
				"remote": {
					APIKey:          remoteKey.Agent(),
					APIKeyID:        remoteKey.ID,
					PermissionsHash: remoteOut.Role.Sha2,
					Type:            policy.OutputTypeRemoteElasticsearch,
				},
			},
		}
		wg.Go(func() {
			action, _, err := processPolicy(t.Context(), logger, bulker, agent, pp.Clone(), true, nil)
			if err != nil {
				errs[a] = err
				return
			}
			pc, err := action.Data.AsActionPolicyChange()
			if err != nil {
				errs[a] = err
				return
			}
			secretPaths[a] = pc.Policy.SecretPaths
		})
	}
	wg.Wait()

	for a := range agents {
		require.NoError(t, errs[a])
		assert.Equal(t, []string{"outputs.remote.ssl.key"}, secretPaths[a], "agent %d received incorrect secret paths", a)
	}
	assert.Equal(t, baseline, pp.SecretKeys, "shared ParsedPolicy.SecretKeys was mutated")
}

func TestProcessPolicyOTLPOutput(t *testing.T) {
	logger := testlog.SetLogger(t)

	const outputName = "my-otlp"

	// secretDocID is returned by MockBulk.WriteSecret; MockBulk.ReadSecrets returns id+"_value".
	const secretDocID = "otlp-secret-doc-id"
	wantHeader := "ApiKey " + base64.StdEncoding.EncodeToString([]byte(secretDocID+"_value"))

	tests := []struct {
		name       string
		exporterID string // e.g. "otlp/my-otlp" or "otlphttp/my-otlp"
		managed    bool   // true = include output_permissions, triggering key minting
		wantHeader string // expected Authorization header; empty = no injection
	}{
		{
			name:       "external OTLP, grpc — exporter unchanged, output dropped",
			exporterID: policy.OTelExporterTypeOTLP + "/" + outputName,
		},
		{
			name:       "external OTLP, http — exporter unchanged, output dropped",
			exporterID: policy.OTelExporterTypeOTLPHTTP + "/" + outputName,
		},
		{
			name:       "managed OTLP, grpc — Authorization header injected, output dropped",
			exporterID: policy.OTelExporterTypeOTLP + "/" + outputName,
			managed:    true,
			wantHeader: wantHeader,
		},
		{
			name:       "managed OTLP, http — Authorization header injected, output dropped",
			exporterID: policy.OTelExporterTypeOTLPHTTP + "/" + outputName,
			managed:    true,
			wantHeader: wantHeader,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			outputPermissions := ""
			if tc.managed {
				outputPermissions = fmt.Sprintf(`,
				"output_permissions": {
					%q: {
						"_managed_otlp_apm": {
							"applications": [{"application": "apm", "privileges": ["event:write"], "resources": ["*"]}]
						}
					}
				}`, outputName)
			}

			policyPayload := fmt.Sprintf(`{
				"id": "test-policy",
				"revision": 1,
				"outputs": {%q: {"type": "otlp"}},
				"exporters": {%q: {"endpoint": "https://otlp.example:4317"}}
				%s,
				"inputs": []
			}`, outputName, tc.exporterID, outputPermissions)

			var d model.PolicyData
			require.NoError(t, json.Unmarshal([]byte(policyPayload), &d))

			bulker := ftesting.NewMockBulk()
			if tc.managed {
				bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&bulk.APIKey{ID: "otlp-key-id", Key: "otlp-key-secret"}, nil)
				bulker.On("WriteSecret", mock.Anything, mock.Anything).
					Return(secretDocID, nil)
				bulker.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(nil)
			}

			pp, err := policy.NewParsedPolicy(t.Context(), bulker, model.Policy{
				PolicyID:    "policy1",
				RevisionIdx: 1,
				Data:        &d,
			})
			require.NoError(t, err)

			agent := &model.Agent{Id: "agent1"}

			action, _, err := processPolicy(t.Context(), logger, bulker, agent, pp, true, nil)
			require.NoError(t, err)

			pc, err := action.Data.AsActionPolicyChange()
			require.NoError(t, err)

			// The OTLP output must not appear in the delivered policy.
			_, hasOTLP := pc.Policy.Outputs[outputName]
			assert.False(t, hasOTLP, "otlp output must not be delivered to the agent")

			// With only an OTLP output the "outputs" key must be absent from the JSON
			// (api.PolicyData.Outputs is omitempty) — an empty map is a fatal agent error.
			raw, err := json.Marshal(pc.Policy)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), `"outputs":`, "outputs key must be omitted when all outputs are otlp")

			// The otelcol exporter must still be delivered.
			exporterRaw, ok := pc.Policy.Exporters[tc.exporterID]
			require.True(t, ok, "exporter %q must be present in delivered policy", tc.exporterID)
			exporterCfg, ok := exporterRaw.(map[string]any)
			require.True(t, ok, "exporter config must be a map")

			if tc.wantHeader == "" {
				assert.Empty(t, exporterCfg["headers"], "no Authorization header for external OTLP output")
			} else {
				headers, ok := exporterCfg["headers"].(map[string]any)
				require.True(t, ok, "headers must be a map")
				assert.Equal(t, tc.wantHeader, headers["Authorization"])
			}
		})
	}
}

func TestPrepareOTelExporters(t *testing.T) {
	esAPIKey := "keyid:secret"
	esAPIKeyB64 := base64.StdEncoding.EncodeToString([]byte(esAPIKey))
	otlpAPIKey := "otlpid:otlpsecret"
	otlpAPIKeyB64 := base64.StdEncoding.EncodeToString([]byte(otlpAPIKey))

	esOutput := map[string]any{"type": policy.OutputTypeElasticsearch, "api_key": esAPIKey}
	otlpOutput := map[string]any{"type": policy.OutputTypeOTLP, "api_key": otlpAPIKey}
	otlpExternalOutput := map[string]any{"type": policy.OutputTypeOTLP}

	tests := []struct {
		name       string
		outputs    map[string]map[string]any
		exporters  map[string]any
		wantErr    string
		wantAPIKey string
		wantHeader string
	}{
		{
			name:      "non-map exporter config",
			outputs:   map[string]map[string]any{"default": esOutput},
			exporters: map[string]any{"elasticsearch/default": "not-a-map"},
			wantErr:   "unexpected config type",
		},
		{
			name:      "exporter id missing slash",
			outputs:   map[string]map[string]any{"default": esOutput},
			exporters: map[string]any{"elasticsearch": nil},
			wantErr:   "unexpected exporter id format",
		},
		{
			name:      "output not found for exporter",
			outputs:   map[string]map[string]any{},
			exporters: map[string]any{"elasticsearch/missing": nil},
			wantErr:   "output \"missing\" not found",
		},
		{
			name:      "elasticsearch exporter with wrong output type uses type value in error (not output name)",
			outputs:   map[string]map[string]any{"myout": {"type": "logstash"}},
			exporters: map[string]any{"elasticsearch/myout": nil},
			wantErr:   "\"logstash\"",
		},
		{
			name:      "elasticsearch exporter with missing api_key",
			outputs:   map[string]map[string]any{"default": {"type": policy.OutputTypeElasticsearch}},
			exporters: map[string]any{"elasticsearch/default": nil},
			wantErr:   "api key not found",
		},
		{
			name:      "otlp exporter with wrong output type",
			outputs:   map[string]map[string]any{"default": esOutput},
			exporters: map[string]any{policy.OTelExporterTypeOTLP + "/default": nil},
			wantErr:   "unexpected output type",
		},
		{
			name:      "unknown exporter type",
			outputs:   map[string]map[string]any{"default": esOutput},
			exporters: map[string]any{"kafka/default": nil},
			wantErr:   "not supported",
		},
		{
			name:       "elasticsearch exporter injects base64 api_key",
			outputs:    map[string]map[string]any{"default": esOutput},
			exporters:  map[string]any{"elasticsearch/default": nil},
			wantAPIKey: esAPIKeyB64,
		},
		{
			name:      "otlp exporter with external output — no header injected",
			outputs:   map[string]map[string]any{"myotlp": otlpExternalOutput},
			exporters: map[string]any{policy.OTelExporterTypeOTLP + "/myotlp": nil},
		},
		{
			name:       "managed otlp exporter injects Authorization header",
			outputs:    map[string]map[string]any{"myotlp": otlpOutput},
			exporters:  map[string]any{policy.OTelExporterTypeOTLP + "/myotlp": nil},
			wantHeader: "ApiKey " + otlpAPIKeyB64,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exporters := make(map[string]any, len(tc.exporters))
			maps.Copy(exporters, tc.exporters)
			err := prepareOTelExporters(tc.outputs, exporters)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			if tc.wantAPIKey != "" {
				for _, v := range exporters {
					cfg, ok := v.(map[string]any)
					require.True(t, ok)
					assert.Equal(t, tc.wantAPIKey, cfg["api_key"])
				}
			}
			if tc.wantHeader != "" {
				for _, v := range exporters {
					cfg, ok := v.(map[string]any)
					require.True(t, ok)
					headers, ok := cfg["headers"].(map[string]any)
					require.True(t, ok, "headers must be present")
					assert.Equal(t, tc.wantHeader, headers["Authorization"])
				}
			}
		})
	}
}

func TestFetchAgentPendingActionsReplacesSecrets(t *testing.T) {
	const actionWithSecret = `{"action_id":"action-with-secret","type":"INPUT_ACTION","data":{"parameters":{"credential":"$co.elastic.secret{ref1}"}},"secret_references":[{"id":"ref1"}]}`
	const actionWithoutSecret = `{"action_id":"action-without-secret","type":"INPUT_ACTION","data":{"parameters":{"credential":"plain"}}}`
	const filteredActionWithSecret = `{"action_id":"filtered-action","type":"POLICY_CHANGE","data":{"parameters":{"credential":"$co.elastic.secret{ref1}"}},"secret_references":[{"id":"ref1"}]}`

	bulker := ftesting.NewMockBulk()
	bulker.On("Search", mock.Anything, dl.FleetActions, mock.Anything, mock.Anything).
		Return(&es.ResultT{Hits: []es.HitT{
			{ID: "action-with-secret", SeqNo: 1, Source: json.RawMessage(actionWithSecret)},
			{ID: "action-without-secret", SeqNo: 2, Source: json.RawMessage(actionWithoutSecret)},
			{ID: "filtered-action", SeqNo: 3, Source: json.RawMessage(filteredActionWithSecret)},
		}}, nil).Once()

	gcp := monitormock.NewMockMonitor()
	gcp.On("GetCheckpoint").Return(sqn.SeqNo{3}).Once()

	ct := &CheckinT{bulker: bulker, gcp: gcp}
	actions, err := ct.fetchAgentPendingActions(t.Context(), sqn.SeqNo{0}, "agent1")
	require.NoError(t, err)
	require.Len(t, actions, 3)

	var withSecret map[string]any
	require.NoError(t, json.Unmarshal(actions[0].Data, &withSecret))
	withSecretParams, ok := withSecret["parameters"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "ref1_value", withSecretParams["credential"])
	assert.Empty(t, actions[0].SecretReferences)

	var withoutSecret map[string]any
	require.NoError(t, json.Unmarshal(actions[1].Data, &withoutSecret))
	withoutSecretParams, ok := withoutSecret["parameters"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "plain", withoutSecretParams["credential"])
	assert.Empty(t, actions[1].SecretReferences)

	var filteredAction map[string]any
	require.NoError(t, json.Unmarshal(actions[2].Data, &filteredAction))
	filteredActionParams, ok := filteredAction["parameters"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "$co.elastic.secret{ref1}", filteredActionParams["credential"])
	assert.Len(t, actions[2].SecretReferences, 1)

	bulker.AssertExpectations(t)
	gcp.AssertExpectations(t)
}
