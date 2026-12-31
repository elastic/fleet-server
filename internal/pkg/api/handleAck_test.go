// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/rs/zerolog"

	"github.com/elastic/fleet-server/v7/internal/pkg/apikey"
	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/cache"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/policy"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func BenchmarkMakeUpdatePolicyBody(b *testing.B) {
	const policyID = "ed110be4-c2a0-42b8-adc0-94c2f0569207"
	const newRev = 2

	b.ResetTimer()
	b.ReportAllocs()

	for n := 0; n < b.N; n++ {
		makeUpdatePolicyBody(policyID, newRev)
	}
}

func TestMakeUpdatePolicyBody(t *testing.T) {
	const policyID = "ed110be4-c2a0-42b8-adc0-94c2f0569207"
	const newRev = 2

	data := makeUpdatePolicyBody(policyID, newRev)

	var i any
	err := json.Unmarshal(data, &i)

	if err != nil {
		t.Fatal(err)
	}
}

func TestEventToActionResult(t *testing.T) {
	agentID := "6e9b6655-8cfe-4eb6-9b2f-c10aefae7517"
	t.Run("generic", func(t *testing.T) {
		r := eventToActionResult(agentID, "UPGRADE", []string{}, AckRequest_Events_Item{json.RawMessage(`{
		"action_id": "test-action-id",
		"message": "action message",
		"timestamp": "2022-02-23T18:26:08.506128Z"
	    }`)})
		assert.Equal(t, agentID, r.AgentID)
		assert.Equal(t, "test-action-id", r.ActionID)
		assert.Equal(t, "2022-02-23T18:26:08.506128Z", r.Timestamp)
		assert.Empty(t, r.Error)
	})
	t.Run("with error", func(t *testing.T) {
		r := eventToActionResult(agentID, "UPGRADE", []string{}, AckRequest_Events_Item{json.RawMessage(`{
		"action_id": "test-action-id",
		"message": "action message",
		"timestamp": "2022-02-23T18:26:08.506128Z",
		"error": "error message"
	    }`)})
		assert.Equal(t, agentID, r.AgentID)
		assert.Equal(t, "test-action-id", r.ActionID)
		assert.Equal(t, "2022-02-23T18:26:08.506128Z", r.Timestamp)
		assert.Equal(t, "error message", r.Error)
	})
	t.Run("request diagnostics", func(t *testing.T) {
		r := eventToActionResult(agentID, "REQUEST_DIAGNOSTICS", []string{}, AckRequest_Events_Item{json.RawMessage(`{
		"action_id": "test-action-id",
		"message": "action message",
		"timestamp": "2022-02-23T18:26:08.506128Z",
		"data": {"upload_id": "upload"},
		"error": "error message"
	    }`)})
		assert.Equal(t, agentID, r.AgentID)
		assert.Equal(t, "test-action-id", r.ActionID)
		assert.Equal(t, "2022-02-23T18:26:08.506128Z", r.Timestamp)
		assert.Equal(t, json.RawMessage(`{"upload_id":"upload"}`), r.Data)
		assert.Equal(t, "error message", r.Error)
	})
	t.Run("input action", func(t *testing.T) {
		r := eventToActionResult(agentID, "INPUT_ACTION", []string{}, AckRequest_Events_Item{json.RawMessage(`{
		"action_id": "test-action-id",
		"message": "action message",
		"timestamp": "2022-02-23T18:26:08.506128Z",
		"action_input_type": "test-input",
		"action_data": {"key1":"value1"},
		"action_response": {"key2":"value2"},
		"completed_at": "2022-02-24T18:26:08.506128Z",
		"error": "error message",
		"started_at": "2022-02-22T18:26:08.506128Z"
	    }`)})
		assert.Equal(t, agentID, r.AgentID)
		assert.Equal(t, "test-action-id", r.ActionID)
		assert.Equal(t, "2022-02-23T18:26:08.506128Z", r.Timestamp)
		assert.Equal(t, "test-input", r.ActionInputType)
		assert.Equal(t, json.RawMessage(`{"key1":"value1"}`), r.ActionData)
		assert.Equal(t, json.RawMessage(`{"key2":"value2"}`), r.ActionResponse)
		assert.Equal(t, "2022-02-24T18:26:08.506128Z", r.CompletedAt)
		assert.Equal(t, "2022-02-22T18:26:08.506128Z", r.StartedAt)
		assert.Equal(t, "error message", r.Error)
	})
	t.Run("migrate action", func(t *testing.T) {
		r := eventToActionResult(agentID, "MIGRATE", []string{}, AckRequest_Events_Item{json.RawMessage(`{
		"action_id": "test-action-id",
		"message": "action message",
		"timestamp": "2022-02-23T18:26:08.506128Z",
		"data": {"enrollment_token":"et","policy_id":"pid","target_uri":"turi"},
		"error": "error message"
		}`)})
		assert.Equal(t, agentID, r.AgentID)
		assert.Equal(t, "test-action-id", r.ActionID)
		assert.Equal(t, "2022-02-23T18:26:08.506128Z", r.Timestamp)
		assert.Equal(t, "error message", r.Error)
	})
	t.Run("privilege level change action", func(t *testing.T) {
		r := eventToActionResult(agentID, "PRIVILEGE_LEVEL_CHANGE", []string{}, AckRequest_Events_Item{json.RawMessage(`{
		"action_id": "test-action-id",
		"message": "action message",
		"timestamp": "2022-02-23T18:26:08.506128Z",
		"data": {"unprivileged":"true","user_info":{"username": "demo", "password": "1q2w3e"}},
		"error": "error message"
		}`)})
		assert.Equal(t, agentID, r.AgentID)
		assert.Equal(t, "test-action-id", r.ActionID)
		assert.Equal(t, "2022-02-23T18:26:08.506128Z", r.Timestamp)
		assert.Equal(t, "error message", r.Error)
	})
}

type searchRequestFilter struct {
	Term struct {
		ActionID string `json:"action_id"`
	} `json:"term"`
}

type searchRequest struct {
	Query struct {
		Bool struct {
			Filter []searchRequestFilter `json:"filter"`
		} `json:"bool"`
	} `json:"query"`
}

// matchAction will decode a response body and attempt to match the query ID with the provided value
// It is meant to be wrapped by mock.MatchedBy for example:
// m.On("Search", mock.Anything, "some-index", mock.MatchedBy(matchAction(t, "actionID)), mock.Anything)
func matchAction(tb testing.TB, actionID string) func(body []byte) bool {
	return func(body []byte) bool {
		tb.Helper()
		var req searchRequest
		if err := json.Unmarshal(body, &req); err != nil {
			tb.Fatal(err)
		}
		return actionID == req.Query.Bool.Filter[0].Term.ActionID
	}
}

func TestHandleAckEvents(t *testing.T) {
	// minimal sufficient config for the test
	cfg := &config.Server{
		Limits: config.ServerLimits{},
	}

	agent := &model.Agent{
		Id:    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
		Agent: &model.AgentMetadata{Version: "8.0.0"},
	}

	ctx := context.Background()

	newAckResponse := func(errors bool, items []AckResponseItem) AckResponse {
		return AckResponse{
			Action: "acks",
			Errors: errors,
			Items:  items,
		}
	}
	newAckResponseItem := func(status int) AckResponseItem {
		s := http.StatusText(status)
		return AckResponseItem{
			Status:  status,
			Message: &s,
		}
	}

	tests := []struct {
		name   string
		events []AckRequest_Events_Item
		res    AckResponse
		err    error
		bulker func(t *testing.T) *ftesting.MockBulk
		// agent, when set, overrides the shared default agent for the test case
		// (used to control local_metadata, e.g. the "uninstallable" flag).
		agent *model.Agent
	}{
		{
			name: "nil",
			res:  newAckResponse(false, []AckResponseItem{}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				return ftesting.NewMockBulk()
			},
		},
		{
			name:   "empty",
			events: []AckRequest_Events_Item{},
			res:    newAckResponse(false, []AckResponseItem{}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				return ftesting.NewMockBulk()
			},
		},
		{
			name: "action agentID mismatch",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733",
				"agent_id": "ab12dcd8-bde0-4045-92dc-c4b27668d737"
			    }`),
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusBadRequest)}),
			err: &HTTPError{Status: http.StatusBadRequest},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				return ftesting.NewMockBulk()
			},
		},
		{
			name: "action empty agent id",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`),
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusNotFound)}),
			err: &HTTPError{Status: http.StatusNotFound},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{}, nil)
				return m
			},
		},
		{
			name: "action find error",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`),
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusInternalServerError)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{}, errors.New("network error"))
				return m
			},
			err: &HTTPError{Status: http.StatusInternalServerError},
		},
		{
			name: "policy action",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				    "action_id": "policy:2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`),
			}},
			res: newAckResponse(false, []AckResponseItem{{
				Status:  http.StatusOK,
				Message: new(http.StatusText(http.StatusOK)),
			}}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				return ftesting.NewMockBulk()
			},
		},
		{
			name: "action found",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`),
			}},
			res: newAckResponse(false, []AckResponseItem{{
				Status:  http.StatusOK,
				Message: new(http.StatusText(http.StatusOK)),
			}}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UPGRADE"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				return m
			},
		},
		{
			name: "uninstall action found invalidates api key",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // an UNINSTALL action
			}},
			res: newAckResponse(false, []AckResponseItem{{
				Status:  http.StatusOK,
				Message: new(http.StatusText(http.StatusOK)),
			}}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNINSTALL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// handleUnenroll marks the agent inactive (invalidating its API keys),
				// stamps unenrolled_at (paired with active: false), clears
				// uninstall_pending[_since], and because this is an UNINSTALL ack also
				// records uninstalled_at so the agent is distinguishable from a plain
				// unenrolled one.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"active":false`) &&
							strings.Contains(s, `"unenrolled_at"`) &&
							strings.Contains(s, `"uninstalled_at"`) &&
							strings.Contains(s, `"uninstall_pending_since":null`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			name: "uninstall action cancelled or failed does not invalidate api key",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733",
				"error": "uninstall cancelled during grace period"
			    }`), // a cancelled/failed UNINSTALL action
			}},
			res: newAckResponse(false, []AckResponseItem{{
				Status:  http.StatusOK,
				Message: new(http.StatusText(http.StatusOK)),
			}}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNINSTALL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// No Update mock: a cancelled/failed UNINSTALL must NOT invalidate the
				// agent's keys or mark it inactive, so the agent keeps running. An
				// unexpected Update call would fail this test.
				return m
			},
		},
		{
			// UNENROLL from an agent that advertises UNINSTALL support (via the
			// "uninstallable" flag in local_metadata) is the first step of the
			// remote-uninstall flow: it must keep the agent's credentials and only
			// record uninstall_pending, NOT deactivate the agent. The matched Update
			// proves the pending-uninstall path; a deactivating update (active:false)
			// would not match and fail.
			name: "unenroll action from uninstallable agent enters pending-uninstall and keeps credentials",
			agent: &model.Agent{
				Id:             "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:          &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID: "access-key-id",
				LocalMetadata:  json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				Outputs: map[string]*model.PolicyOutput{
					"default": {
						APIKey:          "es-output-key",
						APIKeyID:        "es-output-key-id",
						PermissionsHash: "oldhash",
						Type:            policy.OutputTypeElasticsearch,
					},
				},
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // an UNENROLL action
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNENROLL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// Only the output key is invalidated; the access key is kept so the
				// agent can still receive the follow-up UNINSTALL. The exact-match on
				// the output key id implicitly asserts the access key is not included.
				m.On("APIKeyInvalidate", mock.Anything, []string{"es-output-key-id"}).Return([]string{"es-output-key-id"}, nil).Once()
				// The update enters pending-uninstall (not deactivating) and clears
				// the output key fields on the doc while keeping permissions_hash, so
				// the check-in recovery guard regenerates the key on re-enroll.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":true`) &&
							// uninstall_pending_since records when the flag flipped.
							strings.Contains(s, `"uninstall_pending_since"`) &&
							// unenrolled_at must NOT be set while the agent stays active.
							!strings.Contains(s, `"unenrolled_at"`) &&
							!strings.Contains(s, `"active"`) &&
							strings.Contains(s, `"api_key":""`) &&
							strings.Contains(s, `"api_key_id":""`) &&
							strings.Contains(s, `"permissions_hash":"oldhash"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A redelivered/retried UNENROLL ack for an agent that is already in the
			// pending-uninstall state must NOT overwrite uninstall_pending_since: the
			// timestamp records when the agent first entered the state. The agent is
			// loaded with uninstall_pending already true (and its output keys already
			// cleared), so the update still sets uninstall_pending:true but omits
			// uninstall_pending_since.
			name: "duplicate unenroll ack does not overwrite uninstall_pending_since",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				LocalMetadata:    json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending: true,
				Outputs: map[string]*model.PolicyOutput{
					"default": {
						APIKey:          "", // already cleared on the first pending ack
						APIKeyID:        "",
						PermissionsHash: "oldhash",
						Type:            policy.OutputTypeElasticsearch,
					},
				},
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a redelivered UNENROLL action
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNENROLL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// Output keys are already cleared, so there is nothing to invalidate:
				// an APIKeyInvalidate call would be unexpected and fail the test.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":true`) &&
							// the original timestamp must be preserved (not re-stamped).
							!strings.Contains(s, `"uninstall_pending_since"`) &&
							!strings.Contains(s, `"unenrolled_at"`) &&
							!strings.Contains(s, `"active"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A batch containing both an UNENROLL and a terminal UNINSTALL ack must
			// take the terminal path only: the agent is invalidated and deactivated,
			// and the pending-uninstall transition is skipped so the agent is not
			// left inactive-but-pending. Exactly one deactivating update (active:false)
			// must happen; a second update setting uninstall_pending would be
			// unmatched and fail the test.
			name: "batch with unenroll and terminal uninstall takes terminal path only",
			agent: &model.Agent{
				Id:            "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:         &model.AgentMetadata{Version: "8.0.0"},
				LocalMetadata: json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)}, // UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // UNINSTALL
			},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK), newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "1b12dcd8-bde0-4045-92dc-c4b27668d731")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"1b12dcd8-bde0-4045-92dc-c4b27668d731","type":"UNENROLL"}`),
					}}}, nil)
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNINSTALL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// Only the terminal (deactivating) update is allowed. A pending update
				// (uninstall_pending without active) would not match and fail. The
				// terminal update stamps unenrolled_at (paired with active: false)
				// alongside uninstalled_at.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"active":false`) &&
							strings.Contains(s, `"uninstalled_at"`) &&
							strings.Contains(s, `"unenrolled_at"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// UNENROLL from an agent that does NOT advertise UNINSTALL support (no
			// "uninstallable" flag in local_metadata, e.g. an older agent) keeps the
			// legacy behavior: invalidate credentials immediately and deactivate the
			// agent. The matched deactivating update (active:false) proves the legacy
			// invalidation path was taken instead of pending-uninstall.
			name: "unenroll action from legacy agent invalidates api key",
			agent: &model.Agent{
				Id:    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent: &model.AgentMetadata{Version: "8.0.0"},
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // an UNENROLL action
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNENROLL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						return strings.Contains(string(body), `"active"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// handleActionResult fails (CreateActionResult errors), so the UNENROLL
			// must not be queued for invalidation: no Update call and no API key
			// invalidation may happen. An unexpected Update would fail this test.
			name: "unenroll action result create error does not invalidate api key",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // an UNENROLL action
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusInternalServerError)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNENROLL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", errors.New("network error"))
				return m
			},
			err: &HTTPError{Status: http.StatusInternalServerError},
		},
		{
			// handleActionResult fails (CreateActionResult errors), so the MIGRATE
			// must not be queued for invalidation: no Update call and no API key
			// invalidation may happen. An unexpected Update would fail this test.
			name: "migrate action result create error does not invalidate api key",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a MIGRATE action
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusInternalServerError)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"MIGRATE"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", errors.New("network error"))
				return m
			},
			err: &HTTPError{Status: http.StatusInternalServerError},
		},
		{
			// handleActionResult fails (CreateActionResult errors), so the UNINSTALL
			// must not be queued for invalidation: no Update call and no API key
			// invalidation may happen. An unexpected Update would fail this test.
			name: "uninstall action result create error does not invalidate api key",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // an UNINSTALL action
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusInternalServerError)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UNINSTALL"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", errors.New("network error"))
				return m
			},
			err: &HTTPError{Status: http.StatusInternalServerError},
		},
		{
			name: "action found, create result general error",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`),
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusInternalServerError)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UPGRADE"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", errors.New("network error"))
				return m
			},
			err: &HTTPError{Status: http.StatusInternalServerError},
		},
		{
			name: "action found, create result elasticsearch error",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`),
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusServiceUnavailable)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UPGRADE"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", &es.ErrElastic{Status: http.StatusServiceUnavailable, Reason: http.StatusText(http.StatusServiceUnavailable)})
				return m
			},
			err: &HTTPError{Status: http.StatusServiceUnavailable},
		},
		{
			name: "upgrade action found, update agent error",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // an UPGRADE action
			}},
			res: newAckResponse(true, []AckResponseItem{{
				Status:  http.StatusServiceUnavailable,
				Message: new(http.StatusText(http.StatusServiceUnavailable)),
			}}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"UPGRADE"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", &es.ErrElastic{Status: http.StatusServiceUnavailable, Reason: http.StatusText(http.StatusServiceUnavailable)})
				return m
			},
			err: &HTTPError{Status: http.StatusServiceUnavailable},
		},
		{
			name: "mixed actions found",
			events: []AckRequest_Events_Item{
				{
					json.RawMessage(`{
				    "action_id": "policy:2b12dcd8-bde0-4045-92dc-c4b27668d733:1:1"
				}`), // POLICY_CHANGE action
				},
				{
					json.RawMessage(`{
				    "action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"
				}`), // UNENROLL action
				},
				{
					json.RawMessage(`{
				    "action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d733"
				}`), // no matching action
				},
				{
					json.RawMessage(`{
				    "action_id": "ab12dcd8-bde0-4045-92dc-c4b27668d73a"
				}`), // UPGRADE action
				},
				{
					json.RawMessage(`{
				    "action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
				}`), // untyped action
				},
				{
					json.RawMessage(`{
				    "action_id": "policy:2b12dcd8-bde0-4045-92dc-c4b27668d733:1:2"
				}`), // POLICY_CHANGE
				},
			},
			res: newAckResponse(true, []AckResponseItem{
				{
					Status:  http.StatusOK,
					Message: new(http.StatusText(http.StatusOK)),
				},
				{
					Status:  http.StatusOK,
					Message: new(http.StatusText(http.StatusOK)),
				},
				{
					Status:  http.StatusNotFound,
					Message: new(http.StatusText(http.StatusNotFound)),
				},
				{
					Status:  http.StatusOK,
					Message: new(http.StatusText(http.StatusOK)),
				},
				{
					Status:  http.StatusOK,
					Message: new(http.StatusText(http.StatusOK)),
				},
				{
					Status:  http.StatusOK,
					Message: new(http.StatusText(http.StatusOK)),
				},
			}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733","type":"POLICY_CHANGE"}`),
					}}}, nil)
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "1b12dcd8-bde0-4045-92dc-c4b27668d731")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"1b12dcd8-bde0-4045-92dc-c4b27668d731","type":"UNENROLL"}`),
					}}}, nil)
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "1b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{}, nil)
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "ab12dcd8-bde0-4045-92dc-c4b27668d73a")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"ab12dcd8-bde0-4045-92dc-c4b27668d73a","type":"UPGRADE"}`),
					}}}, nil)
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "2b12dcd8-bde0-4045-92dc-c4b27668d733")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"2b12dcd8-bde0-4045-92dc-c4b27668d733"}`),
					}}}, nil)
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
				return m
			},
			err: &HTTPError{Status: http.StatusNotFound},
		},
		{
			name: "action find error, too many bulk dispatches",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`),
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusTooManyRequests)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{}, bulk.ErrTooManyBulkDispatches)
				return m
			},
			err: &HTTPError{Status: http.StatusTooManyRequests},
		},
		{
			// Policy action ID format: "policy:<policyID>:<revisionIdx>"
			// Agent's PolicyID is "" and PolicyRevisionIdx is 0, so "policy::1" triggers an update.
			name: "policy action, update agent too many bulk dispatches",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "policy::1"
			    }`),
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusTooManyRequests)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(bulk.ErrTooManyBulkDispatches)
				return m
			},
			err: &HTTPError{Status: http.StatusTooManyRequests},
		},
		{
			name: "upgrade action failed",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "ab12dcd8-bde0-4045-92dc-c4b27668d73a",
				"error": "Error with no payload"
			    }`),
			}},
			res: newAckResponse(false, []AckResponseItem{
				{
					Status:  http.StatusOK,
					Message: new(http.StatusText(http.StatusOK)),
				},
			}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "ab12dcd8-bde0-4045-92dc-c4b27668d73a")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"ab12dcd8-bde0-4045-92dc-c4b27668d73a","type":"UPGRADE"}`),
					}}}, nil).Once()
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil).Once()
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			name: "upgrade action retrying",
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "ab12dcd8-bde0-4045-92dc-c4b27668d73a",
				"error": "Error with payload",
				"payload": {"retry":true,"retry_attempt":1}
			    }`),
			}},
			res: newAckResponse(false, []AckResponseItem{
				{
					Status:  http.StatusOK,
					Message: new(http.StatusText(http.StatusOK)),
				},
			}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, "ab12dcd8-bde0-4045-92dc-c4b27668d73a")), mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{
						Source: []byte(`{"action_id":"ab12dcd8-bde0-4045-92dc-c4b27668d73a","type":"UPGRADE"}`),
					}}}, nil).Once()
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil).Once()
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				return m
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := testlog.SetLogger(t)
			cache, err := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
			if err != nil {
				t.Fatal(err)
			}

			bulker := tc.bulker(t)
			ack := NewAckT(cfg, bulker, cache)

			tcAgent := agent
			if tc.agent != nil {
				tcAgent = tc.agent
			}
			res, err := ack.handleAckEvents(ctx, logger, tcAgent, tc.events)
			assert.Equal(t, tc.res, res)

			if err != nil {
				if tc.err != nil {
					diff := cmp.Diff(err, tc.err)
					if diff != "" {
						t.Fatal(diff)
					}
				} else {
					t.Fatalf("expected err: nil, got: %v", err)
				}
			} else {
				if tc.err != nil {
					t.Fatalf("expected err: %v, got: nil", tc.err)
				}
			}
			bulker.AssertExpectations(t)
		})
	}
}

func TestAgentSupportsUninstall(t *testing.T) {
	logger := testlog.SetLogger(t)

	tests := []struct {
		name string
		meta json.RawMessage
		want bool
	}{
		{
			name: "nil local_metadata",
			meta: nil,
			want: false,
		},
		{
			name: "empty object",
			meta: json.RawMessage(`{}`),
			want: false,
		},
		{
			name: "uninstallable true",
			meta: json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
			want: true,
		},
		{
			name: "uninstallable false",
			meta: json.RawMessage(`{"elastic":{"agent":{"uninstallable":false}}}`),
			want: false,
		},
		{
			name: "uninstallable flag absent (legacy agent)",
			meta: json.RawMessage(`{"elastic":{"agent":{"upgradeable":true}}}`),
			want: false,
		},
		{
			name: "malformed local_metadata",
			meta: json.RawMessage(`{not json`),
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			agent := &model.Agent{LocalMetadata: tc.meta}
			assert.Equal(t, tc.want, agentSupportsUninstall(logger, agent))
		})
	}
}

func TestInvalidateAPIKeys(t *testing.T) {
	toRetire1 := []model.ToRetireAPIKeyIdsItems{{
		ID: "toRetire1",
	}}
	toRetire2 := []model.ToRetireAPIKeyIdsItems{{
		ID: "toRetire2_0",
	}, {
		ID: "toRetire2_1",
	}}
	var toRetire3 []model.ToRetireAPIKeyIdsItems

	skips := map[string]string{
		"1": "toRetire1",
		"2": "toRetire2_0",
		"3": "",
	}
	wants := map[string][]string{
		"1": {},
		"2": {"toRetire2_1"},
		"3": {},
	}

	agent := model.Agent{
		Outputs: map[string]*model.PolicyOutput{
			"1": {ToRetireAPIKeyIds: toRetire1},
			"2": {ToRetireAPIKeyIds: toRetire2},
			"3": {ToRetireAPIKeyIds: toRetire3},
		},
	}

	for i, out := range agent.Outputs {
		skip := skips[i]
		want := wants[i]

		bulker := ftesting.NewMockBulk()
		if len(want) > 0 {
			bulker.On("APIKeyInvalidate",
				context.Background(), mock.MatchedBy(func(ids []string) bool {
					// if A contains B and B contains A => A = B
					return assert.Subset(t, ids, want) &&
						assert.Subset(t, want, ids)
				})).
				Return(want, nil)
		}

		logger := testlog.SetLogger(t)
		ack := &AckT{bulk: bulker}
		ack.invalidateAPIKeys(context.Background(), logger, out.ToRetireAPIKeyIds, skip)

		bulker.AssertExpectations(t)
	}
}

func TestInvalidateAPIKeysRemoteOutput(t *testing.T) {
	toRetire := []model.ToRetireAPIKeyIdsItems{{
		ID:     "toRetire1",
		Output: "remote1",
	}, {
		ID:     "toRetire11",
		Output: "remote1",
	}, {
		ID:     "toRetire2",
		Output: "remote2",
	}}

	bulker := ftesting.NewMockBulk()
	remoteBulker := ftesting.NewMockBulk()
	remoteBulker2 := ftesting.NewMockBulk()
	bulker.On("GetBulker", "remote1").Return(remoteBulker)
	bulker.On("GetBulker", "remote2").Return(remoteBulker2)

	remoteBulker.On("APIKeyInvalidate",
		context.Background(), []string{"toRetire1", "toRetire11"}).
		Return([]string{"toRetire1", "toRetire11"}, nil)
	remoteBulker2.On("APIKeyInvalidate",
		context.Background(), []string{"toRetire2"}).
		Return([]string{"toRetire2"}, nil)

	logger := testlog.SetLogger(t)
	ack := &AckT{bulk: bulker}
	ack.invalidateAPIKeys(context.Background(), logger, toRetire, "")

	bulker.AssertExpectations(t)
	remoteBulker.AssertExpectations(t)
	remoteBulker2.AssertExpectations(t)
}

func TestInvalidateAPIKeysRemoteOutputReadFromPolicies(t *testing.T) {
	toRetire := []model.ToRetireAPIKeyIdsItems{{
		ID:     "toRetire1",
		Output: "remote1",
	}}

	remoteBulker := ftesting.NewMockBulk()
	remoteBulker.On("APIKeyInvalidate",
		context.Background(), []string{"toRetire1"}).
		Return([]string{"toRetire1"}, nil)

	bulkerFn := func(_ *testing.T) *ftesting.MockBulk {
		m := ftesting.NewMockBulk()
		m.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
			Hits: []es.HitT{{
				Source: []byte(`{"data":{"outputs":{"remote1":{}}}}`),
			}}}, nil).Once()

		m.On("CreateAndGetBulker", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(remoteBulker, false, nil)
		m.On("GetBulker", "remote1").Return(nil)
		return m
	}

	bulker := bulkerFn(t)

	logger := testlog.SetLogger(t)
	ack := &AckT{bulk: bulker}
	ack.invalidateAPIKeys(context.Background(), logger, toRetire, "")

	bulker.AssertExpectations(t)
	remoteBulker.AssertExpectations(t)
}

// If fleet restarts, we may need to build new remote bulker for the output to ensure we invalidate unused API keys.
// In those scenarios, we need to ensure secret references are resolved.
func TestInvalidateAPIKeysResolveOutputSecrets(t *testing.T) {
	toRetire := []model.ToRetireAPIKeyIdsItems{{
		ID:     "toRetire1",
		Output: "remote1",
	}}

	remoteBulker := ftesting.NewMockBulk()
	remoteBulker.On("APIKeyInvalidate", mock.Anything, []string{"toRetire1"}).Return([]string{"toRetire1"}, nil).Once()

	bulker := ftesting.NewMockBulk()
	bulker.On("GetBulker", "remote1").Return(nil)
	bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
		Hits: []es.HitT{{
			Source: []byte(`{"data":{
				"outputs":{"remote1":{"type":"remote_elasticsearch","hosts":["https://remote:9200"],"secrets":{"service_token":{"id":"token-secret"}}}},
				"secret_references":[{"id":"token-secret"}]
			}}`),
		}}}, nil).Once()
	// The mock bulker resolves a secret ID to "<id>_value".
	bulker.On("CreateAndGetBulker", mock.Anything, mock.Anything, "remote1", mock.MatchedBy(func(outputs map[string]map[string]any) bool {
		_, hasSecrets := outputs["remote1"]["secrets"]
		return outputs["remote1"]["service_token"] == "token-secret_value" && !hasSecrets
	})).Return(remoteBulker, false, nil).Once()

	ack := &AckT{bulk: bulker}
	invalidated := invalidateAPIKeys(context.Background(), testlog.SetLogger(t), ack.bulk, toRetire, "")

	assert.Equal(t, []string{"toRetire1"}, invalidated)
	bulker.AssertExpectations(t)
	remoteBulker.AssertExpectations(t)
}

// failingSecretsBulk fails every secret read.
type failingSecretsBulk struct {
	*ftesting.MockBulk
}

func (b *failingSecretsBulk) ReadSecrets(context.Context, []string) (map[string]string, error) {
	return nil, errors.New("internal server error")
}

// The primary cluster only stores a copy of a remote output's key and cannot revoke it, so if the
// remote output's secrets cannot be read the output is skipped and its keys are not reported as
// invalidated.
func TestInvalidateAPIKeysSkipsRemoteOutputWhenSecretsFail(t *testing.T) {
	toRetire := []model.ToRetireAPIKeyIdsItems{{
		ID:     "toRetire1",
		Output: "remote1",
	}}

	bulker := &failingSecretsBulk{MockBulk: ftesting.NewMockBulk()}
	bulker.On("GetBulker", "remote1").Return(nil)
	bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
		Hits: []es.HitT{{
			Source: []byte(`{"data":{
				"outputs":{"remote1":{"type":"remote_elasticsearch","hosts":["https://remote:9200"],"secrets":{"service_token":{"id":"token-secret"}}}},
				"secret_references":[{"id":"token-secret"}]
			}}`),
		}}}, nil).Once()

	invalidated := invalidateAPIKeys(context.Background(), testlog.SetLogger(t), bulker, toRetire, "")

	assert.Empty(t, invalidated)
	bulker.AssertExpectations(t)
	bulker.AssertNotCalled(t, "APIKeyInvalidate", mock.Anything, mock.Anything)
	bulker.AssertNotCalled(t, "CreateAndGetBulker", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// Keys recorded as remote_elasticsearch are not on the primary cluster, so when their cluster cannot
// be reached they are kept for a retry instead of being tried on the primary cluster.
func TestInvalidateAPIKeysRemoteESKeysSkipPrimaryFallback(t *testing.T) {
	toRetire := []model.ToRetireAPIKeyIdsItems{{
		ID:         "remoteKey1",
		Output:     "remote1",
		OutputType: policy.OutputTypeRemoteElasticsearch,
	}}

	for _, tc := range []struct {
		name string
		hits []es.HitT
	}{
		{name: "output not found in policies"},
		{name: "output is no longer remote elasticsearch", hits: []es.HitT{{
			Source: []byte(`{"data":{"outputs":{"remote1":{"type":"logstash","hosts":["logstash:5044"]}}}}`),
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bulker := ftesting.NewMockBulk()
			bulker.On("GetBulker", "remote1").Return(nil)
			bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{Hits: tc.hits}, nil).Once()

			invalidated := invalidateAPIKeys(t.Context(), testlog.SetLogger(t), bulker, toRetire, "")

			assert.Empty(t, invalidated)
			bulker.AssertExpectations(t)
			bulker.AssertNotCalled(t, "CreateAndGetBulker", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			bulker.AssertNotCalled(t, "APIKeyInvalidate", mock.Anything, mock.Anything)
		})
	}
}

// Elasticsearch deletes invalidated keys after a retention period and then reports them in neither
// invalidated_api_keys nor previously_invalidated_api_keys. A key that no longer exists on the
// primary cluster is treated as invalidated; a key that exists or cannot be read is not.
func TestInvalidateAPIKeysTreatsMissingKeysAsInvalidated(t *testing.T) {
	ids := []string{"confirmed", "missing", "exists", "unauthorized"}

	t.Run("primary cluster", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("APIKeyInvalidate", mock.Anything, ids).Return([]string{"confirmed"}, nil).Once()
		bulker.On("APIKeyRead", mock.Anything, "missing").Return(nil, fmt.Errorf("404: %w", apikey.ErrAPIKeyDoesNotExist)).Once()
		bulker.On("APIKeyRead", mock.Anything, "exists").Return(&bulk.APIKeyMetadata{ID: "exists"}, nil).Once()
		bulker.On("APIKeyRead", mock.Anything, "unauthorized").Return(nil, fmt.Errorf("401: %w", apikey.ErrAPIKeyNotFound)).Once()

		toRetire := make([]model.ToRetireAPIKeyIdsItems, 0, len(ids))
		for _, id := range ids {
			toRetire = append(toRetire, model.ToRetireAPIKeyIdsItems{ID: id})
		}
		invalidated := invalidateAPIKeys(t.Context(), testlog.SetLogger(t), bulker, toRetire, "")

		assert.ElementsMatch(t, []string{"confirmed", "missing"}, invalidated)
		bulker.AssertExpectations(t)
	})

	// The output's cluster may not be the one the key was created on, so a key missing there is
	// not treated as invalidated.
	t.Run("named output does not read keys", func(t *testing.T) {
		remoteBulker := ftesting.NewMockBulk()
		remoteBulker.On("APIKeyInvalidate", mock.Anything, ids).Return([]string{"confirmed"}, nil).Once()
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "remote1").Return(remoteBulker)

		toRetire := make([]model.ToRetireAPIKeyIdsItems, 0, len(ids))
		for _, id := range ids {
			toRetire = append(toRetire, model.ToRetireAPIKeyIdsItems{ID: id, Output: "remote1"})
		}
		invalidated := invalidateAPIKeys(t.Context(), testlog.SetLogger(t), bulker, toRetire, "")

		assert.Equal(t, []string{"confirmed"}, invalidated)
		bulker.AssertExpectations(t)
		remoteBulker.AssertExpectations(t)
		remoteBulker.AssertNotCalled(t, "APIKeyRead", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("failed invalidation does not read keys", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"missing"}).Return(nil, errors.New("unavailable")).Once()

		invalidated := invalidateAPIKeys(t.Context(), testlog.SetLogger(t), bulker, []model.ToRetireAPIKeyIdsItems{{ID: "missing"}}, "")

		assert.Empty(t, invalidated)
		bulker.AssertExpectations(t)
		bulker.AssertNotCalled(t, "APIKeyRead", mock.Anything, mock.Anything, mock.Anything)
	})
}

// TODO: Will be done by https://github.com/elastic/fleet-server/issues/8410
// TestInvalidateAPIKeysRemoteOutputChangedToLogstash covers a scenario where a remote ES output is changed to logstash output
// and the bulker does not contain the remote client to it so we need to build it from the last remote ES config.
// func TestInvalidateAPIKeysRemoteOutputChangedToLogstash(t *testing.T) {
// 	toRetire := []model.ToRetireAPIKeyIdsItems{{
// 		ID:         "remoteKey1",
// 		Output:     "remote1",
// 		OutputType: policy.OutputTypeElasticsearch,
// 	}}

// 	remoteBulker := ftesting.NewMockBulk()
// 	remoteBulker.On("APIKeyInvalidate", mock.Anything, []string{"remoteKey1"}).Return([]string{"remoteKey1"}, nil).Once()

// 	bulker := ftesting.NewMockBulk()
// 	bulker.On("GetBulker", "remote1").Return(nil)
// 	// Newest policy revision first: remote1 is now logstash, the previous revision had it as remote ES.
// 	bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
// 		Hits: []es.HitT{{
// 			Source: []byte(`{"data":{
// 				"outputs":{"remote1":{"type":"logstash","hosts":["logstash:5044"]}}
// 			}}`),
// 		}, {
// 			Source: []byte(`{"data":{
// 				"outputs":{"remote1":{"type":"remote_elasticsearch","hosts":["https://remote:9200"],"secrets":{"service_token":{"id":"token-secret"}}}},
// 				"secret_references":[{"id":"token-secret"}]
// 			}}`),
// 		}}}, nil).Once()
// 	// The mock bulker resolves a secret ID to "<id>_value".
// 	bulker.On("CreateAndGetBulker", mock.Anything, mock.Anything, "remote1", mock.MatchedBy(func(outputs map[string]map[string]any) bool {
// 		return outputs["remote1"]["type"] == policy.OutputTypeRemoteElasticsearch && outputs["remote1"]["service_token"] == "token-secret_value"
// 	})).Return(remoteBulker, false, nil).Once()
// 	bulker.On("CreateAndGetBulker", mock.Anything, mock.Anything, "remote1", mock.Anything).
// 		Return(nil, false, errors.New("bulker created from a non remote elasticsearch output")).Maybe()
// 	// The primary cluster does not have the remote key.
// 	bulker.On("APIKeyInvalidate", mock.Anything, []string{"remoteKey1"}).Return([]string{}, nil).Maybe()

// 	invalidated := invalidateAPIKeys(context.Background(), testlog.SetLogger(t), bulker, toRetire, "")

// 	assert.Equal(t, []string{"remoteKey1"}, invalidated)
// 	bulker.AssertExpectations(t)
// 	remoteBulker.AssertExpectations(t)
// }

func TestInvalidateAPIKeysRemoteOutputReadFromPoliciesNotFound(t *testing.T) {
	toRetire := []model.ToRetireAPIKeyIdsItems{{
		ID:     "toRetire1",
		Output: "remote1",
	}}

	remoteBulker := ftesting.NewMockBulk()

	bulkerFn := func(_ *testing.T) *ftesting.MockBulk {
		m := ftesting.NewMockBulk()
		m.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
			Hits: []es.HitT{}}, nil).Once()
		m.On("GetBulker", "remote1").Return(nil)
		// When the remote bulker cannot be resolved, the primary cluster is used as a fallback.
		// The key was created on the remote cluster, so the primary cluster doesn't find it.
		m.On("APIKeyInvalidate", mock.Anything, []string{"toRetire1"}).Return([]string{}, nil).Once()
		return m
	}

	bulker := bulkerFn(t)

	invalidated := invalidateAPIKeys(context.Background(), testlog.SetLogger(t), bulker, toRetire, "")

	assert.Empty(t, invalidated)
	bulker.AssertExpectations(t)
	remoteBulker.AssertExpectations(t)
}

// TestInvalidateAPIKeysOutputTypeRouting verifies that output_type drives routing at partition
// time: known primary-cluster types (otlp, elasticsearch) go straight to the primary bulker
// without a GetBulker call, while records with an empty output_type preserve the pre-migration
// name-based routing path.
func TestInvalidateAPIKeysOutputTypeRouting(t *testing.T) {
	tests := []struct {
		name        string
		record      model.ToRetireAPIKeyIdsItems
		setupBulker func(*ftesting.MockBulk)
	}{
		{
			name: "otlp type routes to primary without GetBulker",
			record: model.ToRetireAPIKeyIdsItems{
				ID:         "otlp-key",
				Output:     "my-otlp",
				OutputType: policy.OutputTypeOTLP,
			},
			setupBulker: func(m *ftesting.MockBulk) {
				m.On("APIKeyInvalidate", mock.Anything, []string{"otlp-key"}).Return([]string{"otlp-key"}, nil).Once()
				// GetBulker must not be called — if it is, the mock panics (no expectation set).
			},
		},
		{
			name: "elasticsearch type with named output stays on name-based path",
			record: model.ToRetireAPIKeyIdsItems{
				ID:         "es-key",
				Output:     "my-es",
				OutputType: policy.OutputTypeElasticsearch,
			},
			setupBulker: func(m *ftesting.MockBulk) {
				// elasticsearch normalizes both local and remote ES — keep on name-based
				// path so remote keys are not incorrectly sent to the primary cluster.
				remoteBulker := ftesting.NewMockBulk()
				remoteBulker.On("APIKeyInvalidate", mock.Anything, []string{"es-key"}).Return([]string{"es-key"}, nil).Once()
				m.On("GetBulker", "my-es").Return(remoteBulker)
			},
		},
		{
			name: "empty output_type with named output falls back to name-based routing",
			record: model.ToRetireAPIKeyIdsItems{
				ID:     "legacy-key",
				Output: "remote1",
				// OutputType intentionally empty — pre-migration record
			},
			setupBulker: func(m *ftesting.MockBulk) {
				remoteBulker := ftesting.NewMockBulk()
				remoteBulker.On("APIKeyInvalidate", mock.Anything, []string{"legacy-key"}).Return([]string{"legacy-key"}, nil).Once()
				m.On("GetBulker", "remote1").Return(remoteBulker)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bulker := ftesting.NewMockBulk()
			tt.setupBulker(bulker)

			logger := testlog.SetLogger(t)
			ack := &AckT{bulk: bulker}
			ack.invalidateAPIKeys(context.Background(), logger, []model.ToRetireAPIKeyIdsItems{tt.record}, "")

			bulker.AssertExpectations(t)
		})
	}
}

func TestAckHandleUpgrade(t *testing.T) {
	tests := []struct {
		name   string
		event  UpgradeEvent
		bulker func(t *testing.T) *ftesting.MockBulk
		agent  *model.Agent
	}{{
		name:  "ok",
		event: UpgradeEvent{},
		bulker: func(t *testing.T) *ftesting.MockBulk {
			m := ftesting.NewMockBulk()
			m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.MatchedBy(func(p []byte) bool {
				var body map[string]map[string]any
				if err := json.Unmarshal(p, &body); err != nil {
					t.Fatal(err)
				}
				upgradeAttempts, ok := body["doc"]["upgrade_attempts"]
				return ok == true && upgradeAttempts == nil
			}), mock.Anything).Return(nil).Once()
			return m
		},
		agent: &model.Agent{
			Id:    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
			Agent: &model.AgentMetadata{Version: "8.0.0"},
		},
	}, {
		name:  "keep upgrade_attempts if upgrade_details is not nil",
		event: UpgradeEvent{},
		bulker: func(t *testing.T) *ftesting.MockBulk {
			m := ftesting.NewMockBulk()
			m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.MatchedBy(func(p []byte) bool {
				var body map[string]map[string]any
				if err := json.Unmarshal(p, &body); err != nil {
					t.Fatal(err)
				}
				_, ok := body["doc"]["upgrade_attempts"]
				return ok == false
			}), mock.Anything).Return(nil).Once()
			return m
		},
		agent: &model.Agent{
			Id:             "ab12dcd8-bde0-4045-92dc-c4b27668d735",
			Agent:          &model.AgentMetadata{Version: "8.0.0"},
			UpgradeDetails: &model.UpgradeDetails{},
		},
	}}
	cfg := &config.Server{
		Limits: config.ServerLimits{},
	}
	ctx := context.Background()
	cache, err := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := testlog.SetLogger(t)
			bulker := tc.bulker(t)
			ack := NewAckT(cfg, bulker, cache)

			err := ack.handleUpgrade(ctx, logger, tc.agent, tc.event)
			assert.NoError(t, err)
			bulker.AssertExpectations(t)
		})
	}
}

func TestAckHandleActionResultUpgrade(t *testing.T) {
	const (
		actionID = "2b12dcd8-bde0-4045-92dc-c4b27668d733"
		agentID  = "ab12dcd8-bde0-4045-92dc-c4b27668d735"
	)
	action := model.Action{Id: "doc", ActionID: actionID, Type: TypeUpgrade}
	noRefresh := mock.MatchedBy(func(opts []bulk.Opt) bool { return len(opts) == 0 })

	tests := []struct {
		name       string
		stored     *model.UpgradeDetails // the agent's stored upgrade_details
		ackError   string
		wantResult bool // the ack creates the result and updates the agent; otherwise it writes nothing
	}{
		{name: "stored upgrade_details match, no writes", stored: &model.UpgradeDetails{ActionID: actionID, State: "UPG_WATCHING"}},
		{name: "stored upgrade_details never progressed (scheduled)", stored: &model.UpgradeDetails{ActionID: actionID, State: "UPG_SCHEDULED"}, wantResult: true},
		{name: "stored upgrade_details never progressed (requested)", stored: &model.UpgradeDetails{ActionID: actionID, State: "UPG_REQUESTED"}, wantResult: true},
		{name: "no stored upgrade_details", wantResult: true},
		{name: "stored upgrade_details for another action", stored: &model.UpgradeDetails{ActionID: "other-action", State: "UPG_WATCHING"}, wantResult: true},
		{name: "stored upgrade_details match but the ack carries an error", stored: &model.UpgradeDetails{ActionID: actionID, State: "UPG_WATCHING"}, ackError: "upgrade failed", wantResult: true},
	}

	cfg := &config.Server{Limits: config.ServerLimits{}}
	c, err := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	require.NoError(t, err)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			agent := &model.Agent{Id: agentID, Agent: &model.AgentMetadata{ID: "agent", Version: "8.0.0"}, UpgradeDetails: tc.stored}
			event := map[string]any{"action_id": actionID, "agent_id": "agent"}
			if tc.ackError != "" {
				event["error"] = tc.ackError
			}
			rawEvent, err := json.Marshal(event)
			require.NoError(t, err)

			bulker := ftesting.NewMockBulk() // without expectations, any call fails the test
			if tc.wantResult {
				resultMatches := mock.MatchedBy(func(p []byte) bool {
					var r model.ActionResult
					return json.Unmarshal(p, &r) == nil && r.Error == tc.ackError
				})
				bulker.On("Create", mock.Anything, dl.FleetActionsResults, actionID+":"+agentID, resultMatches, noRefresh).Return("", nil).Once()
				bulker.On("Update", mock.Anything, dl.FleetAgents, agentID, mock.Anything, mock.Anything).Return(nil).Once()
			}

			ack := NewAckT(cfg, bulker, c)
			err = ack.handleActionResult(context.Background(), testlog.SetLogger(t), agent, action, AckRequest_Events_Item{rawEvent})
			require.NoError(t, err)
			bulker.AssertExpectations(t)
		})
	}
}

func TestValidateAckRequest(t *testing.T) {
	tests := []struct {
		name   string
		req    *http.Request
		cfg    *config.Server
		expErr error
		expAck *AckRequest
	}{
		{
			name: "Invalid Request",
			req: &http.Request{
				Body: io.NopCloser(strings.NewReader(`not a json`)),
			},
			cfg: &config.Server{
				Limits: config.ServerLimits{},
			},
			expErr: &BadRequestErr{msg: "unable to decode ack request", nextErr: errors.New("invalid character 'o' in literal null (expecting 'u')")},
			expAck: nil,
		},
	}
	logger := testlog.SetLogger(t)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wr := httptest.NewRecorder()
			ack := NewAckT(tc.cfg, nil, nil)
			ackRes, err := ack.validateRequest(logger, wr, tc.req)
			if tc.expErr == nil {
				assert.NoError(t, err)
			} else {
				// Asserting error messages prior to ErrorAs because ErrorAs modifies
				// the target error. If we assert error messages after calling ErrorAs
				// we will end up with false positives.
				assert.Equal(t, tc.expErr.Error(), err.Error())
				assert.ErrorAs(t, err, &tc.expErr)
			}
			assert.Equal(t, tc.expAck, ackRes)
		})
	}
}

func TestDeleteRetiredSecrets(t *testing.T) {
	logger := testlog.SetLogger(t)
	_ = logger

	t.Run("deletes secrets for items with a SecretID", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("DeleteSecret", mock.Anything, "secret-1").Return(nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret-2").Return(nil).Once()

		items := []model.ToRetireAPIKeyIdsItems{
			{ID: "key-1", SecretID: "secret-1"},
			{ID: "key-2", SecretID: "secret-2"},
			{ID: "key-3"}, // no SecretID — plaintext key, no cleanup needed
		}

		deleteRetiredSecrets(context.Background(), testlog.SetLogger(t), bulker, items)
		bulker.AssertExpectations(t)
		bulker.AssertNotCalled(t, "DeleteSecret", mock.Anything, "")
	})

	t.Run("logs warning on delete failure but does not return error", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("DeleteSecret", mock.Anything, "secret-bad").Return(errors.New("delete failed")).Once()

		items := []model.ToRetireAPIKeyIdsItems{
			{ID: "key-1", SecretID: "secret-bad"},
		}

		// Should not panic or propagate the error.
		deleted := deleteRetiredSecrets(context.Background(), testlog.SetLogger(t), bulker, items)
		assert.Empty(t, deleted)
		bulker.AssertExpectations(t)
	})

	t.Run("reports secrets that were already deleted as deleted", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("DeleteSecret", mock.Anything, "secret-1").Return(nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret-gone").Return(fmt.Errorf("%q: %w", "secret-gone", bulk.ErrSecretNotFound)).Once()

		items := []model.ToRetireAPIKeyIdsItems{
			{ID: "key-1", SecretID: "secret-1"},
			{ID: "key-2", SecretID: "secret-gone"},
		}
		deleted := deleteRetiredSecrets(context.Background(), testlog.SetLogger(t), bulker, items)
		assert.Equal(t, []string{"secret-1", "secret-gone"}, deleted)
		bulker.AssertExpectations(t)
	})

	t.Run("no-op when all items lack a SecretID", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		items := []model.ToRetireAPIKeyIdsItems{
			{ID: "key-1"},
			{ID: "key-2"},
		}
		deleteRetiredSecrets(context.Background(), testlog.SetLogger(t), bulker, items)
		bulker.AssertNotCalled(t, "DeleteSecret", mock.Anything, mock.Anything)
	})
}

// TestHandleAckForPolicyChangeGatesRetirementOnAckedRevision checks that the ack path gates on the
// acked revision rather than the agent doc's stored revision, which is only advanced afterwards.
// Records parked by a previous policy or predating the revision fields are retired on any ack.
func TestHandleAckForPolicyChangeGatesRetirementOnAckedRevision(t *testing.T) {
	const policyID = "policy1"
	newAgent := func() *model.Agent {
		return &model.Agent{
			Id:                "agent-id",
			PolicyID:          policyID,
			PolicyRevisionIdx: 1,
			Outputs: map[string]*model.PolicyOutput{
				"default": {
					ToRetireAPIKeyIds: []model.ToRetireAPIKeyIdsItems{
						{ID: "key1", SecretID: "secret1", PolicyID: policyID, RevisionIdx: 3},
						{ID: "reassigned", PolicyID: "policy0", RevisionIdx: 9},
						{ID: "legacy", SecretID: "secret-legacy"},
					},
				},
			},
		}
	}
	// recordsRemoved matches the agent update that removes the given retirement records.
	recordsRemoved := func(ids ...string) any {
		return mock.MatchedBy(func(body []byte) bool {
			var req struct {
				Script struct {
					Params struct {
						IDs []string `json:"ids"`
					} `json:"params"`
				} `json:"script"`
			}
			return json.Unmarshal(body, &req) == nil && slices.Equal(req.Script.Params.IDs, ids)
		})
	}
	revisionAdvanced := mock.MatchedBy(func(body []byte) bool {
		return strings.Contains(string(body), dl.FieldPolicyRevisionIdx)
	})

	t.Run("ack for an intermediate revision keeps the key parked by a later revision", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"reassigned", "legacy"}).Return([]string{"reassigned", "legacy"}, nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret-legacy").Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", recordsRemoved("reassigned", "legacy"), mock.Anything).Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", revisionAdvanced, mock.Anything).Return(nil).Once()
		ack := &AckT{bulk: bulker}

		err := ack.handleAckForPolicyChange(context.Background(), testlog.SetLogger(t), newAgent(), "policy:"+policyID+":2")
		require.NoError(t, err)

		bulker.AssertExpectations(t)
		bulker.AssertNotCalled(t, "DeleteSecret", mock.Anything, "secret1")
	})

	t.Run("ack for the parking revision retires the key before the doc revision is advanced", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		invalidate := bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1", "reassigned", "legacy"}).Return([]string{"key1", "reassigned", "legacy"}, nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret1").Return(nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret-legacy").Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", recordsRemoved("key1", "reassigned", "legacy"), mock.Anything).Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", revisionAdvanced, mock.Anything).Return(nil).Once().NotBefore(invalidate)
		ack := &AckT{bulk: bulker}

		err := ack.handleAckForPolicyChange(context.Background(), testlog.SetLogger(t), newAgent(), "policy:"+policyID+":3")
		require.NoError(t, err)

		bulker.AssertExpectations(t)
	})
}

func TestUpdateAPIKeyRemovesRetiredRecords(t *testing.T) {
	// captureRemovedIDs records the IDs that agent update scripts remove from the default output.
	captureRemovedIDs := func(t *testing.T, bulker *ftesting.MockBulk) *[]string {
		var removedIDs []string
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent1", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			body, ok := args.Get(3).([]byte)
			require.True(t, ok)
			var req struct {
				Script struct {
					Params struct {
						OutputName string   `json:"output_name"`
						IDs        []string `json:"ids"`
					} `json:"params"`
				} `json:"script"`
			}
			require.NoError(t, json.Unmarshal(body, &req))
			assert.Equal(t, "default", req.Script.Params.OutputName)
			removedIDs = append(removedIDs, req.Script.Params.IDs...)
		}).Return(nil)
		return &removedIDs
	}

	t.Run("removes records whose key was invalidated and secret deleted", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1", "key2", "key3"}).Return([]string{"key1", "key2", "key3"}, nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret1").Return(nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret3").Return(errors.New("delete failed")).Once()
		removedIDs := captureRemovedIDs(t, bulker)

		toRetire := []model.ToRetireAPIKeyIdsItems{
			{ID: "key1", SecretID: "secret1"},
			{ID: "key2"},
			{ID: "key3", SecretID: "secret3"},
		}
		err := updateAPIKey(context.Background(), testlog.SetLogger(t), bulker, "agent1", "policy1", 1, "", "", toRetire, "default")
		require.NoError(t, err)

		assert.Equal(t, []string{"key1", "key2"}, *removedIDs)
		bulker.AssertExpectations(t)
	})

	t.Run("removes only records that are due for the applied revision", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		due := []string{"parkedEarlier", "parkedNow", "reassigned", "legacy"}
		bulker.On("APIKeyInvalidate", mock.Anything, due).Return(due, nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret-now").Return(nil).Once()
		removedIDs := captureRemovedIDs(t, bulker)

		toRetire := []model.ToRetireAPIKeyIdsItems{
			{ID: "parkedEarlier", PolicyID: "policy1", RevisionIdx: 1},
			{ID: "parkedNow", SecretID: "secret-now", PolicyID: "policy1", RevisionIdx: 2},
			{ID: "parkedLater", SecretID: "secret-later", PolicyID: "policy1", RevisionIdx: 3},
			{ID: "reassigned", PolicyID: "policy0", RevisionIdx: 9},
			{ID: "legacy"},
		}
		err := updateAPIKey(context.Background(), testlog.SetLogger(t), bulker, "agent1", "policy1", 2, "", "", toRetire, "default")
		require.NoError(t, err)

		assert.Equal(t, due, *removedIDs)
		bulker.AssertExpectations(t)
		bulker.AssertNotCalled(t, "DeleteSecret", mock.Anything, "secret-later")
	})

	t.Run("keeps records when invalidation fails", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1"}).Return(nil, errors.New("invalidate failed")).Once()

		err := updateAPIKey(context.Background(), testlog.SetLogger(t), bulker, "agent1", "policy1", 1, "", "",
			[]model.ToRetireAPIKeyIdsItems{{ID: "key1"}}, "default")
		require.NoError(t, err)

		bulker.AssertExpectations(t)
		bulker.AssertNotCalled(t, "Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("keeps records whose key the cluster did not confirm but still has", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1", "key2"}).Return([]string{"key1"}, nil).Once()
		bulker.On("APIKeyRead", mock.Anything, "key2").Return(&bulk.APIKeyMetadata{ID: "key2"}, nil).Once()
		removedIDs := captureRemovedIDs(t, bulker)

		toRetire := []model.ToRetireAPIKeyIdsItems{{ID: "key1"}, {ID: "key2"}}
		err := updateAPIKey(context.Background(), testlog.SetLogger(t), bulker, "agent1", "policy1", 1, "", "", toRetire, "default")
		require.NoError(t, err)

		assert.Equal(t, []string{"key1"}, *removedIDs)
		bulker.AssertExpectations(t)
	})

	// The output's current type doesn't tell where an old key was created, so whether a record
	// is removed after falling back to the primary cluster depends only on what the cluster confirms.
	for _, tc := range []struct {
		name           string
		currentType    string
		confirmedIDs   []string
		wantRemovedIDs []string
	}{
		{name: "removes records confirmed by the primary cluster for an output changed to logstash", currentType: policy.OutputTypeLogstash, confirmedIDs: []string{"key1"}, wantRemovedIDs: []string{"key1"}},
		{name: "keeps records not found on the primary cluster for an output changed to otlp", currentType: policy.OutputTypeOTLP, confirmedIDs: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bulker := ftesting.NewMockBulk()
			bulker.On("GetBulker", "default").Return(nil)
			bulker.On("GetBulker", "es1").Return(nil)
			bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
				Hits: []es.HitT{{
					Source: []byte(`{"data":{"outputs":{"es1":{"type":"` + tc.currentType + `"}}}}`),
				}}}, nil).Once()
			bulker.On("CreateAndGetBulker", mock.Anything, mock.Anything, "es1", mock.Anything).Return(nil, false, errors.New("no service token"))
			bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1"}).Return(tc.confirmedIDs, nil).Once()
			removedIDs := &[]string{}
			if len(tc.wantRemovedIDs) > 0 {
				removedIDs = captureRemovedIDs(t, bulker)
			}

			toRetire := []model.ToRetireAPIKeyIdsItems{{ID: "key1", Output: "es1", OutputType: policy.OutputTypeElasticsearch}}
			err := updateAPIKey(context.Background(), testlog.SetLogger(t), bulker, "agent1", "policy1", 1, "", "", toRetire, "default")
			require.NoError(t, err)

			assert.ElementsMatch(t, tc.wantRemovedIDs, *removedIDs)
			bulker.AssertExpectations(t)
			if len(tc.wantRemovedIDs) == 0 {
				bulker.AssertNotCalled(t, "Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			}
		})
	}
}

func TestUpdateAPIKey(t *testing.T) {
	errReadAPIKey := errors.New("api key not found")

	tests := []struct {
		name        string
		outputName  string
		apiKeyID    string
		roles       json.RawMessage
		readErr     error
		agentActive bool
		wantUpdate  bool
		wantErr     error
	}{
		{
			name:       "stale roles are removed from the API key",
			apiKeyID:   "api-key-1",
			roles:      json.RawMessage(`{"keep":{},"old-rdstale":{}}`),
			wantUpdate: true,
		},
		{
			name:       "stale roles on a remote output are removed on the output cluster",
			outputName: "remote-es",
			apiKeyID:   "api-key-1",
			roles:      json.RawMessage(`{"keep":{},"old-rdstale":{}}`),
			wantUpdate: true,
		},
		{
			name:        "failed API key read succeeds when the agent is active",
			apiKeyID:    "api-key-1",
			readErr:     errReadAPIKey,
			agentActive: true,
			wantErr:     nil,
		},
		{
			name:        "failed API key read returns ErrUpdatingInactiveAgent when the agent is inactive",
			apiKeyID:    "api-key-1",
			readErr:     errReadAPIKey,
			agentActive: false,
			wantErr:     ErrUpdatingInactiveAgent,
		},
		{
			name:        "failed remote API key read returns ErrUpdatingInactiveAgent when the agent is inactive",
			outputName:  "remote-es",
			apiKeyID:    "api-key-1",
			readErr:     errReadAPIKey,
			agentActive: false,
			wantErr:     ErrUpdatingInactiveAgent,
		},
		{
			name:       "empty API key ID skips reading the key",
			outputName: "remote-es",
			apiKeyID:   "",
			wantErr:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primaryBulker := ftesting.NewMockBulk()
			keyBulker := primaryBulker
			if tt.outputName != "" {
				remoteBulker := ftesting.NewMockBulk()
				primaryBulker.On("GetBulker", tt.outputName).Return(remoteBulker)
				keyBulker = remoteBulker
			}

			if tt.apiKeyID != "" {
				var meta *bulk.APIKeyMetadata
				if tt.readErr == nil {
					meta = &bulk.APIKeyMetadata{RoleDescriptors: tt.roles}
				}
				keyBulker.On("APIKeyRead", mock.Anything, tt.apiKeyID).Return(meta, tt.readErr)

				if tt.wantUpdate {
					keyBulker.On("APIKeyUpdate", mock.Anything, tt.apiKeyID).Return(nil)
				}
				if tt.readErr != nil {
					source := []byte(`{"active":false}`)
					if tt.agentActive {
						source = []byte(`{"active":true}`)
					}
					primaryBulker.On("Search", mock.Anything, dl.FleetAgents, mock.Anything, mock.Anything).
						Return(&es.ResultT{Hits: []es.HitT{{ID: "agent-1", Source: source}}}, nil)
				}
			}

			err := updateAPIKey(
				t.Context(),
				zerolog.Nop(),
				primaryBulker,
				"agent-1",
				"policy-1",
				1,
				tt.apiKeyID,
				"perm-hash",
				nil,
				tt.outputName,
			)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}

			primaryBulker.AssertExpectations(t)
			if keyBulker != primaryBulker {
				keyBulker.AssertExpectations(t)
			}
		})
	}
}
