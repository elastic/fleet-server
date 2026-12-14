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
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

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
		makeUpdatePolicyBody(policyID, newRev, false, "")
	}
}

// episodeNanos returns the forced-resend episode identifier for an RFC3339
// timestamp (the UnixNano of uninstall_transition_at), matching resendEpisode.
func episodeNanos(ts string) int64 {
	p, _ := time.Parse(time.RFC3339, ts)
	return p.UnixNano()
}

func TestRevertUnenrollWinsBatch(t *testing.T) {
	const token, stale, earlier, later = "2026-12-09T09:00:00Z", "2026-12-09T08:00:00Z", "2026-12-09T10:00:00Z", "2026-12-09T11:00:00Z"
	// ack is an acknowledged action: its request position and created_at.
	type ack struct {
		idx       int
		createdAt string
	}
	tests := []struct {
		name             string
		token            string
		revert, unenroll []ack
		want             bool
	}{
		{name: "no revert", token: token, unenroll: []ack{{0, earlier}}, want: false},
		{name: "stale revert is not eligible", token: token, revert: []ack{{1, stale}}, unenroll: []ack{{0, earlier}}, want: false},
		{name: "only revert eligible", token: token, revert: []ack{{0, earlier}}, unenroll: []ack{{1, stale}}, want: true},
		{name: "no unenroll", token: token, revert: []ack{{0, earlier}}, want: true},
		{name: "newer revert wins regardless of request order", token: token, revert: []ack{{0, later}}, unenroll: []ack{{1, earlier}}, want: true},
		{name: "newer unenroll wins regardless of request order", token: token, revert: []ack{{1, earlier}}, unenroll: []ack{{0, later}}, want: false},
		{name: "equal timestamps fall back to request order (revert last)", token: token, revert: []ack{{1, earlier}}, unenroll: []ack{{0, earlier}}, want: true},
		{name: "missing timestamps fall back to request order (unenroll last)", revert: []ack{{0, ""}}, unenroll: []ack{{1, ""}}, want: false},
		{name: "same instant in different formats falls back to request order", token: token, revert: []ack{{0, earlier}}, unenroll: []ack{{1, "2026-12-09T10:00:00.000Z"}}, want: false},
		{name: "tie uses the position of the newest action, not of an older one", token: token, revert: []ack{{0, later}, {2, earlier}}, unenroll: []ack{{1, later}}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var reverts, unenrolls transitionAcks
			for _, a := range tc.revert {
				reverts.add(a.idx, a.createdAt)
			}
			for _, a := range tc.unenroll {
				unenrolls.add(a.idx, a.createdAt)
			}
			assert.Equal(t, tc.want, revertUnenrollWinsBatch(&reverts, &unenrolls, tc.token))
		})
	}
}

func TestResendEpisode(t *testing.T) {
	assert.Zero(t, resendEpisode(&model.Agent{}), "no token")
	assert.Zero(t, resendEpisode(&model.Agent{UninstallTransitionAt: "not-a-time"}), "unparseable token")
	assert.Equal(t, episodeNanos("2026-12-09T10:00:00Z"), resendEpisode(&model.Agent{UninstallTransitionAt: "2026-12-09T10:00:00Z"}))
	// Kibana-created actions carry fractional seconds; they must parse too.
	assert.Equal(t, episodeNanos("2026-12-09T10:00:00.123Z"), resendEpisode(&model.Agent{UninstallTransitionAt: "2026-12-09T10:00:00.123Z"}))
	assert.NotEqual(t, resendEpisode(&model.Agent{UninstallTransitionAt: "2026-12-09T10:00:00Z"}), resendEpisode(&model.Agent{UninstallTransitionAt: "2026-12-09T10:00:00.123Z"}))
}

func TestAckEpisode(t *testing.T) {
	tests := map[string]int64{
		"policy:p1:1":       0,
		"policy:p1:1:12345": 12345,
		"policy:p1:1:abc":   0,
		"policy:p1:1:2:3":   0,
	}
	for actionID, want := range tests {
		assert.Equal(t, want, ackEpisode(actionID), actionID)
	}
}

func TestMakeUpdatePolicyBody(t *testing.T) {
	const policyID = "ed110be4-c2a0-42b8-adc0-94c2f0569207"
	const newRev = 2

	t.Run("valid JSON without clearing policy_resend", func(t *testing.T) {
		data := makeUpdatePolicyBody(policyID, newRev, false, "")

		var i any
		if err := json.Unmarshal(data, &i); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "policy_resend") {
			t.Fatalf("did not expect policy_resend in body: %s", data)
		}
	})

	t.Run("clears policy_resend unconditionally without an episode token", func(t *testing.T) {
		data := makeUpdatePolicyBody(policyID, newRev, true, "")

		var i any
		if err := json.Unmarshal(data, &i); err != nil {
			t.Fatal(err)
		}
		s := string(data)
		if !strings.Contains(s, "policy_resend = false") {
			t.Fatalf("expected the script to clear policy_resend: %s", data)
		}
		if strings.Contains(s, "transitionAt") {
			t.Fatalf("did not expect an episode guard without a token: %s", data)
		}
	})

	t.Run("guards the policy_resend clear with the episode token", func(t *testing.T) {
		const transitionAt = "2026-12-09T10:00:00Z"
		data := makeUpdatePolicyBody(policyID, newRev, true, transitionAt)

		var i any
		if err := json.Unmarshal(data, &i); err != nil {
			t.Fatal(err)
		}
		s := string(data)
		// The clear is conditional on the stored episode token still matching, so
		// an ack validated against an older episode cannot clear a newer episode's
		// marker.
		if !strings.Contains(s, "uninstall_transition_at == params.transitionAt") {
			t.Fatalf("expected the clear to be guarded by the episode token: %s", data)
		}
		if !strings.Contains(s, "policy_resend = false") {
			t.Fatalf("expected the script to clear policy_resend: %s", data)
		}
		if !strings.Contains(s, `"transitionAt":"`+transitionAt+`"`) {
			t.Fatalf("expected the transitionAt param: %s", data)
		}
	})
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

// expectAction serves the action with the given ID and type from the action
// lookup, with its created_at (@timestamp) when createdAt is non-empty.
func expectAction(t *testing.T, m *ftesting.MockBulk, actionID, actionType, createdAt string) {
	t.Helper()
	src := fmt.Sprintf(`{"action_id":%q,"type":%q`, actionID, actionType)
	if createdAt != "" {
		src += fmt.Sprintf(`,"@timestamp":%q`, createdAt)
	}
	src += "}"
	m.On("Search", mock.Anything, mock.Anything, mock.MatchedBy(matchAction(t, actionID)), mock.Anything).Return(&es.ResultT{
		Hits: []es.HitT{{Source: []byte(src)}},
	}, nil)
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
				m.On("APIKeyInvalidate", mock.Anything, []string{"es-output-key-id"}).Return(nil).Once()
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
			// The output keys are revoked only after the agent document stops
			// referencing them. When the pending-uninstall write fails nothing may be
			// revoked, so the document never points at a revoked key that a later
			// forced resend could reuse. An unexpected APIKeyInvalidate call fails the
			// test.
			name: "unenroll state write failure does not revoke output keys",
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
				json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`), // an UNENROLL action
			}},
			res: newAckResponse(true, []AckResponseItem{newAckResponseItem(http.StatusInternalServerError)}),
			err: &HTTPError{Status: http.StatusInternalServerError},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "UNENROLL", "")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(errors.New("es update failed"))
				// No APIKeyInvalidate mock: nothing may be revoked when the write fails.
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
			// REVERT_UNENROLL for a pending-uninstall agent undoes the unenroll: it
			// clears uninstall_pending and uninstall_pending_since so the agent resumes
			// normal operation. Credentials are not touched: the access key is kept
			// throughout and the output keys are regenerated when the forced resend
			// prepares the policy, so no APIKeyInvalidate call must happen; an
			// unexpected one fails the test.
			name: "revert unenroll action clears pending-uninstall state",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				UninstallPending: true,
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a REVERT_UNENROLL action
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// The update clears the pending-uninstall state without deactivating
				// the agent. uninstall_pending_since is explicitly nulled.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":false`) &&
							strings.Contains(s, `"uninstall_pending_since":null`) &&
							// forces the next check-in to re-send the policy
							strings.Contains(s, `"policy_resend":true`) &&
							!strings.Contains(s, `"active"`) &&
							!strings.Contains(s, `"unenrolled_at"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A REVERT_UNENROLL without a created_at for an agent that is not pending
			// uninstall cannot be told apart from a redelivered ack, so it is a
			// no-op: no Update must happen. An unexpected Update call would fail the
			// test.
			name: "revert without created_at for a non-pending agent is a no-op",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				UninstallPending: false,
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a REVERT_UNENROLL action
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// No Update mock: a no-op revert must not touch the agent document.
				return m
			},
		},
		{
			// The opening UNENROLL's state write failed, so the agent is still
			// non-pending in Elasticsearch, but the agent applied the UNENROLL and
			// stopped its components; it retries that ack separately, so the
			// REVERT_UNENROLL arrives first. The REVERT_UNENROLL must force a policy
			// resend so the agent restarts its components, and record its created_at as
			// the episode token so the late-retried UNENROLL cannot reopen the episode.
			name: "revert for a non-pending agent forces a resend and records the episode token",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				UninstallPending: false,
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a REVERT_UNENROLL action
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T11:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_transition_at":"2026-12-09T11:00:00Z"`) &&
							strings.Contains(s, `"policy_resend":true`) &&
							strings.Contains(s, `"uninstall_pending":false`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A REVERT_UNENROLL that predates the current pending-uninstall episode is a
			// stale replay (the agent was unenrolled, reverted, and unenrolled
			// again). It must NOT clear the newer pending state. No Update must run;
			// an unexpected Update call fails the test.
			name: "stale revert predating the current pending episode is ignored",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:        "access-key-id",
				UninstallPending:      true,
				UninstallPendingSince: "2026-12-09T10:00:00Z",
				// Episode token: the opening UNENROLL action's created_at.
				UninstallTransitionAt: "2026-12-09T10:00:00Z",
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a stale REVERT_UNENROLL action created before the current episode
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T09:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// No Update mock: a stale revert must not touch the agent document.
				return m
			},
		},
		{
			// A stale UNENROLL replay arriving after a REVERT_UNENROLL (the agent
			// already left pending uninstall) must NOT re-open a new episode and
			// invalidate the freshly minted output keys. The episode token (set by the
			// earlier REVERT_UNENROLL) is newer than this UNENROLL action, so it is
			// ignored. No Update must run; an unexpected Update call fails the test.
			name: "stale unenroll replay after revert is ignored",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:        "access-key-id",
				LocalMetadata:         json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending:      false,
				UninstallTransitionAt: "2026-12-09T10:00:00Z", // set by the prior REVERT_UNENROLL
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a stale UNENROLL action created before the last transition
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "UNENROLL", "2026-12-09T09:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// No Update mock: a stale unenroll replay must not touch the agent.
				return m
			},
		},
		{
			// After a REVERT_UNENROLL the agent may stop advertising "uninstallable"
			// (for example when remote uninstall is disabled in its policy). A
			// delayed retry of the original UNENROLL ack must still be ignored as
			// stale rather than take the legacy path and revoke the credentials of
			// the reactivated agent. No Update or API key invalidation must run.
			name: "stale unenroll replay after revert is ignored when the agent no longer advertises uninstallable",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:        "access-key-id",
				LocalMetadata:         json.RawMessage(`{"elastic":{"agent":{"uninstallable":false}}}`),
				UninstallTransitionAt: "2026-12-09T10:00:00Z", // set by the prior REVERT_UNENROLL
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{
				"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"
			    }`), // a stale UNENROLL action created before the last transition
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "UNENROLL", "2026-12-09T09:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// No Update or APIKeyInvalidate mock: the agent must not be touched.
				return m
			},
		},
		{
			// A stale REVERT_UNENROLL retry in the same batch as a fresh one is
			// ignored, so when the fresh revert's state update fails only the fresh
			// ack is failed; the stale one stays successful and is not retried.
			name: "stale revert is not failed along with a fresh revert whose update fails",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:        "access-key-id",
				LocalMetadata:         json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending:      true,
				UninstallPendingSince: "2026-12-09T10:00:00Z",
				UninstallTransitionAt: "2026-12-09T10:00:00Z",
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "3b12dcd8-bde0-4045-92dc-c4b27668d739"}`)}, // stale REVERT_UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // fresh REVERT_UNENROLL
			},
			res: newAckResponse(true, []AckResponseItem{
				newAckResponseItem(http.StatusOK),
				newAckResponseItem(http.StatusInternalServerError),
			}),
			err: &HTTPError{Status: http.StatusInternalServerError},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "3b12dcd8-bde0-4045-92dc-c4b27668d739", "REVERT_UNENROLL", "2026-12-09T09:00:00Z")
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T11:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(errors.New("es update failed"))
				return m
			},
		},
		{
			// In a completed unenroll-then-revert pair, a failure applying the
			// state transition must fail BOTH acks so the agent (which retries only
			// failed items) retries the whole pair, rather than leaving the UNENROLL
			// marked success and only the REVERT_UNENROLL retried.
			name: "state update failure fails both acks of the pair",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				LocalMetadata:    json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending: false,
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)}, // UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // REVERT_UNENROLL
			},
			res: newAckResponse(true, []AckResponseItem{
				newAckResponseItem(http.StatusInternalServerError),
				newAckResponseItem(http.StatusInternalServerError),
			}),
			err: &HTTPError{Status: http.StatusInternalServerError},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "1b12dcd8-bde0-4045-92dc-c4b27668d731", "UNENROLL", "2026-12-09T10:00:00Z")
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T11:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// The revert state update fails; both acks must be marked failed.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(errors.New("es update failed"))
				return m
			},
		},
		{
			// In a completed unenroll-then-revert pair, a failure to RECORD one half's
			// action result must also fail the other half and apply no transition, so
			// the agent (which retries only failed items) retries the whole pair rather
			// than acting on a partially-recorded transition. Here the REVERT_UNENROLL
			// result write fails; the UNENROLL result write succeeds but its ack must
			// still be failed, and no state Update may happen.
			name: "result write failure for one half fails both acks of the pair",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				LocalMetadata:    json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending: false,
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)}, // UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // REVERT_UNENROLL
			},
			res: newAckResponse(true, []AckResponseItem{
				newAckResponseItem(http.StatusInternalServerError),
				newAckResponseItem(http.StatusInternalServerError),
			}),
			err: &HTTPError{Status: http.StatusInternalServerError},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "1b12dcd8-bde0-4045-92dc-c4b27668d731", "UNENROLL", "2026-12-09T10:00:00Z")
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T11:00:00Z")
				// The REVERT_UNENROLL result write (id "<action>:<agent>") fails; the
				// UNENROLL result write succeeds.
				m.On("Create", mock.Anything, mock.Anything,
					mock.MatchedBy(func(id string) bool {
						return strings.HasPrefix(id, "2b12dcd8-bde0-4045-92dc-c4b27668d733:")
					}), mock.Anything, mock.Anything).Return("", errors.New("network error"))
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// No Update: a split pair applies no transition.
				return m
			},
		},
		{
			// A REVERT_UNENROLL the agent reported as failed is never applied, so a
			// failure to record its error result must not block the successful UNENROLL
			// in the same batch: the agent still enters pending uninstall.
			name: "result write failure for a failed revert does not block the unenroll",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				LocalMetadata:    json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending: false,
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)},                  // UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733", "error": "boom"}`)}, // failed REVERT_UNENROLL
			},
			res: newAckResponse(true, []AckResponseItem{
				newAckResponseItem(http.StatusOK),
				newAckResponseItem(http.StatusInternalServerError),
			}),
			err: &HTTPError{Status: http.StatusInternalServerError},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "1b12dcd8-bde0-4045-92dc-c4b27668d731", "UNENROLL", "2026-12-09T10:00:00Z")
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T11:00:00Z")
				m.On("Create", mock.Anything, mock.Anything,
					mock.MatchedBy(func(id string) bool {
						return strings.HasPrefix(id, "2b12dcd8-bde0-4045-92dc-c4b27668d733:")
					}), mock.Anything, mock.Anything).Return("", errors.New("network error"))
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":true`) &&
							strings.Contains(s, `"uninstall_transition_at":"2026-12-09T10:00:00Z"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A stale REVERT_UNENROLL (not newer than the episode token) is ignored, so
			// a failure to record its result must not block a fresh UNENROLL in the same
			// batch: the agent still enters pending uninstall.
			name: "result write failure for a stale revert does not block a fresh unenroll",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:        "access-key-id",
				LocalMetadata:         json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending:      false,
				UninstallTransitionAt: "2026-12-09T10:00:00Z", // token from a prior episode
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)}, // fresh UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // stale REVERT_UNENROLL
			},
			res: newAckResponse(true, []AckResponseItem{
				newAckResponseItem(http.StatusOK),
				newAckResponseItem(http.StatusInternalServerError),
			}),
			err: &HTTPError{Status: http.StatusInternalServerError},
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "1b12dcd8-bde0-4045-92dc-c4b27668d731", "UNENROLL", "2026-12-09T11:00:00Z")
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T09:00:00Z")
				m.On("Create", mock.Anything, mock.Anything,
					mock.MatchedBy(func(id string) bool {
						return strings.HasPrefix(id, "2b12dcd8-bde0-4045-92dc-c4b27668d733:")
					}), mock.Anything, mock.Anything).Return("", errors.New("network error"))
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":true`) &&
							strings.Contains(s, `"uninstall_transition_at":"2026-12-09T11:00:00Z"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A batch with a fresh UNENROLL and a stale REVERT_UNENROLL retry (appearing
			// last). The stale REVERT_UNENROLL does not supersede the episode token, so
			// it must not win the selection or hide the UNENROLL: the agent enters
			// pending uninstall and the token advances to the UNENROLL action's time.
			name: "stale revert retry does not hide a fresh unenroll",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:        "access-key-id",
				LocalMetadata:         json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending:      false,
				UninstallTransitionAt: "2026-12-09T10:00:00Z", // token from a prior episode
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)}, // fresh UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // stale REVERT_UNENROLL retry
			},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK), newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "1b12dcd8-bde0-4045-92dc-c4b27668d731", "UNENROLL", "2026-12-09T11:00:00Z")
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T09:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// The UNENROLL wins: the agent enters pending uninstall and the token
				// advances to the UNENROLL action's created_at.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":true`) &&
							strings.Contains(s, `"uninstall_transition_at":"2026-12-09T11:00:00Z"`) &&
							!strings.Contains(s, `"policy_resend"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// The newest REVERT_UNENROLL and the UNENROLL share a created_at, and the
			// UNENROLL comes after that REVERT_UNENROLL in the request. An older
			// REVERT_UNENROLL placed last must not decide the tie: the UNENROLL wins.
			name: "older revert later in the batch does not break a created_at tie",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				LocalMetadata:    json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending: false,
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // REVERT_UNENROLL, tied created_at
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)}, // UNENROLL, tied created_at
				{json.RawMessage(`{"action_id": "3b12dcd8-bde0-4045-92dc-c4b27668d739"}`)}, // older REVERT_UNENROLL
			},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK), newAckResponseItem(http.StatusOK), newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "2026-12-09T11:00:00Z")
				expectAction(t, m, "1b12dcd8-bde0-4045-92dc-c4b27668d731", "UNENROLL", "2026-12-09T11:00:00Z")
				expectAction(t, m, "3b12dcd8-bde0-4045-92dc-c4b27668d739", "REVERT_UNENROLL", "2026-12-09T09:00:00Z")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":true`) &&
							strings.Contains(s, `"uninstall_transition_at":"2026-12-09T11:00:00Z"`) &&
							!strings.Contains(s, `"policy_resend"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A capable agent that is not yet pending uninstall acks UNENROLL followed
			// by REVERT_UNENROLL in a single request. The later REVERT_UNENROLL wins, so
			// the agent must not be left pending uninstall. Because the agent did stop
			// its components for the UNENROLL (a complete pair), the policy must be
			// re-sent: the update clears pending (idempotent) and sets policy_resend,
			// without deactivating the agent.
			name: "batch with unenroll then revert re-sends the policy and is not left pending",
			agent: &model.Agent{
				Id:               "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:            &model.AgentMetadata{Version: "8.0.0"},
				AccessAPIKeyID:   "access-key-id",
				LocalMetadata:    json.RawMessage(`{"elastic":{"agent":{"uninstallable":true}}}`),
				UninstallPending: false,
			},
			events: []AckRequest_Events_Item{
				{json.RawMessage(`{"action_id": "1b12dcd8-bde0-4045-92dc-c4b27668d731"}`)}, // UNENROLL
				{json.RawMessage(`{"action_id": "2b12dcd8-bde0-4045-92dc-c4b27668d733"}`)}, // REVERT_UNENROLL
			},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK), newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				expectAction(t, m, "1b12dcd8-bde0-4045-92dc-c4b27668d731", "UNENROLL", "")
				expectAction(t, m, "2b12dcd8-bde0-4045-92dc-c4b27668d733", "REVERT_UNENROLL", "")
				m.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", nil)
				// The completed pair clears pending (idempotent) and forces a policy
				// resend; it must not deactivate the agent.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"uninstall_pending":false`) &&
							strings.Contains(s, `"policy_resend":true`) &&
							!strings.Contains(s, `"active"`) &&
							!strings.Contains(s, `"unenrolled_at"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A forced REVERT_UNENROLL resend sends the agent's CURRENT revision, so
			// when the agent acks that same revision the revision does not advance. The
			// policy_resend marker must still be cleared, otherwise every check-in would
			// force another resend. The only update clears the marker.
			name: "policy ack at the current revision clears policy_resend",
			agent: &model.Agent{
				Id:                "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:             &model.AgentMetadata{Version: "8.0.0"},
				PolicyID:          "ed110be4-c2a0-42b8-adc0-94c2f0569207",
				PolicyRevisionIdx: 1,
				PolicyResend:      true,
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{"action_id": "policy:ed110be4-c2a0-42b8-adc0-94c2f0569207:1"}`),
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				// The revision does not advance (acked == current), so the only write
				// is the standalone clear of the resend marker.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						return strings.Contains(string(body), `"policy_resend":false`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// When the resent policy did change (the agent acks a higher revision),
			// policy_resend is cleared in the SAME update that advances the revision,
			// so a separate write cannot fail and leave the marker set.
			name: "policy ack advancing the revision clears policy_resend atomically",
			agent: &model.Agent{
				Id:                "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:             &model.AgentMetadata{Version: "8.0.0"},
				PolicyID:          "ed110be4-c2a0-42b8-adc0-94c2f0569207",
				PolicyRevisionIdx: 1,
				PolicyResend:      true,
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{"action_id": "policy:ed110be4-c2a0-42b8-adc0-94c2f0569207:2"}`),
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				// A single painless update advances the revision to 2 and clears the
				// resend marker in the same script.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"rev":2`) &&
							strings.Contains(s, "policy_resend = false")
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// The forced resend for an episode carries that episode in its action
			// ID. An ack matching the episode confirms the resent policy was applied,
			// so policy_resend is cleared.
			name: "policy ack matching the resend episode clears policy_resend",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				PolicyID:              "ed110be4-c2a0-42b8-adc0-94c2f0569207",
				PolicyRevisionIdx:     1,
				PolicyResend:          true,
				UninstallTransitionAt: "2026-12-09T10:00:00Z",
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(fmt.Sprintf(`{"action_id": "policy:ed110be4-c2a0-42b8-adc0-94c2f0569207:1:%d"}`, episodeNanos("2026-12-09T10:00:00Z"))),
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				// The revision does not advance, so the marker is cleared on its own,
				// but the clear is guarded by the episode token so it cannot clear a
				// newer episode's marker.
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, "policy_resend = false") &&
							strings.Contains(s, "uninstall_transition_at == params.transitionAt") &&
							strings.Contains(s, `"transitionAt":"2026-12-09T10:00:00Z"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// When the resent policy also advanced the revision, the marker is
			// cleared in the same update that advances it, still guarded by the
			// episode token the ack was validated against.
			name: "policy ack advancing the revision with the resend episode clears policy_resend guarded by the token",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				PolicyID:              "ed110be4-c2a0-42b8-adc0-94c2f0569207",
				PolicyRevisionIdx:     1,
				PolicyResend:          true,
				UninstallTransitionAt: "2026-12-09T10:00:00Z",
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(fmt.Sprintf(`{"action_id": "policy:ed110be4-c2a0-42b8-adc0-94c2f0569207:2:%d"}`, episodeNanos("2026-12-09T10:00:00Z"))),
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				m.On("Update", mock.Anything, mock.Anything, mock.Anything,
					mock.MatchedBy(func(body []byte) bool {
						s := string(body)
						return strings.Contains(s, `"rev":2`) &&
							strings.Contains(s, "policy_resend = false") &&
							strings.Contains(s, "uninstall_transition_at == params.transitionAt") &&
							strings.Contains(s, `"transitionAt":"2026-12-09T10:00:00Z"`)
					}), mock.Anything).Return(nil).Once()
				return m
			},
		},
		{
			// A stale, same-revision policy ack from before the unenroll has no
			// episode component, so it must NOT clear policy_resend (the resent
			// policy has not been acknowledged). No Update must happen.
			name: "stale policy ack without the resend episode does not clear policy_resend",
			agent: &model.Agent{
				Id:                    "ab12dcd8-bde0-4045-92dc-c4b27668d735",
				Agent:                 &model.AgentMetadata{Version: "8.0.0"},
				PolicyID:              "ed110be4-c2a0-42b8-adc0-94c2f0569207",
				PolicyRevisionIdx:     1,
				PolicyResend:          true,
				UninstallTransitionAt: "2026-12-09T10:00:00Z",
			},
			events: []AckRequest_Events_Item{{
				json.RawMessage(`{"action_id": "policy:ed110be4-c2a0-42b8-adc0-94c2f0569207:1"}`),
			}},
			res: newAckResponse(false, []AckResponseItem{newAckResponseItem(http.StatusOK)}),
			bulker: func(t *testing.T) *ftesting.MockBulk {
				m := ftesting.NewMockBulk()
				// No Update: the stale ack must not clear the marker.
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
				Return(nil)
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
		Return(nil)
	remoteBulker2.On("APIKeyInvalidate",
		context.Background(), []string{"toRetire2"}).
		Return(nil)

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
		Return(nil)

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
		m.On("APIKeyInvalidate", mock.Anything, []string{"toRetire1"}).Return(nil).Once()
		return m
	}

	bulker := bulkerFn(t)

	logger := testlog.SetLogger(t)
	ack := &AckT{bulk: bulker}
	ack.invalidateAPIKeys(context.Background(), logger, toRetire, "")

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
				m.On("APIKeyInvalidate", mock.Anything, []string{"otlp-key"}).Return(nil).Once()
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
				remoteBulker.On("APIKeyInvalidate", mock.Anything, []string{"es-key"}).Return(nil).Once()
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
				remoteBulker.On("APIKeyInvalidate", mock.Anything, []string{"legacy-key"}).Return(nil).Once()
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
		deleteRetiredSecrets(context.Background(), testlog.SetLogger(t), bulker, items)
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

// TestHandlePolicyChangeGatesRetirementOnAckedRevision checks that the ack path gates on the
// acked revision rather than the agent doc's stored revision, which is only advanced afterwards.
// Records parked by a previous policy or predating the revision fields are retired on any ack.
func TestHandlePolicyChangeGatesRetirementOnAckedRevision(t *testing.T) {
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

	t.Run("ack for an intermediate revision keeps the key parked by a later revision", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		bulker.On("APIKeyInvalidate", mock.Anything, []string{"reassigned", "legacy"}).Return(nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret-legacy").Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", mock.Anything, mock.Anything).Return(nil).Once()
		ack := &AckT{bulk: bulker}

		err := ack.handlePolicyChange(context.Background(), testlog.SetLogger(t), newAgent(), "policy:"+policyID+":2")
		require.NoError(t, err)

		bulker.AssertExpectations(t)
		bulker.AssertNotCalled(t, "DeleteSecret", mock.Anything, "secret1")
	})

	t.Run("ack for the parking revision retires the key before the doc revision is advanced", func(t *testing.T) {
		bulker := ftesting.NewMockBulk()
		bulker.On("GetBulker", "default").Return(nil)
		invalidate := bulker.On("APIKeyInvalidate", mock.Anything, []string{"key1", "reassigned", "legacy"}).Return(nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret1").Return(nil).Once()
		bulker.On("DeleteSecret", mock.Anything, "secret-legacy").Return(nil).Once()
		bulker.On("Update", mock.Anything, dl.FleetAgents, "agent-id", mock.Anything, mock.Anything).Return(nil).Once().NotBefore(invalidate)
		ack := &AckT{bulk: bulker}

		err := ack.handlePolicyChange(context.Background(), testlog.SetLogger(t), newAgent(), "policy:"+policyID+":3")
		require.NoError(t, err)

		bulker.AssertExpectations(t)
	})
}
