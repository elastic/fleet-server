// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package dl

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
)

type fakeActionSearchBulk struct {
	bulk.Bulk
	hits map[string][]es.HitT
	errs map[string]error
}

func (b *fakeActionSearchBulk) Search(_ context.Context, _ string, query []byte, _ ...bulk.Opt) (*es.ResultT, error) {
	var got struct {
		Query struct {
			Bool struct {
				Filter []struct {
					Term struct {
						ActionID string `json:"action_id"`
					} `json:"term"`
				} `json:"filter"`
			} `json:"bool"`
		} `json:"query"`
	}
	if err := json.Unmarshal(query, &got); err != nil {
		return nil, err
	}
	var actionID string
	for _, filter := range got.Query.Bool.Filter {
		if filter.Term.ActionID != "" {
			actionID = filter.Term.ActionID
		}
	}
	if err, ok := b.errs[actionID]; ok {
		return nil, err
	}
	res := &es.ResultT{Hits: b.hits[actionID]}
	return res, nil
}

func TestFindActionSeqNoForAgentQuery(t *testing.T) {
	query, err := QueryActionSeqNoForAgent.Render(map[string]any{
		FieldActionID: "action-1",
		FieldAgents:   []string{"agent-1"},
	})
	require.NoError(t, err)

	var got struct {
		SeqNoPrimaryTerm bool `json:"seq_no_primary_term"`
		Size             int  `json:"size"`
		Query            struct {
			Bool struct {
				Filter []struct {
					Term struct {
						ActionID string `json:"action_id"`
					} `json:"term"`
					Terms struct {
						Agents []string `json:"agents"`
					} `json:"terms"`
				} `json:"filter"`
			} `json:"bool"`
		} `json:"query"`
		Sort []string `json:"sort"`
	}
	require.NoError(t, json.Unmarshal(query, &got))
	assert.True(t, got.SeqNoPrimaryTerm)
	assert.Equal(t, 1, got.Size)
	require.Len(t, got.Query.Bool.Filter, 2)
	assert.Equal(t, "action-1", got.Query.Bool.Filter[0].Term.ActionID)
	assert.Equal(t, []string{"agent-1"}, got.Query.Bool.Filter[1].Terms.Agents)
	// The lowest _seq_no is returned when several documents address the agent
	// (ascending order is rendered as the bare field name).
	assert.Equal(t, []string{FieldSeqNo}, got.Sort)
}

func TestFindActionSeqNoForAgent(t *testing.T) {
	bulker := &fakeActionSearchBulk{
		hits: map[string][]es.HitT{
			"action-1": {{ID: "doc-2", SeqNo: 42, Source: []byte(`{"action_id":"action-1"}`)}},
		},
		errs: map[string]error{
			"missing-index-action": es.ErrIndexNotFound,
			"timed-out-action":     es.ErrTimeout,
		},
	}

	tests := []struct {
		name      string
		actionID  string
		wantSeqNo int64
		wantErr   error
	}{
		{name: "the _seq_no of the agent's document is returned", actionID: "action-1", wantSeqNo: 42},
		{name: "no document addressed to the agent is not found", actionID: "missing-action", wantErr: ErrNotFound},
		{name: "a missing index is not found", actionID: "missing-index-action", wantErr: ErrNotFound},
		{name: "a search error is returned", actionID: "timed-out-action", wantErr: es.ErrTimeout},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seqNo, err := FindActionSeqNoForAgent(t.Context(), bulker, tt.actionID, "agent-1")
			if tt.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantSeqNo, seqNo)
		})
	}
}

func TestFindAction(t *testing.T) {
	bulker := &fakeActionSearchBulk{
		hits: map[string][]es.HitT{
			"action-1": {
				{
					ID:     "doc-1",
					Source: []byte(`{"action_id":"action-1","type":"UPGRADE","namespaces":["default"],"traceparent":"00-trace-span-01"}`),
				},
			},
		},
		errs: map[string]error{
			"missing-index-action": es.ErrIndexNotFound,
			"timed-out-action":     es.ErrTimeout,
		},
	}

	tests := []struct {
		name       string
		actionID   string
		wantAction model.Action
		wantErr    error
	}{
		{
			name:     "a matching action is returned",
			actionID: "action-1",
			wantAction: model.Action{
				ESDocument:  model.ESDocument{Id: "doc-1"},
				ActionID:    "action-1",
				Type:        "UPGRADE",
				Namespaces:  []string{"default"},
				Traceparent: "00-trace-span-01",
			},
		},
		{
			name:     "a missing action is not found",
			actionID: "missing-action",
			wantErr:  ErrNotFound,
		},
		{
			name:     "an action is not found in a missing index",
			actionID: "missing-index-action",
			wantErr:  ErrNotFound,
		},
		{
			name:     "a search error is returned",
			actionID: "timed-out-action",
			wantErr:  es.ErrTimeout,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			action, err := FindAction(t.Context(), bulker, tt.actionID)
			if tt.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantAction, action)
		})
	}
}
