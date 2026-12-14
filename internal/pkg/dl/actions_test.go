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

func TestFindActionQuerySource(t *testing.T) {
	query, err := QueryAction.RenderOne(FieldActionID, "action-1")
	require.NoError(t, err)

	var got struct {
		Source struct {
			Includes []string `json:"includes"`
		} `json:"_source"`
	}
	require.NoError(t, json.Unmarshal(query, &got))
	// The ack handler orders UNENROLL and REVERT_UNENROLL by the action's
	// created_at, so FindAction must return it.
	assert.Contains(t, got.Source.Includes, FieldTimestamp)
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
