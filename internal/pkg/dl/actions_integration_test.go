// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package dl

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/gcheckpt"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"
)

func TestSearchActionsQuery(t *testing.T) {
	ctx := t.Context()
	ctx = testlog.SetLogger(t).WithContext(ctx)

	now := time.Now().UTC()

	index, bulker, actions := ftesting.SetupActions(ctx, t, 1, 11)

	checkpoint, err := gcheckpt.Query(ctx, bulker.Client(), index)
	if err != nil {
		t.Fatal(err)
	}

	maxSeqNo := checkpoint.Value()
	minSeqNo := maxSeqNo - int64(len(actions))

	t.Run("all agents actions", func(t *testing.T) {

		query, err := QueryAllAgentActions.Render(map[string]any{
			FieldSeqNo:      minSeqNo,
			FieldMaxSeqNo:   maxSeqNo,
			FieldExpiration: now,
		})
		require.NoError(t, err)
		res, err := findActionsHits(ctx, bulker, index, query, nil)
		require.NoError(t, err)
		foundActions, err := hitsToActions(res.Hits)
		if err != nil {
			t.Fatal(err)
		}

		diff := cmp.Diff(len(actions), len(foundActions))
		if diff != "" {
			t.Fatal(diff)
		}
	})

}

func TestFindActionIntegration(t *testing.T) {
	ctx := testlog.SetLogger(t).WithContext(t.Context())
	index, bulker := ftesting.SetupCleanIndex(ctx, t, FleetActions)

	payload := json.RawMessage(`{"version":"9.0.0"}`)
	signed := &model.Signed{
		Data:      "c2lnbmVk",
		Signature: "c2ln",
	}

	err := ftesting.StoreActions(ctx, bulker, index, []model.Action{
		{
			Id:          "doc-1",
			ActionID:    "action-1",
			Type:        "UPGRADE",
			Namespaces:  []string{"default"},
			Traceparent: "00-trace-span-01",
			Agents:      []string{"agent-1"},
			Data:        payload,
			Signed:      signed,
		},
		{
			Id:          "doc-split-1",
			ActionID:    "split-action",
			Type:        "UPGRADE",
			Namespaces:  []string{"default"},
			Traceparent: "00-trace-span-02",
			Agents:      []string{"agent-1"},
			Data:        payload,
			Signed:      signed,
		},
		{
			Id:          "doc-split-2",
			ActionID:    "split-action",
			Type:        "UPGRADE",
			Namespaces:  []string{"default"},
			Traceparent: "00-trace-span-02",
			Agents:      []string{"agent-2"},
			Data:        payload,
			Signed:      signed,
		},
	})
	require.NoError(t, err)

	t.Run("a matching action is returned", func(t *testing.T) {
		action, err := FindAction(ctx, bulker, "action-1", WithIndexName(index))
		require.NoError(t, err)

		want := model.Action{
			Id:          "doc-1",
			ActionID:    "action-1",
			Type:        "UPGRADE",
			Namespaces:  []string{"default"},
			Traceparent: "00-trace-span-01",
		}
		assert.Equal(t, want, action)
	})

	t.Run("a split action returns one hit", func(t *testing.T) {
		query, err := QueryAction.RenderOne(FieldActionID, "split-action")
		require.NoError(t, err)

		res, err := findActionsHits(ctx, bulker, index, query, nil)
		require.NoError(t, err)
		require.Len(t, res.Hits, 1)

		action, err := FindAction(ctx, bulker, "split-action", WithIndexName(index))
		require.NoError(t, err)

		assert.Contains(t, []string{"doc-split-1", "doc-split-2"}, action.Id)

		want := model.Action{
			Id:          action.Id,
			ActionID:    "split-action",
			Type:        "UPGRADE",
			Namespaces:  []string{"default"},
			Traceparent: "00-trace-span-02",
		}
		assert.Equal(t, want, action)
	})

	t.Run("a missing action is not found", func(t *testing.T) {
		action, err := FindAction(ctx, bulker, "missing-action", WithIndexName(index))
		require.ErrorIs(t, err, ErrNotFound)
		assert.Empty(t, action)
	})

	t.Run("an action is not found in a missing index", func(t *testing.T) {
		missingIndex := index + "-missing"
		action, err := FindAction(ctx, bulker, "action-1", WithIndexName(missingIndex))
		require.ErrorIs(t, err, ErrNotFound)
		assert.Empty(t, action)
	})
}

func TestFindActionSeqNoForAgentIntegration(t *testing.T) {
	ctx := testlog.SetLogger(t).WithContext(t.Context())
	index, bulker := ftesting.SetupCleanIndex(ctx, t, FleetActions)

	// A bulk action split into batches: each document addresses different agents
	// and gets its own _seq_no, in the order the documents are written. agent-3 is
	// listed in two batches.
	batches := []model.Action{
		{Id: "doc-batch-1", ActionID: "bulk-action", Type: "UNENROLL", Agents: []string{"agent-1", "agent-3"}},
		{Id: "doc-batch-2", ActionID: "bulk-action", Type: "UNENROLL", Agents: []string{"agent-2", "agent-3"}},
	}
	seqNos := make(map[string]int64, len(batches))
	for _, batch := range batches {
		require.NoError(t, ftesting.StoreActions(ctx, bulker, index, []model.Action{batch}))
		hits, err := findActionsHits(ctx, bulker, index, []byte(`{"seq_no_primary_term":true,"query":{"ids":{"values":["`+batch.Id+`"]}}}`), nil)
		require.NoError(t, err)
		require.Len(t, hits.Hits, 1)
		seqNos[batch.Id] = hits.Hits[0].SeqNo
	}
	require.Greater(t, seqNos["doc-batch-2"], seqNos["doc-batch-1"], "expected the later batch to get a higher _seq_no")

	tests := []struct {
		name      string
		agentID   string
		wantSeqNo int64
		wantErr   error
	}{
		{name: "the agent in the first batch gets its _seq_no", agentID: "agent-1", wantSeqNo: seqNos["doc-batch-1"]},
		{name: "the agent in the second batch gets its _seq_no", agentID: "agent-2", wantSeqNo: seqNos["doc-batch-2"]},
		{name: "an agent in both batches gets the lowest _seq_no", agentID: "agent-3", wantSeqNo: seqNos["doc-batch-1"]},
		{name: "an agent in no batch is not found", agentID: "agent-4", wantErr: ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seqNo, err := FindActionSeqNoForAgent(ctx, bulker, "bulk-action", tt.agentID, WithIndexName(index))
			if tt.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantSeqNo, seqNo)
		})
	}
}
