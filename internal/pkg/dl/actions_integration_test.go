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
		want.SeqNo = action.SeqNo
		assert.Equal(t, want, action)
	})

	t.Run("an action stored later has a higher _seq_no", func(t *testing.T) {
		earlier, err := FindAction(ctx, bulker, "action-1", WithIndexName(index))
		require.NoError(t, err)
		err = ftesting.StoreActions(ctx, bulker, index, []model.Action{{
			Id:       "doc-later",
			ActionID: "action-later",
			Type:     "UPGRADE",
			Agents:   []string{"agent-1"},
		}})
		require.NoError(t, err)

		later, err := FindAction(ctx, bulker, "action-later", WithIndexName(index))
		require.NoError(t, err)
		assert.Greater(t, later.SeqNo, earlier.SeqNo, "expected FindAction to return the document _seq_no")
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
		want.SeqNo = action.SeqNo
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
