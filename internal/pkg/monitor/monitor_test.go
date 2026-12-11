// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package monitor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/elastic/elastic-transport-go/v8/elastictransport"
	"github.com/elastic/go-elasticsearch/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/sqn"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newESClient(t *testing.T, transport http.RoundTripper) *elasticsearch.Client {
	t.Helper()
	cli, err := elasticsearch.New(
		elasticsearch.WithAddresses("http://localhost:9200"),
		elasticsearch.WithTransportOptions(elastictransport.WithTransport(transport)),
	)
	require.NoError(t, err)
	return cli
}

const shardRestoringBody = `{"error":{"type":"shard_restoring_exception","reason":"shard is being restored"}}`
const indexNotFoundBody = `{"error":{"type":"index_not_found_exception","reason":"no such index"}}`
const checkpointBody = `{"global_checkpoints":[0]}`

// TestSimpleMonitor_ShardRestoringInInitLoop verifies that when the ES global
// checkpoint API returns shard_restoring_exception during initialisation, the
// monitor does not surface ErrShardRestoring to the caller; instead it enters
// the retry-sleep path, which is immediately unblocked by context cancellation.
func TestSimpleMonitor_ShardRestoringInInitLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx = testlog.SetLogger(t).WithContext(ctx)

	var callCount int
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		callCount++
		h := make(http.Header)
		h.Set("X-Elastic-Product", "Elasticsearch")
		// Simulate shard_restoring_exception then cancel ctx so the retry
		// sleep unblocks immediately instead of waiting retryDelay.
		cancel()
		return &http.Response{
			StatusCode: http.StatusConflict,
			Body:       io.NopCloser(strings.NewReader(shardRestoringBody)),
			Header:     h,
		}, nil
	})

	esCli := newESClient(t, transport)
	mon, err := NewSimple("test-index", esCli, esCli, WithReadyChan(make(chan error, 1)))
	require.NoError(t, err)

	// Run converts context.Canceled to nil; ErrShardRestoring must not leak.
	require.NoError(t, mon.Run(ctx))
	require.Equal(t, 1, callCount, "expected exactly one ES call before context was cancelled")
}

// TestSimpleMonitor_ShardRestoringInPollLoop verifies that when the poll loop
// receives shard_restoring_exception the monitor retries instead of exiting.
// The first ES call succeeds (init), the second returns shard_restoring and
// cancels the context so the retry sleep unblocks immediately.
func TestSimpleMonitor_ShardRestoringInPollLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx = testlog.SetLogger(t).WithContext(ctx)

	var callCount int
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		callCount++
		h := make(http.Header)
		h.Set("X-Elastic-Product", "Elasticsearch")

		if callCount == 1 {
			// Init call: return a valid checkpoint so the monitor advances to
			// the poll loop and signals ready.
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(checkpointBody)),
				Header:     h,
			}, nil
		}

		// Poll call: return shard_restoring_exception then cancel ctx so the
		// retry sleep unblocks immediately.
		cancel()
		return &http.Response{
			StatusCode: http.StatusConflict,
			Body:       io.NopCloser(strings.NewReader(shardRestoringBody)),
			Header:     h,
		}, nil
	})

	esCli := newESClient(t, transport)
	readyCh := make(chan error, 1)
	mon, err := NewSimple("test-index", esCli, esCli, WithReadyChan(readyCh))
	require.NoError(t, err)

	// Run converts context.Canceled to nil; ErrShardRestoring must not leak.
	require.NoError(t, mon.Run(ctx))
	require.GreaterOrEqual(t, callCount, 2, "expected at least one init call and one poll call")

	// The ready signal must have been sent after the successful init.
	select {
	case readyErr := <-readyCh:
		require.NoError(t, readyErr)
	default:
		t.Fatal("monitor did not send on readyCh after successful init")
	}
}

// TestSimpleMonitor_CheckpointNotAdvancedOnSearchIndexNotFound verifies that when the
// global checkpoint advances but the follow-up fleet search fails, the monitor does not
// advance its checkpoint past documents it never fetched. Both index_not_found and
// shard unavailability (shard_restoring) surface as search errors and must be handled alike.
func TestSimpleMonitor_CheckpointNotAdvancedOnSearchIndexNotFound(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{name: "index_not_found", status: http.StatusNotFound, body: indexNotFoundBody},
		{name: "shard_restoring", status: http.StatusConflict, body: shardRestoringBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx = testlog.SetLogger(t).WithContext(ctx)

			var waitCalls int
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				h := make(http.Header)
				h.Set("X-Elastic-Product", "Elasticsearch")

				resp := func(status int, body string) (*http.Response, error) {
					return &http.Response{
						StatusCode: status,
						Body:       io.NopCloser(strings.NewReader(body)),
						Header:     h,
					}, nil
				}

				switch {
				case strings.Contains(req.URL.Path, "_fleet_search"):
					// The search for the advanced checkpoint fails. Cancel ctx so the
					// retry backoff unblocks immediately instead of waiting retryDelay.
					cancel()
					return resp(tc.status, tc.body)
				case waitCalls == 0:
					// Init checkpoint.
					waitCalls++
					return resp(http.StatusOK, checkpointBody)
				case waitCalls == 1:
					// Wait-advance returns a new checkpoint (seq_no 1).
					waitCalls++
					return resp(http.StatusOK, `{"global_checkpoints":[1]}`)
				default:
					// Unexpected extra call: stop the monitor.
					cancel()
					return resp(http.StatusConflict, shardRestoringBody)
				}
			})

			esCli := newESClient(t, transport)
			mon, err := NewSimple("test-index", esCli, esCli, WithReadyChan(make(chan error, 1)))
			require.NoError(t, err)

			require.NoError(t, mon.Run(ctx))
			assert.Equal(t, sqn.SeqNo{0}, mon.GetCheckpoint())
		})
	}
}

func TestSimpleMonitor_NotifyGivesHitsWithCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &simpleMonitorT{checkpoint: sqn.SeqNo{10}, outCh: make(chan []es.HitT)}
		hits := []es.HitT{{SeqNo: 11}, {SeqNo: 12}, {SeqNo: 13}}

		go m.notify(t.Context(), hits)
		synctest.Wait()

		checkpoint := m.GetCheckpoint()
		assert.Equal(t, sqn.SeqNo{13}, checkpoint)

		got := <-m.Output()
		assert.Equal(t, hits, got)
	})
}
