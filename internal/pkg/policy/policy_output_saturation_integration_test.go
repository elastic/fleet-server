// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v9"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
)

// refreshBulk re-adds bulk.WithRefresh() to Update calls to reproduce the behaviour
// from before output API key writes stopped forcing an Elasticsearch refresh.
type refreshBulk struct {
	bulk.Bulk
	forceRefresh bool
}

func (r refreshBulk) Update(ctx context.Context, index, id string, body []byte, opts ...bulk.Opt) error {
	if r.forceRefresh {
		opts = append(opts, bulk.WithRefresh())
	}
	return r.Bulk.Update(ctx, index, id, body, opts...)
}

type esWritePoolStats struct{ Active, Queue, Rejected int64 }

func fetchWritePoolStats(ctx context.Context, cli *elasticsearch.Client) (esWritePoolStats, error) {
	res, err := cli.Nodes.Stats(
		cli.Nodes.Stats.WithContext(ctx),
		cli.Nodes.Stats.WithMetric("thread_pool"),
		cli.Nodes.Stats.WithFilterPath("nodes.*.thread_pool.write"),
	)
	if err != nil {
		return esWritePoolStats{}, fmt.Errorf("fetch write thread pool stats: %w", err)
	}
	defer res.Body.Close()
	if res.IsError() {
		return esWritePoolStats{}, fmt.Errorf("fetch write thread pool stats status %d", res.StatusCode)
	}
	var decoded struct {
		Nodes map[string]struct {
			ThreadPool struct {
				Write struct {
					Active   int64 `json:"active"`
					Queue    int64 `json:"queue"`
					Rejected int64 `json:"rejected"`
				} `json:"write"`
			} `json:"thread_pool"`
		} `json:"nodes"`
	}
	if err = json.NewDecoder(res.Body).Decode(&decoded); err != nil {
		return esWritePoolStats{}, fmt.Errorf("decode write thread pool stats: %w", err)
	}
	var totals esWritePoolStats
	for _, n := range decoded.Nodes {
		totals.Active += n.ThreadPool.Write.Active
		totals.Queue += n.ThreadPool.Write.Queue
		totals.Rejected += n.ThreadPool.Write.Rejected
	}
	return totals, nil
}

type esIndexStats struct{ Refreshes, RefreshMs, Merges, MergeMs int64 }

func fetchIndexStats(tb testing.TB, ctx context.Context, cli *elasticsearch.Client, index string) esIndexStats {
	tb.Helper()
	res, err := cli.Indices.Stats(
		cli.Indices.Stats.WithContext(ctx),
		cli.Indices.Stats.WithIndex(index),
		cli.Indices.Stats.WithMetric("refresh", "merge"),
	)
	require.NoError(tb, err)
	defer res.Body.Close()
	require.False(tb, res.IsError(), "index stats: %s", res.String())
	var d struct {
		All struct {
			Primaries struct {
				Refresh struct {
					Total int64 `json:"total"`
					Ms    int64 `json:"total_time_in_millis"`
				} `json:"refresh"`
				Merges struct {
					Total int64 `json:"total"`
					Ms    int64 `json:"total_time_in_millis"`
				} `json:"merges"`
			} `json:"primaries"`
		} `json:"_all"`
	}
	require.NoError(tb, json.NewDecoder(res.Body).Decode(&d))
	p := d.All.Primaries
	return esIndexStats{p.Refresh.Total, p.Refresh.Ms, p.Merges.Total, p.Merges.Ms}
}

// seedAgentsWithOutput bulk-indexes n ~2 KiB agent documents, each carrying one output entry.
func seedAgentsWithOutput(tb testing.TB, ctx context.Context, cli *elasticsearch.Client, index, outputName string, n int) []string {
	tb.Helper()
	const seedBatchSize = 500
	padding := strings.Repeat("a", 1800)
	ids := make([]string, n)
	var buf bytes.Buffer
	flush := func() {
		if buf.Len() == 0 {
			return
		}
		res, err := cli.Bulk(bytes.NewReader(buf.Bytes()), cli.Bulk.WithContext(ctx), cli.Bulk.WithRefresh("true"))
		require.NoError(tb, err)
		defer func() {
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
		}()
		require.False(tb, res.IsError(), "seed bulk index: %s", res.String())
		buf.Reset()
	}
	for i := range n {
		id := fmt.Sprintf("sat-agent-%05d", i)
		ids[i] = id
		doc, err := json.Marshal(map[string]any{
			"active":            true,
			"access_api_key_id": "bench-key",
			"policy_id":         "policy-default",
			"outputs": map[string]any{
				outputName: map[string]any{"type": OutputTypeElasticsearch, "api_key_id": "bench-output-key"},
			},
			"local_metadata": map[string]any{"components": padding},
			"agent":          map[string]any{"id": id, "version": "8.19.0"},
		})
		require.NoError(tb, err)
		fmt.Fprintf(&buf, "{\"index\":{\"_index\":%q,\"_id\":%q}}\n", index, id)
		buf.Write(doc)
		buf.WriteByte('\n')
		if (i+1)%seedBatchSize == 0 {
			flush()
		}
	}
	flush()
	return ids
}

func percentileMS(d []time.Duration, p float64) float64 {
	if len(d) == 0 {
		return 0
	}
	s := slices.Clone(d)
	slices.Sort(s)
	return float64(s[int(float64(len(s)-1)*p)]) / float64(time.Millisecond)
}

// BenchmarkOutputAPIKeyWriteSaturation drives 64 independent concurrent bulkers, each flushing
// 16-update batches of painless-script updates (the write shape used by the output API key
// paths such as updateOutputAPIKeyRoles and persistNewOutputAPIKey) against a
// single-primary-shard .fleet-agents index holding 1,024 ~2 KiB agent documents. It reports
// Elasticsearch write thread-pool queueing, refresh/merge pressure and tail latency with and
// without a forced refresh.
//
// Run with:
//
//	go test -tags=integration -run '^$' -bench '^BenchmarkOutputAPIKeyWriteSaturation$' -benchtime=10s ./internal/pkg/policy/
func BenchmarkOutputAPIKeyWriteSaturation(b *testing.B) {
	const (
		numBulkers       = 64
		batchSize        = 16
		batchesPerBulker = 8
		numDocs          = numBulkers * batchSize
		updatesPerOp     = numBulkers * batchesPerBulker * batchSize
		outputName       = "bench-output"
	)

	for _, mode := range []struct {
		name         string
		forceRefresh bool
	}{
		{"with_refresh", true},
		{"without_refresh", false},
	} {
		b.Run(mode.name, func(b *testing.B) {
			ctx := b.Context()
			_, admin := ftesting.SetupCleanIndex(ctx, b, dl.FleetAgents)
			cli := admin.Client()
			ids := seedAgentsWithOutput(b, ctx, cli, dl.FleetAgents, outputName, numDocs)
			b.Cleanup(func() { ftesting.CleanIndex(context.WithoutCancel(ctx), b, admin, dl.FleetAgents) })

			// Construct the bulkers directly: ftesting.SetupBulk appends config defaults after
			// the supplied options, which would override the flush settings below.
			bulkers := make([]bulk.Bulk, numBulkers)
			for i := range bulkers {
				raw := bulk.NewBulker(ftesting.SetupES(ctx, b), nil,
					bulk.WithFlushThresholdCount(batchSize),
					bulk.WithFlushInterval(50*time.Millisecond),
					bulk.WithMaxPending(8),
					bulk.WithBlockQueueSize(batchSize*4),
				)
				go func() { _ = raw.Run(ctx) }()
				bulkers[i] = refreshBulk{Bulk: raw, forceRefresh: mode.forceRefresh}
			}

			beforeIdx := fetchIndexStats(b, ctx, cli, dl.FleetAgents)
			beforePool, err := fetchWritePoolStats(ctx, cli)
			require.NoError(b, err)

			sampleCtx, stopSampler := context.WithCancel(ctx)
			defer stopSampler()
			var (
				samplerWG                                 sync.WaitGroup
				peakActive, peakQueue, sumQueue, nSamples int64
			)
			samplerWG.Go(func() {
				t := time.NewTicker(25 * time.Millisecond)
				defer t.Stop()
				for {
					select {
					case <-sampleCtx.Done():
						return
					case <-t.C:
						p, perr := fetchWritePoolStats(sampleCtx, cli)
						if perr != nil {
							continue
						}
						peakActive = max(peakActive, p.Active)
						peakQueue = max(peakQueue, p.Queue)
						sumQueue += p.Queue
						nSamples++
					}
				}
			})

			var (
				ops       int64
				seq       atomic.Int64
				latencies []time.Duration
			)
			for b.Loop() {
				ops++
				workerErrs := make([]error, numBulkers)
				workerLats := make([][]time.Duration, numBulkers)
				var wg sync.WaitGroup
				for i := range numBulkers {
					wg.Go(func() {
						agentIDs := ids[i*batchSize : (i+1)*batchSize]
						for range batchesPerBulker {
							start := time.Now()
							errs := make([]error, batchSize)
							var bwg sync.WaitGroup
							for j, id := range agentIDs {
								bwg.Go(func() {
									// Overwrite a fixed-size field with a value that changes on every call so each
									// update modifies the document without growing it, keeping the workload
									// comparable across iterations and modes.
									body, rerr := renderUpdatePainlessScript(outputName, map[string]any{
										dl.FieldPolicyOutputPermissionsHash: fmt.Sprintf("bench-hash-%010d", seq.Add(1)),
									})
									if rerr != nil {
										errs[j] = rerr
										return
									}
									errs[j] = bulkers[i].Update(ctx, dl.FleetAgents, id, body, bulk.WithRetryOnConflict(3))
								})
							}
							bwg.Wait()
							workerLats[i] = append(workerLats[i], time.Since(start))
							for _, e := range errs {
								if e != nil {
									workerErrs[i] = e
									return
								}
							}
						}
					})
				}
				wg.Wait()
				for _, e := range workerErrs {
					require.NoError(b, e)
				}
				for i := range numBulkers {
					latencies = append(latencies, workerLats[i]...)
				}
			}

			stopSampler()
			samplerWG.Wait()
			afterIdx := fetchIndexStats(b, ctx, cli, dl.FleetAgents)
			afterPool, err := fetchWritePoolStats(ctx, cli)
			require.NoError(b, err)
			if ops == 0 {
				return
			}

			elapsed := b.Elapsed().Seconds()
			var avgQueue float64
			if nSamples > 0 {
				avgQueue = float64(sumQueue) / float64(nSamples)
			}
			b.ReportMetric(float64(ops*updatesPerOp)/elapsed, "updates/s")
			b.ReportMetric(percentileMS(latencies, 0.50), "batch-p50-ms")
			b.ReportMetric(percentileMS(latencies, 0.99), "batch-p99-ms")
			b.ReportMetric(float64(peakActive), "peak-write-active")
			b.ReportMetric(float64(peakQueue), "peak-write-queue")
			b.ReportMetric(avgQueue, "avg-write-queue")
			b.ReportMetric(float64(afterPool.Rejected-beforePool.Rejected), "write-rejected")
			b.ReportMetric(float64(afterIdx.Refreshes-beforeIdx.Refreshes)/elapsed, "es-refreshes/s")
			b.ReportMetric(float64(afterIdx.RefreshMs-beforeIdx.RefreshMs)/elapsed, "es-refresh-ms/s")
			b.ReportMetric(float64(afterIdx.Merges-beforeIdx.Merges)/elapsed, "es-merges/s")
			b.ReportMetric(float64(afterIdx.MergeMs-beforeIdx.MergeMs)/elapsed, "es-merge-ms/s")
		})
	}
}
