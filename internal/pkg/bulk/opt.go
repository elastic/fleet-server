// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package bulk

import (
	"strconv"
	"time"

	"github.com/rs/zerolog"
	"go.elastic.co/apm/v2"

	"github.com/elastic/fleet-server/v7/internal/pkg/build"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
)

//-----
// Transaction options

type optionsT struct {
	Refresh            bool
	RetryOnConflict    string
	Indices            []string
	WaitForCheckpoints []int64
	IgnoreUnavailable  bool
	spanLink           apm.SpanLink
	hasSpanLink        bool
	DedupeKey          string
	RefreshIndex       string
	FlushAfter         int
}

type Opt func(*optionsT)

// WithRefresh sets refresh=true on the Elasticsearch request so writes become
// immediately visible to search.
//
// Use this option only for writes that require immediate search visibility.
// Forced refreshes create a Lucene segment on each flush, trigger segment merges
// and can saturate the system_write thread pool under concurrent load.
func WithRefresh() Opt {
	return func(opt *optionsT) {
		opt.Refresh = true
	}
}

// WithIgnoreUnavailble sets ignore_unavailable=true on search requests so
// Elasticsearch ignores missing or closed indices instead of returning an error.
func WithIgnoreUnavailble() Opt {
	return func(opt *optionsT) {
		opt.IgnoreUnavailable = true
	}
}

// WithRetryOnConflict sets retry_on_conflict on bulk update operations so
// Elasticsearch retries up to n times on a document version conflict.
func WithRetryOnConflict(n int) Opt {
	return func(opt *optionsT) {
		opt.RetryOnConflict = strconv.Itoa(n)
	}
}

// WithIndex sets the index when searching
func WithIndex(idx string) Opt {
	return func(opt *optionsT) {
		opt.Indices = append(opt.Indices, idx)
	}
}

// WithWaitForCheckpoints will set the checkpoints parameters
// Applicable to _fleet_msearch, wait_for_checkpoints parameters
func WithWaitForCheckpoints(checkpoints []int64) Opt {
	return func(opt *optionsT) {
		opt.WaitForCheckpoints = checkpoints
	}
}

// WithDedupeKey routes a search through kQueueEnrollSearch, which refreshes
// refreshIndex before executing the msearch and de-dupes concurrent requests
// with the same key, returning ErrEnrollDuplicate to all but the first.
func WithDedupeKey(key, refreshIndex string) Opt {
	return func(opt *optionsT) {
		opt.DedupeKey = key
		opt.RefreshIndex = refreshIndex
	}
}

// WithFlushAfter flushes the queues as soon as n operations with this option are queued, instead
// of at the end of the flush interval.
func WithFlushAfter(n int) Opt {
	return func(opt *optionsT) {
		opt.FlushAfter = n
	}
}

//-----
// Bulk API options

type bulkOptT struct {
	flushInterval            time.Duration
	flushThresholdCnt        int
	flushThresholdSz         int
	maxPending               int
	blockQueueSz             int
	apikeyMaxParallel        int
	apikeyMaxReqSize         int
	maxPendingBulkDispatches int64
	maxConcurrentSecretReads int
	policyTokens             []config.PolicyToken
	bi                       build.Info
	enrollFlushInterval      time.Duration
	enrollFlushThresholdCnt  int
}

type BulkOpt func(*bulkOptT)

// WithFlushInterval sets the interval on which any pending transactions will be flushed to bulker
func WithFlushInterval(d time.Duration) BulkOpt {
	return func(opt *bulkOptT) {
		opt.flushInterval = d
	}
}

// WithFlushThresholdCount sets count of pending transactions that will force flush before interval
func WithFlushThresholdCount(cnt int) BulkOpt {
	return func(opt *bulkOptT) {
		opt.flushThresholdCnt = cnt
	}
}

// WithFlushThresholdSize sets the cummulative size in bytes of pending transactions that will force flush before interval
func WithFlushThresholdSize(sz int) BulkOpt {
	return func(opt *bulkOptT) {
		opt.flushThresholdSz = sz
	}
}

// WithMaxPending sets the number of elastic transactions pending response
func WithMaxPending(max int) BulkOpt {
	return func(opt *bulkOptT) {
		opt.maxPending = max
	}
}

// WithBlockQueueSize sets the size of the internal block queue (ie. channel)
func WithBlockQueueSize(sz int) BulkOpt {
	return func(opt *bulkOptT) {
		opt.blockQueueSz = sz
	}
}

// WithMaxPendingBulkDispatches sets the upper bound on concurrent bulk dispatch goroutines.
// When the limit is reached, new bulk dispatches are rejected immediately. 0 means no limit.
func WithMaxPendingBulkDispatches(max int64) BulkOpt {
	return func(opt *bulkOptT) {
		opt.maxPendingBulkDispatches = max
	}
}

// WithMaxConcurrentSecretReads sets the upper bound on concurrent ReadSecrets calls.
// When the limit is reached, ReadSecrets blocks until a slot is available. 0 means no limit.
func WithMaxConcurrentSecretReads(max int) BulkOpt {
	return func(opt *bulkOptT) {
		opt.maxConcurrentSecretReads = max
	}
}

// WithAPIKeyMaxParallel sets the number of api key operations outstanding
func WithAPIKeyMaxParallel(max int) BulkOpt {
	return func(opt *bulkOptT) {
		opt.apikeyMaxParallel = max
	}
}

// WithAPIKeyMaxRequestSize sets the maximum size of the request body. Default 100MB
func WithAPIKeyMaxRequestSize(maxBytes int) BulkOpt {
	return func(opt *bulkOptT) {
		if opt.apikeyMaxReqSize > 0 {
			opt.apikeyMaxReqSize = maxBytes
		}
	}
}

// WithStaticPolicyTokens sets the static policy tokens. Default is empty
func WithPolicyTokens(tokens []config.PolicyToken) BulkOpt {
	return func(opt *bulkOptT) {
		opt.policyTokens = tokens
	}
}

func WithBi(bi build.Info) BulkOpt {
	return func(opt *bulkOptT) {
		opt.bi = bi
	}
}

// WithEnrollFlushInterval sets the flush interval for the kQueueEnrollSearch queue.
func WithEnrollFlushInterval(d time.Duration) BulkOpt {
	return func(opt *bulkOptT) { opt.enrollFlushInterval = d }
}

// WithEnrollFlushThresholdCount sets the item count that triggers an early flush
// of the kQueueEnrollSearch queue.
func WithEnrollFlushThresholdCount(cnt int) BulkOpt {
	return func(opt *bulkOptT) { opt.enrollFlushThresholdCnt = cnt }
}

func parseBulkOpts(opts ...BulkOpt) bulkOptT {
	bopt := bulkOptT{
		flushInterval:            defaultFlushInterval,
		flushThresholdCnt:        defaultFlushThresholdCnt,
		flushThresholdSz:         defaultFlushThresholdSz,
		maxPending:               defaultMaxPending,
		apikeyMaxParallel:        defaultAPIKeyMaxParallel,
		blockQueueSz:             defaultBlockQueueSz,
		apikeyMaxReqSize:         defaultApikeyMaxReqSize,
		maxPendingBulkDispatches: defaultMaxPendingBulkDispatches,
		maxConcurrentSecretReads: defaultMaxConcurrentSecretReads,
		policyTokens:             []config.PolicyToken{}, // default is empty
		enrollFlushInterval:      time.Second,
		enrollFlushThresholdCnt:  50,
	}

	for _, f := range opts {
		f(&bopt)
	}

	// These two bound semaphores, and semaphore.NewWeighted panics on a negative
	// size. A negative concurrency limit is meaningless, so treat it as unset
	// rather than letting a bad config value crash the server on startup.
	if bopt.maxPending < 0 {
		bopt.maxPending = defaultMaxPending
	}
	if bopt.apikeyMaxParallel < 0 {
		bopt.apikeyMaxParallel = defaultAPIKeyMaxParallel
	}

	return bopt
}

func (o *bulkOptT) MarshalZerologObject(e *zerolog.Event) {
	e.Dur("flushInterval", o.flushInterval)
	e.Int("flushThresholdCnt", o.flushThresholdCnt)
	e.Int("flushThresholdSz", o.flushThresholdSz)
	e.Int("maxPending", o.maxPending)
	e.Int("blockQueueSz", o.blockQueueSz)
	e.Int("apikeyMaxParallel", o.apikeyMaxParallel)
	e.Int("apikeyMaxReqSize", o.apikeyMaxReqSize)
	e.Int64("maxPendingBulkDispatches", o.maxPendingBulkDispatches)
	e.Int("maxConcurrentSecretReads", o.maxConcurrentSecretReads)
	e.Dur("enrollFlushInterval", o.enrollFlushInterval)
	e.Int("enrollFlushThresholdCnt", o.enrollFlushThresholdCnt)
}

// BulkOptsFromCfg transforms config to a slize of BulkOpt
// used to bridge to configuration subsystem
func BulkOptsFromCfg(cfg *config.Config) []BulkOpt {
	bulkCfg := cfg.Inputs[0].Server.Bulk

	// Attempt to slice the max number of connections to leave room for the bulk flush queues
	maxKeyParallel := cfg.Output.Elasticsearch.MaxConnPerHost
	if cfg.Output.Elasticsearch.MaxConnPerHost > bulkCfg.FlushMaxPending {
		maxKeyParallel = cfg.Output.Elasticsearch.MaxConnPerHost - bulkCfg.FlushMaxPending
	}
	policyTokens := []config.PolicyToken{}
	if cfg.Inputs[0].Server.StaticPolicyTokens.Enabled {
		policyTokens = cfg.Inputs[0].Server.StaticPolicyTokens.PolicyTokens
	}
	return []BulkOpt{
		WithFlushInterval(bulkCfg.FlushInterval),
		WithFlushThresholdCount(bulkCfg.FlushThresholdCount),
		WithFlushThresholdSize(bulkCfg.FlushThresholdSize),
		WithMaxPending(bulkCfg.FlushMaxPending),
		WithAPIKeyMaxParallel(maxKeyParallel),
		WithAPIKeyMaxRequestSize(cfg.Output.Elasticsearch.MaxContentLength),
		WithMaxPendingBulkDispatches(bulkCfg.MaxPendingBulkDispatches),
		WithPolicyTokens(policyTokens),
		WithEnrollFlushInterval(bulkCfg.EnrollBulker.FlushInterval),
		WithEnrollFlushThresholdCount(bulkCfg.EnrollBulker.FlushThresholdCount),
	}
}
