// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package bulk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/elastic/fleet-server/v7/internal/pkg/apikey"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TODO:
// WithREfresh() options
// Delete not found?

const (
	testIndex   = "testidx"
	testStatus  = "200 OK"
	testProto   = "HTTP/1.1"
	testKWField = "kwval"
	testKWValue = "funkycoldmedina"
)

type mockBulkTransport struct {
}

func (m *mockBulkTransport) Perform(req *http.Request) (*http.Response, error) {

	type mockFrameT struct {
		Index  json.RawMessage `json:"index,omitempty"`
		Delete json.RawMessage `json:"delete,omitempty"`
		Create json.RawMessage `json:"create,omitempty"`
		Update json.RawMessage `json:"update,omitempty"`
	}

	type mockEmptyT struct {
	}

	mockResponse := []byte(`{"index":{"_index":"test","_type":"_doc","_id":"1","_version":1,"result":"created","_shards":{"total":2,"successful":1,"failed":0},"status":201,"_seq_no":0,"_primary_term":1}},`)

	var body bytes.Buffer

	// Write framing
	body.WriteString(`{"items": [`)

	cnt := 0

	skip := false
	decoder := json.NewDecoder(req.Body)
	for decoder.More() {
		if skip {
			skip = false
			var e mockEmptyT
			if err := decoder.Decode(&e); err != nil {
				return nil, err
			}
		} else {
			var frame mockFrameT
			if err := decoder.Decode(&frame); err != nil {
				return nil, err
			}

			// Which op
			switch {
			case frame.Index != nil:
				skip = true
			case frame.Delete != nil:
			case frame.Create != nil:
				skip = true
			case frame.Update != nil:
				skip = true
			default:
				return nil, errors.New("Unknown op")
			}

			// write mocked response
			_, err := body.Write(mockResponse)

			if err != nil {
				return nil, err
			}

			cnt += 1
		}
	}

	if cnt > 0 {
		body.Truncate(body.Len() - 1)
	}

	// Write trailer
	body.WriteString(`], "took": 1, "errors": false}`)

	resp := &http.Response{
		Request:    req,
		StatusCode: 200,
		Status:     testStatus,
		Proto:      testProto,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Body:       io.NopCloser(&body),
	}

	return resp, nil
}

// API should exit quickly if cancelled.
// Note: In the real world, the transaction may already be in flight,
// cancelling a call does not mean the transaction did not occur.
func TestCancelCtx(t *testing.T) {
	// create a bulker, but don't bother running it
	bulker := NewBulker(nil, nil)

	tests := []struct {
		name string
		test func(t *testing.T, ctx context.Context)
	}{
		{
			"create",
			func(t *testing.T, ctx context.Context) {
				id, err := bulker.Create(ctx, testIndex, "", []byte(`{"hey":"now"}`))

				if id != "" {
					t.Error("Expected empty id on context cancel:", id)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"read",
			func(t *testing.T, ctx context.Context) {
				data, err := bulker.Read(ctx, testIndex, "11")

				if data != nil {
					t.Error("Expected empty data on context cancel:", data)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"update",
			func(t *testing.T, ctx context.Context) {
				err := bulker.Update(ctx, testIndex, "11", []byte(`{"now":"hey"}`))

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"delete",
			func(t *testing.T, ctx context.Context) {
				err := bulker.Delete(ctx, testIndex, "11")

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"index",
			func(t *testing.T, ctx context.Context) {
				id, err := bulker.Index(ctx, testIndex, "", []byte(`{"hey":"now"}`))

				if id != "" {
					t.Error("Expected empty id on context cancel:", id)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"search",
			func(t *testing.T, ctx context.Context) {
				res, err := bulker.Search(ctx, testIndex, []byte(`{"hey":"now"}`))

				if res != nil {
					t.Error("Expected empty result on context cancel:", res)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"msearch",
			func(t *testing.T, ctx context.Context) {
				res, err := bulker.MSearch(ctx, []MultiOp{{Index: testIndex, Body: []byte(`{"hey":"now"}`)}})

				if res != nil {
					t.Error("Expected empty result on context cancel:", res)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"mcreate",
			func(t *testing.T, ctx context.Context) {
				res, err := bulker.MCreate(ctx, []MultiOp{{Index: testIndex, Body: []byte(`{"hey":"now"}`)}})

				if res != nil {
					t.Error("Expected empty result on context cancel:", res)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"mindex",
			func(t *testing.T, ctx context.Context) {
				res, err := bulker.MIndex(ctx, []MultiOp{{Index: testIndex, Body: []byte(`{"hey":"now"}`)}})

				if res != nil {
					t.Error("Expected empty result on context cancel:", res)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"mupdate",
			func(t *testing.T, ctx context.Context) {
				res, err := bulker.MUpdate(ctx, []MultiOp{{Index: testIndex, ID: "umm", Body: []byte(`{"hey":"now"}`)}})

				if res != nil {
					t.Error("Expected empty result on context cancel:", res)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
		{
			"mdelete",
			func(t *testing.T, ctx context.Context) {
				res, err := bulker.MDelete(ctx, []MultiOp{{Index: testIndex, ID: "myid"}})

				if res != nil {
					t.Error("Expected empty result on context cancel:", res)
				}

				if !errors.Is(err, context.Canceled) {
					t.Error("Expected context cancel err: ", err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancelF := context.WithCancel(context.Background())

			cancelF()
			var wg sync.WaitGroup
			wg.Go(func() {

				test.test(t, ctx)
			})

			wg.Wait()
		})
	}
}

// verify that child bulker stops when bulker ctx cancelled
func TestCancelCtxChildBulker(t *testing.T) {
	bulker := NewBulker(nil, nil)

	ctx, cancelF := context.WithCancel(context.Background())

	outputMap := make(map[string]map[string]any)
	outputMap["remote"] = map[string]any{
		"type":          "remote_elasticsearch",
		"hosts":         []any{"https://remote-es:443"},
		"service_token": "token1",
	}

	cancelF()
	childBulker, _, err := bulker.CreateAndGetBulker(ctx, zerolog.Nop(), "remote", outputMap)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {

		_, err := childBulker.APIKeyAuth(ctx, apikey.APIKey{})

		if !errors.Is(err, context.Canceled) {
			t.Error("Expected context cancel err: ", err)
		}
	})

	wg.Wait()
}

func benchmarkMockBulk(b *testing.B, samples [][]byte) {
	mock := &mockBulkTransport{}

	ctx, cancelF := context.WithCancel(context.Background())
	defer cancelF()

	n := len(samples)
	bulker := NewBulker(mock, nil, WithFlushThresholdCount(n))

	var waitBulker sync.WaitGroup
	waitBulker.Go(func() {
		if err := bulker.Run(ctx); !errors.Is(err, context.Canceled) {
			b.Error(err)
		}
	})

	fieldUpdate := UpdateFields{testKWField: testKWValue}
	fieldData, err := fieldUpdate.Marshal()
	if err != nil {
		b.Fatal(err)
	}

	index := "fakeIndex"

	var wait sync.WaitGroup
	wait.Add(n)

	b.ResetTimer()
	b.ReportAllocs()
	for i := range n {
		go func(sampleData []byte) {
			defer wait.Done()

			for j := 0; j < b.N; j++ {
				// Create
				id, err := bulker.Create(ctx, index, "", sampleData)
				if err != nil {
					b.Error(err)
				}
				// Index
				_, err = bulker.Index(ctx, index, id, sampleData)
				if err != nil {
					b.Error(err)
				}

				// Update
				err = bulker.Update(ctx, index, id, fieldData)
				if err != nil {
					b.Error(err)
				}

				// Delete
				err = bulker.Delete(ctx, index, id)
				if err != nil {
					b.Error(err)
				}
			}
		}(samples[i])
	}

	wait.Wait()
	cancelF()
	waitBulker.Wait()
}

func BenchmarkMockBulk(b *testing.B) {
	benchmarks := []int{1, 8, 64, 4096, 32768}

	// Create the samples outside the loop to avoid accounting
	max := 0
	for _, v := range benchmarks {
		if max < v {
			max = v
		}
	}

	samples := make([][]byte, 0, max)
	for i := 0; i < max; i++ {
		s := NewRandomSample()
		samples = append(samples, s.marshal(b))
	}

	for _, n := range benchmarks {
		bindFunc := func(n int) func(b *testing.B) {
			return func(b *testing.B) {
				benchmarkMockBulk(b, samples[:n])
			}
		}
		b.Run(strconv.Itoa(n), bindFunc(n))
	}
}

type performFunc func(*http.Request) (*http.Response, error)

func (f performFunc) Perform(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestMSearch(t *testing.T) {
	var (
		errFirstFlushFailed  = errors.New("first flush failed")
		errSecondFlushFailed = errors.New("second flush failed")
	)

	indices := map[string]struct {
		body string
		err  error
	}{
		"ok": {
			body: `{"responses":[{"status":200,"hits":{"hits":[]}}],"took":1}`,
		},
		"rejected": {
			body: `{"responses":[{"status":429,"error":{"type":"es_rejected_execution_exception","reason":"rejected"}}],"took":1}`,
		},
		"first-failed": {
			err: errFirstFlushFailed,
		},
		"second-failed": {
			err: errSecondFlushFailed,
		},
	}

	tests := []struct {
		name         string
		indices      []string
		wantStatuses []int
		wantErrs     []error
	}{
		{
			name:         "successful and rejected searches return no request error",
			indices:      []string{"ok", "rejected"},
			wantStatuses: []int{http.StatusOK, http.StatusTooManyRequests},
		},
		{
			name:         "a failed request error is returned alongside per-search responses",
			indices:      []string{"first-failed", "rejected"},
			wantStatuses: []int{0, http.StatusTooManyRequests},
			wantErrs:     []error{errFirstFlushFailed},
		},
		{
			name:         "distinct errors from multiple failed requests are returned once each",
			indices:      []string{"first-failed", "second-failed", "first-failed", "rejected"},
			wantStatuses: []int{0, 0, 0, http.StatusTooManyRequests},
			wantErrs:     []error{errFirstFlushFailed, errSecondFlushFailed},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				transport := performFunc(func(req *http.Request) (*http.Response, error) {
					var meta struct {
						Index string `json:"index"`
					}
					if err := json.NewDecoder(req.Body).Decode(&meta); err != nil {
						return nil, err
					}
					if call := calls.Add(1); call > 1 {
						// Stagger later flushes so earlier errors reach MSearch first.
						time.Sleep(time.Duration(call-1) * time.Second)
					}
					res := indices[meta.Index]
					if res.err != nil {
						return nil, res.err
					}
					resp := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(res.body))}
					return resp, nil
				})
				bulker := NewBulker(transport, nil, WithFlushInterval(time.Hour))
				ctx := runBulker(t, bulker)

				ops := make([]MultiOp, len(tt.indices))
				for i, index := range tt.indices {
					ops[i] = MultiOp{Index: index, Body: []byte(`{}`)}
				}
				// WithFlushAfter(1) sends each search in its own request.
				items, err := bulker.MSearch(ctx, ops, WithFlushAfter(1))
				if len(tt.wantErrs) == 0 {
					require.NoError(t, err, "MSearch returned unexpected error")
				}
				for _, wantErr := range tt.wantErrs {
					require.ErrorIs(t, err, wantErr, "MSearch must return error %v", wantErr)
					errCount := strings.Count(err.Error(), wantErr.Error())
					assert.Equal(t, 1, errCount, "error %q must not be repeated in %q", wantErr, err)
				}
				require.Len(t, items, len(ops), "MSearch must return one item per search")
				statuses := make([]int, len(items))
				for i, item := range items {
					statuses[i] = item.Status
					wantReqErr := indices[tt.indices[i]].err
					if wantReqErr == nil {
						assert.NoError(t, item.RequestError, "items[%d] must not have a request error", i)
					} else {
						assert.ErrorIs(t, item.RequestError, wantReqErr, "items[%d] request error", i)
					}
				}
				assert.ElementsMatch(t, tt.wantStatuses, statuses, "unexpected search response statuses")
			})
		})
	}
}

// TestMSearchFlushAfter verifies that the searches are sent as soon as the number of searches
// given to WithFlushAfter are queued, without waiting for the flush interval.
func TestMSearchFlushAfter(t *testing.T) {
	ops := []MultiOp{
		{Index: testIndex, Body: []byte(`{}`)},
		{Index: testIndex, Body: []byte(`{}`)},
	}
	bulker := NewBulker(&fixedTransport{body: msearchResponse(len(ops))}, nil, WithFlushInterval(time.Hour))
	ctx := runBulker(t, bulker)

	searchCtx, cancelSearch := context.WithTimeout(ctx, 10*time.Second)
	defer cancelSearch()
	items, err := bulker.MSearch(searchCtx, ops, WithFlushAfter(len(ops)))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != len(ops) {
		t.Fatalf("got %d items, want %d", len(items), len(ops))
	}
}

// runBulker runs the bulker until the end of the test and returns its context.
func runBulker(t *testing.T, bulker *Bulker) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := bulker.Run(ctx); !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	return ctx
}

func TestFlushBufPoolCap(t *testing.T) {
	// Under -race, sync.Pool.Put randomly drops 25% of entries.
	const poolAttempts = 64

	tests := []struct {
		name      string
		bufCap    int
		wantReuse bool
	}{
		{
			name:      "buffer at cap is reused",
			bufCap:    maxFlushBufCap,
			wantReuse: true,
		},
		{
			name:      "buffer over cap is dropped",
			bufCap:    maxFlushBufCap + 1,
			wantReuse: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := NewBulker(nil, nil)
			buf := bytes.NewBuffer(make([]byte, 0, tt.bufCap))

			var reused bool
			for range poolAttempts {
				buf.Reset()
				_, err := buf.WriteString("payload")
				require.NoError(t, err)
				b.putFlushBuf(buf)

				got, ok := b.flushBufPool.Get().(*bytes.Buffer)
				require.True(t, ok)

				gotLen := got.Len()
				require.Zero(t, gotLen)

				if got == buf {
					reused = true
					break
				}
			}

			assert.Equal(t, tt.wantReuse, reused)
		})
	}
}

func TestBlkPoolCap(t *testing.T) {
	// Under -race, sync.Pool.Put randomly drops 25% of entries.
	const poolAttempts = 64

	tests := []struct {
		name         string
		bufCap       int
		wantRetained bool
	}{
		{
			name:         "block buffer at cap is reused",
			bufCap:       maxBlkBufCap,
			wantRetained: true,
		},
		{
			name:         "block buffer over cap is released",
			bufCap:       maxBlkBufCap + 1,
			wantRetained: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := NewBulker(nil, nil)
			backing := make([]byte, 0, tt.bufCap)

			var retained bool
			for range poolAttempts {
				blk := b.newBlk(ActionSearch, optionsT{})
				blk.buf.Set(backing[:0])
				_, err := blk.buf.WriteString("payload")
				require.NoError(t, err)
				b.freeBlk(blk)

				got := b.newBlk(ActionSearch, optionsT{})

				gotLen := got.buf.Len()
				require.Zero(t, gotLen)

				if got.buf.Cap() > 0 {
					retained = true
					break
				}
			}

			assert.Equal(t, tt.wantRetained, retained)
		})
	}
}

func TestReadRawRequestEncoding(t *testing.T) {
	tests := []struct {
		name  string
		index string
		id    string
	}{
		{
			name:  "plain index and ID round-trip in the mget request",
			index: ".fleet-agents",
			id:    "agent-1",
		},
		{
			name:  "empty ID is encoded as an empty JSON string",
			index: ".fleet-agents",
			id:    "",
		},
		{
			name:  "quotes in index and ID are JSON-escaped",
			index: `.fleet-"agents"`,
			id:    `agent"1`,
		},
		{
			name:  "backslashes in ID are JSON-escaped",
			index: ".fleet-agents",
			id:    `agent\1`,
		},
		{
			name:  "newlines, tabs and control bytes in ID are JSON-escaped",
			index: ".fleet-agents",
			id:    "agent\n\t\x001",
		},
		{
			name:  "non-ASCII characters in ID round-trip as valid JSON",
			index: ".fleet-agents",
			id:    "agent-豆腐",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotReq struct {
				Docs []struct {
					Index string `json:"_index"`
					ID    string `json:"_id"`
				} `json:"docs"`
			}
			transport := performFunc(func(req *http.Request) (*http.Response, error) {
				if err := json.NewDecoder(req.Body).Decode(&gotReq); err != nil {
					return nil, err
				}
				body, err := json.Marshal(MgetResponse{
					Items: []MgetResponseItem{
						{
							DocumentID: tt.id,
							Found:      true,
							Source:     json.RawMessage(`{"active":true}`),
						},
					},
				})
				if err != nil {
					return nil, err
				}
				resp := &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(body)),
				}
				return resp, nil
			})
			bulker := NewBulker(transport, nil, WithFlushInterval(time.Hour))
			ctx := runBulker(t, bulker)

			item, err := bulker.ReadRaw(ctx, tt.index, tt.id, WithFlushAfter(1))
			require.NoError(t, err)
			require.NotNil(t, item)
			require.Len(t, gotReq.Docs, 1)

			gotDoc := gotReq.Docs[0]
			assert.Equal(t, tt.index, gotDoc.Index)
			assert.Equal(t, tt.id, gotDoc.ID)
			assert.Equal(t, tt.id, item.DocumentID)
		})
	}
}

func TestReadRaw(t *testing.T) {
	tests := []struct {
		name          string
		body          string
		wantSource    string
		wantErr       error
		wantErrType   string
		wantErrStatus int
	}{
		{
			name:       "found document is returned",
			body:       `{"docs":[{"_index":".fleet-agents","_id":"agent-1","_version":2,"_seq_no":5,"found":true,"_source":{"active":true}}]}`,
			wantSource: `{"active":true}`,
		},
		{
			name:    "missing document returns ErrElasticNotFound",
			body:    `{"docs":[{"_index":".fleet-agents","_id":"agent-1","found":false}]}`,
			wantErr: es.ErrElasticNotFound,
		},
		{
			name:    "missing document with null error returns ErrElasticNotFound",
			body:    `{"docs":[{"_index":".fleet-agents","_id":"agent-1","found":false,"error":null}]}`,
			wantErr: es.ErrElasticNotFound,
		},
		{
			name:          "missing index error translates to ErrIndexNotFound",
			body:          `{"docs":[{"_index":".fleet-agents","_id":"agent-1","error":{"type":"index_not_found_exception","reason":"no such index [.fleet-agents]"}}]}`,
			wantErr:       es.ErrIndexNotFound,
			wantErrType:   "index_not_found_exception",
			wantErrStatus: http.StatusNotFound,
		},
		{
			name:          "rejected execution error translates to status 429",
			body:          `{"docs":[{"_index":".fleet-agents","_id":"agent-1","error":{"type":"es_rejected_execution_exception","reason":"rejected"}}]}`,
			wantErrType:   "es_rejected_execution_exception",
			wantErrStatus: http.StatusTooManyRequests,
		},
		{
			name:          "circuit breaking error translates to status 429",
			body:          `{"docs":[{"_index":".fleet-agents","_id":"agent-1","error":{"type":"circuit_breaking_exception","reason":"[parent] Data too large"}}]}`,
			wantErrType:   "circuit_breaking_exception",
			wantErrStatus: http.StatusTooManyRequests,
		},
		{
			name:          "no shard available error translates to status 503",
			body:          `{"docs":[{"_index":".fleet-agents","_id":"agent-1","error":{"type":"no_shard_available_action_exception","reason":"No shard available for [get [.fleet-agents][agent-1]]"}}]}`,
			wantErrType:   "no_shard_available_action_exception",
			wantErrStatus: http.StatusServiceUnavailable,
		},
		{
			name:          "shard failure error translates to ErrElastic",
			body:          `{"docs":[{"_index":".fleet-agents","_id":"agent-1","error":{"type":"failed_shard_exception","reason":"shard unavailable"}}]}`,
			wantErrType:   "failed_shard_exception",
			wantErrStatus: http.StatusInternalServerError,
		},
		{
			name:          "security error translates to ErrElastic",
			body:          `{"docs":[{"_index":".fleet-agents","_id":"agent-1","error":{"type":"security_exception","reason":"action [indices:data/read/mget] is unauthorized"}}]}`,
			wantErrType:   "security_exception",
			wantErrStatus: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := performFunc(func(req *http.Request) (*http.Response, error) {
				resp := &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(tt.body)),
				}
				return resp, nil
			})
			bulker := NewBulker(transport, nil, WithFlushInterval(time.Hour))
			var allocated *bulkT
			origNew := bulker.blkPool.New
			bulker.blkPool.New = func() any {
				blk, ok := origNew().(*bulkT)
				require.True(t, ok)
				allocated = blk
				return blk
			}
			ctx := runBulker(t, bulker)

			readCtx, cancelRead := context.WithTimeout(ctx, 10*time.Second)
			defer cancelRead()

			item, err := bulker.ReadRaw(readCtx, ".fleet-agents", "agent-1", WithFlushAfter(1))
			if tt.wantErr != nil || tt.wantErrType != "" {
				require.Error(t, err)
				assert.Nil(t, item)

				if tt.wantErr != nil {
					require.ErrorIs(t, err, tt.wantErr)
				}
				if tt.wantErrType != "" {
					assert.NotErrorIs(t, err, es.ErrElasticNotFound)

					esErr, ok := errors.AsType[*es.ErrElastic](err)
					require.True(t, ok, "expected *es.ErrElastic, got %v", err)
					assert.Equal(t, tt.wantErrType, esErr.Type)
					assert.Equal(t, tt.wantErrStatus, esErr.Status)
				}
			} else {
				require.NoError(t, err)
				require.NotNil(t, item)

				gotSource := string(item.Source)
				assert.Equal(t, tt.wantSource, gotSource)
			}

			require.NotNil(t, allocated)
			assert.Zero(t, allocated.action)

			bufLen := allocated.buf.Len()
			assert.Zero(t, bufLen)
		})
	}
}

func TestReadRawResponseBodyReadError(t *testing.T) {
	errReadBody := errors.New("connection reset while reading body")
	transport := performFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(iotest.ErrReader(errReadBody)),
		}, nil
	})
	bulker := NewBulker(transport, nil, WithFlushInterval(time.Hour))
	ctx := runBulker(t, bulker)

	readCtx, cancelRead := context.WithTimeout(ctx, 10*time.Second)
	defer cancelRead()

	item, err := bulker.ReadRaw(readCtx, ".fleet-agents", "agent-1", WithFlushAfter(1))
	require.ErrorIs(t, err, errReadBody)
	assert.Nil(t, item)
}

func TestReadRawBatch(t *testing.T) {
	calls := []struct {
		id            string
		doc           json.RawMessage
		wantSource    string
		wantErr       error
		wantErrType   string
		wantErrStatus int
	}{
		{
			id:         "agent-found",
			doc:        json.RawMessage(`{"_index":".fleet-agents","_id":"agent-found","found":true,"_source":{"active":true}}`),
			wantSource: `{"active":true}`,
		},
		{
			id:      "agent-missing",
			doc:     json.RawMessage(`{"_index":".fleet-agents","_id":"agent-missing","found":false}`),
			wantErr: es.ErrElasticNotFound,
		},
		{
			id:            "agent-rejected",
			doc:           json.RawMessage(`{"_index":".fleet-agents","_id":"agent-rejected","error":{"type":"es_rejected_execution_exception","reason":"rejected"}}`),
			wantErrType:   "es_rejected_execution_exception",
			wantErrStatus: http.StatusTooManyRequests,
		},
	}

	docsByID := make(map[string]json.RawMessage, len(calls))
	for _, call := range calls {
		docsByID[call.id] = call.doc
	}

	var requests atomic.Int32
	transport := performFunc(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)

		var mgetReq struct {
			Docs []struct {
				Index string `json:"_index"`
				ID    string `json:"_id"`
			} `json:"docs"`
		}
		if err := json.NewDecoder(req.Body).Decode(&mgetReq); err != nil {
			return nil, err
		}

		items := make([]json.RawMessage, 0, len(mgetReq.Docs))
		for _, doc := range mgetReq.Docs {
			item, ok := docsByID[doc.ID]
			if !ok {
				return nil, fmt.Errorf("unexpected doc ID %q", doc.ID)
			}
			items = append(items, item)
		}

		body, err := json.Marshal(struct {
			Docs []json.RawMessage `json:"docs"`
		}{Docs: items})
		if err != nil {
			return nil, err
		}

		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(body)),
		}
		return resp, nil
	})

	bulker := NewBulker(transport, nil, WithFlushInterval(time.Hour))
	ctx := runBulker(t, bulker)

	readCtx, cancelReads := context.WithTimeout(ctx, 10*time.Second)
	defer cancelReads()

	type readResult struct {
		item *MgetResponseItem
		err  error
	}
	results := make([]readResult, len(calls))

	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Go(func() {
			item, err := bulker.ReadRaw(readCtx, ".fleet-agents", call.id, WithFlushAfter(len(calls)))
			results[i] = readResult{item: item, err: err}
		})
	}
	wg.Wait()

	gotRequests := requests.Load()
	assert.Equal(t, int32(1), gotRequests)

	for i, call := range calls {
		res := results[i]
		if call.wantErr != nil || call.wantErrType != "" {
			require.Error(t, res.err, "doc %s", call.id)
			assert.Nil(t, res.item, "doc %s", call.id)

			if call.wantErr != nil {
				assert.ErrorIs(t, res.err, call.wantErr, "doc %s", call.id)
			}
			if call.wantErrType != "" {
				esErr, ok := errors.AsType[*es.ErrElastic](res.err)
				require.True(t, ok, "doc %s", call.id)
				assert.Equal(t, call.wantErrType, esErr.Type, "doc %s", call.id)
				assert.Equal(t, call.wantErrStatus, esErr.Status, "doc %s", call.id)
			}
			continue
		}

		require.NoError(t, res.err, "doc %s", call.id)
		require.NotNil(t, res.item, "doc %s", call.id)

		gotSource := string(res.item.Source)
		assert.Equal(t, call.wantSource, gotSource, "doc %s", call.id)
	}
}
