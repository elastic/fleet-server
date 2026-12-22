// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:generate go run github.com/mailru/easyjson/easyjson schema.go

package bulk

import (
	"encoding/json"
	"errors"

	"github.com/elastic/fleet-server/v7/internal/pkg/es"
)

type bulkStubItem struct {
	Index  *BulkIndexerResponseItem `json:"index"`
	Delete *BulkIndexerResponseItem `json:"delete"`
	Create *BulkIndexerResponseItem `json:"create"`
	Update *BulkIndexerResponseItem `json:"update"`
}

func (bi bulkStubItem) Choose() *BulkIndexerResponseItem {
	switch {
	case bi.Update != nil:
		return bi.Update
	case bi.Create != nil:
		return bi.Create
	case bi.Index != nil:
		return bi.Index
	case bi.Delete != nil:
		return bi.Delete
	}

	return nil
}

//easyjson:json
type bulkIndexerResponse struct {
	Took      int            `json:"took"`
	HasErrors bool           `json:"errors"`
	Items     []bulkStubItem `json:"items,omitempty"`
}

// BulkIndexerResponseItem has a subset of attributes from the response from Elasticsearch
//
// Comment out fields we don't use; no point decoding.
type BulkIndexerResponseItem struct {
	//	Index      string `json:"_index"`
	DocumentID string `json:"_id"`
	//	Version    int64  `json:"_version"`
	//	Result     string `json:"result"`
	Status int `json:"status"`
	//	SeqNo      int64  `json:"_seq_no"`
	//	PrimTerm   int64  `json:"_primary_term"`

	//	Shards struct {
	//		Total      int `json:"total"`
	//		Successful int `json:"successful"`
	//		Failed     int `json:"failed"`
	//	} `json:"_shards"`

	Error json.RawMessage `json:"error,omitempty"`
}

func (b *BulkIndexerResponseItem) deriveError() error {
	if b == nil {
		return errors.New("unknown bulk operator")
	}

	return es.TranslateError(b.Status, b.Error)
}

//easyjson:json
type MgetResponse struct {
	Items []MgetResponseItem `json:"docs"`
}

// MgetResponseItem has the found and _source attributes from Elasticsearch's response
//
// Comment out fields we don't use; no point decoding.
type MgetResponseItem struct {
	//	Index      string          `json:"_index"`
	//	Type       string          `json:"_type"`
	DocumentID string `json:"_id"`
	Version    int64  `json:"_version"`
	SeqNo      int64  `json:"_seq_no"`
	//	PrimTerm   int64           `json:"_primary_term"`
	Found bool `json:"found"`
	//	Routing    string          `json:"_routing"`
	Source json.RawMessage `json:"_source"`
	//	Fields     json.RawMessage `json:"_fields"`
	Error json.RawMessage `json:"error,omitempty"`
}

func (i *MgetResponseItem) deriveError() error {
	if len(i.Error) > 0 {
		// Elasticsearch _mget errors omit the status field.
		return es.TranslateError(es.NoStatus, i.Error)
	}
	if !i.Found {
		return es.ErrElasticNotFound
	}
	return nil
}

type MsearchResponseItem struct {
	Status   int    `json:"status"`
	Took     uint64 `json:"took"`
	TimedOut bool   `json:"timed_out"`
	Shards   struct {
		Total      uint64 `json:"total"`
		Successful uint64 `json:"successful"`
		Skipped    uint64 `json:"skipped"`
		Failed     uint64 `json:"failed"`
	} `json:"_shards"`
	Hits         es.HitsT                  `json:"hits"`
	Aggregations map[string]es.Aggregation `json:"aggregations,omitempty"`

	Error json.RawMessage `json:"error,omitempty"`

	// RequestError is set when the HTTP request fails.
	RequestError error `json:"-"`
}

//easyjson:json
type MsearchResponse struct {
	Responses []MsearchResponseItem `json:"responses"`
	Took      int                   `json:"took"`
}

func (b *MsearchResponseItem) deriveError() error {
	return es.TranslateError(b.Status, b.Error)
}
