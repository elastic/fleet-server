// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package testing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/elastic/go-elasticsearch/v9"
	"github.com/elastic/go-ucfg/yaml"
	"github.com/rs/xid"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/dsl"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/testing/esutil"
)

var defaultCfg config.Config
var defaultCfgData = []byte(`
output:
  elasticsearch:
    hosts: '${ELASTICSEARCH_HOSTS:localhost:9200}'
    service_token: '${ELASTICSEARCH_SERVICE_TOKEN:test-token}'
fleet:
  agent:
    id: 1e4954ce-af37-4731-9f4a-407b08e69e42
`)

func init() {
	c, err := yaml.NewConfig(defaultCfgData, config.DefaultOptions...)
	if err != nil {
		panic(err)
	}
	err = c.Unpack(&defaultCfg, config.DefaultOptions...)
	if err != nil {
		panic(err)
	}
}

func SetupES(ctx context.Context, t *testing.T) *elasticsearch.Client {
	t.Helper()

	cli, err := es.NewClient(ctx, &defaultCfg, false)
	if err != nil {
		t.Fatalf("Unable to create elasticsearch client: %v", err)
	}

	return cli
}

func SetupBulk(ctx context.Context, t *testing.T, opts ...bulk.BulkOpt) bulk.Bulk {
	t.Helper()

	cli := SetupES(ctx, t)
	opts = append(opts, bulk.BulkOptsFromCfg(&defaultCfg)...)
	bulker := bulk.NewBulker(cli, nil, opts...)
	go func() {
		_ = bulker.Run(ctx)
	}()
	return bulker
}

func SetupIndex(ctx context.Context, t *testing.T, bulker bulk.Bulk, mapping string) string {
	t.Helper()
	index := xid.New().String()
	err := esutil.EnsureIndex(ctx, bulker.Client(), index, mapping)
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func SetupIndexWithBulk(ctx context.Context, t *testing.T, mapping string, opts ...bulk.BulkOpt) (string, bulk.Bulk) {
	t.Helper()
	bulker := SetupBulk(ctx, t, opts...)
	index := SetupIndex(ctx, t, bulker, mapping)
	return index, bulker
}

func SetupCleanIndex(ctx context.Context, t *testing.T, index string, opts ...bulk.BulkOpt) (string, bulk.Bulk) {
	bulker := SetupBulk(ctx, t, opts...)

	CleanIndex(ctx, t, bulker, index)

	return index, bulker
}

func CleanIndex(ctx context.Context, t *testing.T, bulker bulk.Bulk, index string) string {
	t.Helper()

	tmpl := dsl.NewTmpl()
	root := dsl.NewRoot()
	root.Query().MatchAll()
	q := tmpl.MustResolve(root)

	query, err := q.Render(make(map[string]any))
	if err != nil {
		t.Fatalf("could not clean index: failed to render query template: %v", err)
	}

	cli := bulker.Client()

	// Writes under test do not always force a refresh. Refresh here so those
	// writes are visible to DeleteByQuery. Otherwise DeleteByQuery sees stale
	// document versions and fails with 409 Conflict or misses unrefreshed docs.
	refreshRes, err := cli.Indices.Refresh(
		cli.Indices.Refresh.WithContext(ctx),
		cli.Indices.Refresh.WithIndex(index),
	)
	if err != nil {
		t.Fatalf("could not clean index %s, refresh failed: %v", index, err)
	}
	defer refreshRes.Body.Close()

	var refreshBody es.Response
	if err := json.NewDecoder(refreshRes.Body).Decode(&refreshBody); err != nil {
		t.Fatalf("could not decode ES refresh response for %s: %v", index, err)
	}
	
	// Elasticsearch does not return a top-level error for shard failures so check them first.
	if refreshBody.Shards.Failed > 0 {
		t.Fatalf("could not clean index %s, refresh reported %d failed shards: %s", index, refreshBody.Shards.Failed, refreshBody.Shards.Failures)
	}

	if refreshRes.IsError() {
		if err := es.TranslateError(refreshRes.StatusCode, refreshBody.Error); err != nil && !errors.Is(err, es.ErrIndexNotFound) {
			t.Fatalf("could not clean index %s, refresh returned an error: %v", index, err)
		}
	}

	res, err := cli.DeleteByQuery([]string{index}, bytes.NewReader(query),
		cli.DeleteByQuery.WithContext(ctx),
		cli.DeleteByQuery.WithRefresh(true),
	)
	if err != nil {
		t.Fatalf("could not clean index %s, DeleteByQuery failed: %v",
			index, err)
	}
	defer res.Body.Close()

	var esres es.DeleteByQueryResponse
	err = json.NewDecoder(res.Body).Decode(&esres)
	if err != nil {
		t.Fatalf("could not decode ES response: %v", err)
	}

	if res.IsError() {
		err = es.TranslateError(res.StatusCode, esres.Error)
		if err != nil {
			if errors.Is(err, es.ErrIndexNotFound) {
				err = nil
			}
		}
	}
	if err != nil {
		t.Fatalf("ES returned an error: %v. body: %q", err, res)
	}

	return index
}
