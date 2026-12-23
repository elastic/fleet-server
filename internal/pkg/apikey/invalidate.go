// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package apikey

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/elastic/go-elasticsearch/v9"
	"github.com/elastic/go-elasticsearch/v9/esapi"
	"github.com/rs/zerolog"

	"github.com/elastic/fleet-server/v7/internal/pkg/es"
)

// Invalidate invalidates the provided API keys by ID and returns the IDs that ES
// reported in invalidated_api_keys or previously_invalidated_api_keys. ES does not
// fail for keys it doesn't have, so any key absent from both lists is not returned
// and is logged as a warning (key not found in ES). Returns an error, along with the
// IDs that were invalidated, if ES reports a non-zero error_count.
func Invalidate(ctx context.Context, client *elasticsearch.Client, ids ...string) ([]string, error) {

	payload := struct {
		IDs   []string `json:"ids,omitempty"`
		Owner bool     `json:"owner"`
	}{
		ids,
		true,
	}

	body, err := json.Marshal(&payload)
	if err != nil {
		return nil, fmt.Errorf("InvalidateAPIKey: %w", err)
	}

	opts := []func(*esapi.SecurityInvalidateAPIKeyRequest){
		client.Security.InvalidateAPIKey.WithContext(ctx),
	}

	res, err := client.Security.InvalidateAPIKey(
		bytes.NewReader(body),
		opts...,
	)
	if err != nil {
		return nil, fmt.Errorf("InvalidateAPIKey: %w", err)
	}
	defer res.Body.Close()

	if res.IsError() {
		return nil, fmt.Errorf("fail InvalidateAPIKey: %w", es.TranslateError(res.StatusCode, nil))
	}

	var result struct {
		InvalidatedAPIKeys           []string `json:"invalidated_api_keys"`
		PreviouslyInvalidatedAPIKeys []string `json:"previously_invalidated_api_keys"`
		ErrorCount                   int      `json:"error_count"`
	}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("InvalidateAPIKey decode: %w", err)
	}

	// Build a set of IDs that ES acted on (newly or previously invalidated).
	actioned := make(map[string]struct{}, len(result.InvalidatedAPIKeys)+len(result.PreviouslyInvalidatedAPIKeys))
	for _, id := range result.InvalidatedAPIKeys {
		actioned[id] = struct{}{}
	}
	for _, id := range result.PreviouslyInvalidatedAPIKeys {
		actioned[id] = struct{}{}
	}
	invalidated := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := actioned[id]; !ok {
			zerolog.Ctx(ctx).Warn().Str("api_key.id", id).Msg("API key not found during invalidation; it may have already expired")
			continue
		}
		invalidated = append(invalidated, id)
	}

	if result.ErrorCount > 0 {
		return invalidated, fmt.Errorf("InvalidateAPIKey: ES reported %d error(s) invalidating keys", result.ErrorCount)
	}

	return invalidated, nil
}
