// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package cache

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetActionPreservesTimestamp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := config.Cache{
			NumCounters: 100,
			MaxCost:     100000,
			ActionTTL:   5 * time.Minute,
		}
		c, err := New(cfg)
		require.NoError(t, err)
		defer c.cache.Close() // stop ristretto background goroutines before bubble exits

		action := model.Action{
			ActionID:  "action-id",
			Type:      "REVERT_UNENROLL",
			Timestamp: "2026-12-09T11:00:00Z",
		}
		c.SetAction(action)
		synctest.Wait()

		got, ok := c.GetAction(action.ActionID)
		require.True(t, ok, "expected a cache hit for the stored action")
		assert.Equal(t, action.ActionID, got.ActionID)
		assert.Equal(t, action.Type, got.Type)
		// The created_at timestamp must survive the cache so UNENROLL/REVERT_UNENROLL
		// episode-token logic behaves the same on a cache hit as a fresh lookup.
		assert.Equal(t, action.Timestamp, got.Timestamp, "cached action must preserve its @timestamp")
	})
}

func TestValidAPIKeyDisabledKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := config.Cache{
			NumCounters: 100,
			MaxCost:     100000,
			APIKeyTTL:   5 * time.Minute,
		}
		c, err := New(cfg)
		require.NoError(t, err)
		defer c.cache.Close() // stop ristretto background goroutines before bubble exits

		key := APIKey{ID: "test-id", Key: "test-key"}

		c.SetAPIKey(key, false)
		synctest.Wait()

		assert.False(t, c.ValidAPIKey(key), "disabled API key should not be valid")
	})
}

func TestValidAPIKeyEnabledKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := config.Cache{
			NumCounters: 100,
			MaxCost:     100000,
			APIKeyTTL:   5 * time.Minute,
		}
		c, err := New(cfg)
		require.NoError(t, err)
		defer c.cache.Close()

		key := APIKey{ID: "test-id", Key: "test-key"}

		c.SetAPIKey(key, true)
		synctest.Wait()

		assert.True(t, c.ValidAPIKey(key), "enabled API key with matching key should be valid")

		wrongKey := APIKey{ID: "test-id", Key: "wrong-key"}
		assert.False(t, c.ValidAPIKey(wrongKey), "API key with mismatched key value should not be valid")
	})
}

func TestValidAPIKeyMiss(t *testing.T) {
	cfg := config.Cache{
		NumCounters: 100,
		MaxCost:     100000,
		APIKeyTTL:   5 * time.Minute,
	}
	c, err := New(cfg)
	require.NoError(t, err)

	key := APIKey{ID: "nonexistent", Key: "test-key"}

	assert.False(t, c.ValidAPIKey(key), "API key not in cache should not be valid")
}
