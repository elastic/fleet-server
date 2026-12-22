// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/elastic/elastic-transport-go/v8/elastictransport"
	"github.com/elastic/go-elasticsearch/v9"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/apikey"
	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/cache"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/rollback"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
)

func TestRemoveDuplicateStr(t *testing.T) {
	tests := []struct {
		name      string
		inputTags []string
		agentTags []string
	}{
		{
			name:      "empty array",
			inputTags: []string{},
			agentTags: []string{},
		},
		{
			name:      "one duplicated tag",
			inputTags: []string{"foo", "foo", "foo", "foo"},
			agentTags: []string{"foo"},
		},
		{
			name:      "multiple duplicated tags",
			inputTags: []string{"foo", "bar", "bar", "baz", "foo"},
			agentTags: []string{"bar", "baz", "foo"},
		},
	}
	for _, tr := range tests {
		t.Run(tr.name, func(t *testing.T) {
			uniqueTags := removeDuplicateStr(tr.inputTags)
			if !reflect.DeepEqual(uniqueTags, tr.agentTags) {
				t.Fatalf("failed to remove tag duplicates from %v: expected %v, found %v", tr.inputTags, uniqueTags, tr.agentTags)
			}
		})
	}
}

func TestEnroll(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	enrollmentID := "1234"
	req := &EnrollRequest{
		Type:         "PERMANENT",
		EnrollmentId: &enrollmentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
		Hits: make([]es.HitT, 0),
	}, nil)
	bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKey{
			ID:  "1234",
			Key: "1234",
		}, nil)
	bulker.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		"", nil)
	resp, _ := et._enroll(ctx, rb, zlog, req, "1234", []string{}, "8.9.0")

	if resp.Action != "created" {
		t.Fatal("enroll failed")
	}
}

func TestEnrollWithAgentID(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		(*bulk.MgetResponseItem)(nil), es.ErrElasticNotFound)
	bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKey{
			ID:  "1234",
			Key: "1234",
		}, nil)
	bulker.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		"", nil)
	resp, _ := et._enroll(ctx, rb, zlog, req, "1234", []string{}, "8.9.0")

	if resp.Action != "created" {
		t.Fatal("enroll failed")
	}
	if resp.Item.Id != agentID {
		t.Fatalf("agent ID should have been %s (not %s)", agentID, resp.Item.Id)
	}
}

func TestEnrollWithAgentIDExistingNonActive(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(`{"active":false,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"1234"}`)}, nil)
	bulker.On("Delete", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
	bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKey{
			ID:  "1234",
			Key: "1234",
		}, nil)
	bulker.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		"", nil)
	resp, _ := et._enroll(ctx, rb, zlog, req, "1234", []string{}, "8.9.0")

	if resp.Action != "created" {
		t.Fatal("enroll failed")
	}
	if resp.Item.Id != agentID {
		t.Fatalf("agent ID should have been %s (not %s)", agentID, resp.Item.Id)
	}
}

func TestEnrollWithAgentIDExistingActive_NotReplaceable(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(`{"active":true,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"1234"}`)}, nil)
	_, err := et._enroll(ctx, rb, zlog, req, "1234", []string{}, "8.9.0")
	if !errors.Is(err, ErrAgentNotReplaceable) {
		t.Fatal("should have got error ErrAgentNotReplaceable")
	}
}

func TestEnrollWithAgentIDExistingActive_InvalidReplaceToken_Missing(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	var pbkdf2Cfg config.PBKDF2
	pbkdf2Cfg.InitDefaults()
	replaceHash, err := hashReplaceToken("password", pbkdf2Cfg)
	if err != nil {
		t.Fatalf("error generating bcrypt hash: %v", err)
	}
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	cfg.InitDefaults()
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	source := fmt.Sprintf(`{"active":true,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"1234","replace_token":"%s"}`, replaceHash)
	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(source)}, nil)
	_, err = et._enroll(ctx, rb, zlog, req, "1234", []string{}, "8.9.0")
	if !errors.Is(err, ErrAgentNotReplaceable) {
		t.Fatal("should have got error ErrAgentNotReplaceable")
	}
}

func TestEnrollWithAgentIDExistingActive_InvalidReplaceToken_Mismatch(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	var pbkdf2Cfg config.PBKDF2
	pbkdf2Cfg.InitDefaults()
	replaceHash, err := hashReplaceToken("password", pbkdf2Cfg)
	if err != nil {
		t.Fatalf("error generating bcrypt hash: %v", err)
	}
	wrongToken := "wrong_token"
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
		ReplaceToken: &wrongToken,
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	cfg.InitDefaults()
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	source := fmt.Sprintf(`{"active":true,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"1234","replace_token":"%s"}`, replaceHash)
	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(source)}, nil)
	_, err = et._enroll(ctx, rb, zlog, req, "1234", []string{}, "8.9.0")
	if !errors.Is(err, ErrAgentNotReplaceable) {
		t.Fatal("should have got error ErrAgentNotReplaceable")
	}
}

func TestEnrollWithAgentIDExistingActive_WrongPolicy(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	replaceToken := "replace_token"
	var pbkdf2Cfg config.PBKDF2
	pbkdf2Cfg.InitDefaults()
	replaceHash, err := hashReplaceToken(replaceToken, pbkdf2Cfg)
	if err != nil {
		t.Fatalf("error generating bcrypt hash: %v", err)
	}
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
		ReplaceToken: &replaceToken,
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	cfg.InitDefaults()
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	source := fmt.Sprintf(`{"active":true,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"1234","replace_token":"%s"}`, replaceHash)
	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(source)}, nil)
	_, err = et._enroll(ctx, rb, zlog, req, "5678", []string{}, "8.9.0")
	if !errors.Is(err, ErrAgentNotReplaceable) {
		t.Fatal("should have got error ErrAgentNotReplaceable")
	}
}

// replaceUpdateDoc extracts the doc body from the first Update call on the mock bulker.
func replaceUpdateDoc(t *testing.T, bulker *ftesting.MockBulk) map[string]any {
	t.Helper()
	var updateBody []byte
	for _, c := range bulker.Calls {
		if c.Method == "Update" {
			body, ok := c.Arguments.Get(3).([]byte)
			require.True(t, ok, "the Update body is a byte slice")
			updateBody = body
			break
		}
	}
	require.NotEmpty(t, updateBody, "no Update call on bulker")
	var doc struct {
		Doc map[string]any `json:"doc"`
	}
	require.NoError(t, json.Unmarshal(updateBody, &doc))
	return doc.Doc
}

func TestEnrollWithAgentIDExistingActive(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	replaceToken := "replace_token"
	var pbkdf2Cfg config.PBKDF2
	pbkdf2Cfg.InitDefaults()
	replaceHash, err := hashReplaceToken(replaceToken, pbkdf2Cfg)
	if err != nil {
		t.Fatalf("error generating bcrypt hash: %v", err)
	}
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
		ReplaceToken: &replaceToken,
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	cfg.InitDefaults()
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	policyID := "my-policy#9.2"
	source := fmt.Sprintf(`{"active":true,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"%s","replace_token":"%s"}`, policyID, replaceHash)
	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(source)}, nil)
	bulker.On("APIKeyRead", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKeyMetadata{ID: "1234"}, nil)
	bulker.On("APIKeyInvalidate", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
	bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKey{
			ID:  "1234",
			Key: "1234",
		}, nil)
	bulker.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		nil)
	resp, _ := et._enroll(ctx, rb, zlog, req, policyID, []string{}, "8.9.0")

	if resp.Action != "created" {
		t.Fatal("enroll failed")
	}
	if resp.Item.Id != agentID {
		t.Fatalf("agent ID should have been %s (not %s)", agentID, resp.Item.Id)
	}

	doc := replaceUpdateDoc(t, bulker)
	assert.Equal(t, "my-policy", doc[dl.FieldPolicyBaseID])
	assert.NotContains(t, doc, dl.FieldUpgradedAt)
}

// TestEnrollWithAgentIDExistingPendingUninstallClearsPending verifies that
// re-enrolling a pending-uninstall agent clears the uninstall_pending flag and
// does NOT touch the output credentials. The output keys were already
// invalidated and their doc fields cleared when the UNENROLL was acked
// (handleUninstallPending); re-enrollment relies on the kept PermissionsHash and
// the check-in recovery guard to regenerate the keys, so it must not rewrite the
// outputs here.
func TestEnrollWithAgentIDExistingPendingUninstallClearsPending(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	replaceToken := "replace_token"
	var pbkdf2Cfg config.PBKDF2
	pbkdf2Cfg.InitDefaults()
	replaceHash, err := hashReplaceToken(replaceToken, pbkdf2Cfg)
	require.NoError(t, err)
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
		ReplaceToken: &replaceToken,
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	cfg.InitDefaults()
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	policyID := "my-policy"
	// Existing pending-uninstall agent whose output key was already cleared on the
	// unenroll ack (api_key empty, permissions_hash kept).
	source := fmt.Sprintf(`{"active":true,"uninstall_pending":true,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"%s","replace_token":"%s",`+
		`"outputs":{"default":{"type":"elasticsearch","api_key":"","api_key_id":"","permissions_hash":"oldhash"}}}`, policyID, replaceHash)
	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(source)}, nil)
	bulker.On("APIKeyRead", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKeyMetadata{ID: "1234"}, nil)
	bulker.On("APIKeyInvalidate", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
	bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKey{ID: "1234", Key: "1234"}, nil)
	bulker.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)

	resp, _ := et._enroll(ctx, rb, zlog, req, policyID, []string{}, "8.9.0")
	require.Equal(t, "created", resp.Action, "enroll failed")

	doc := replaceUpdateDoc(t, bulker)
	// uninstall_pending and its timestamp must be cleared and the policy revision reset to 0.
	assert.Equal(t, false, doc[dl.FieldUninstallPending])
	assert.Nil(t, doc[dl.FieldUninstallPendingSince])
	assert.EqualValues(t, 0, doc[dl.FieldPolicyRevisionIdx])
	// outputs must NOT be rewritten by re-enrollment; the unenroll ack owns that.
	assert.NotContains(t, doc, dl.FieldOutputs, "re-enroll must not rewrite outputs; clearing happens on the unenroll ack")
}

// TestEnrollWithAgentIDExistingActive_VersionedPolicy covers replace-enrollment of an
// agent that has been reassigned to a version-specific policy variant (e.g. "my-policy#9.6")
// by Kibana's version-specific policy assignment task. Enrollment API keys are only ever
// bound to the base policy, so the enrolling agent presents the base policy ID while the
// stored agent document carries the versioned one. The replace must compare base policy
// IDs, otherwise the agent can never re-enroll after its container/pod is recreated.
func TestEnrollWithAgentIDExistingActive_VersionedPolicy(t *testing.T) {
	ctx := t.Context()
	rb := &rollback.Rollback{}
	zlog := zerolog.Logger{}
	agentID := "1234"
	replaceToken := "replace_token"
	var pbkdf2Cfg config.PBKDF2
	pbkdf2Cfg.InitDefaults()
	replaceHash, err := hashReplaceToken(replaceToken, pbkdf2Cfg)
	require.NoError(t, err)
	req := &EnrollRequest{
		Type: "PERMANENT",
		Id:   &agentID,
		Metadata: EnrollMetadata{
			UserProvided: []byte("{}"),
			Local:        []byte("{}"),
		},
		ReplaceToken: &replaceToken,
	}
	verCon := mustBuildConstraints("8.9.0")
	cfg := &config.Server{}
	cfg.InitDefaults()
	c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
	bulker := ftesting.NewMockBulk()
	et, _ := NewEnrollerT(verCon, cfg, bulker, c)

	// Agent document carries the version-specific policy ID; the enrollment key is
	// bound to the base policy.
	source := fmt.Sprintf(`{"active":true,"agent":{"id":"1234","version":"8.9.0"},"type":"PERMANENT","policy_id":"my-policy#9.6","replace_token":"%s"}`, replaceHash)
	bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&bulk.MgetResponseItem{Found: true, Source: []byte(source)}, nil)
	bulker.On("APIKeyRead", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKeyMetadata{ID: "1234"}, nil)
	bulker.On("APIKeyInvalidate", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
	bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		&apikey.APIKey{
			ID:  "1234",
			Key: "1234",
		}, nil)
	bulker.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
		nil)
	resp, err := et._enroll(ctx, rb, zlog, req, "my-policy", []string{}, "8.9.0")
	if err != nil {
		t.Fatalf("enroll should have succeeded for versioned policy with base enrollment key, got: %v", err)
	}

	if resp.Action != "created" {
		t.Fatal("enroll failed")
	}
	if resp.Item.Id != agentID {
		t.Fatalf("agent ID should have been %s (not %s)", agentID, resp.Item.Id)
	}

	doc := replaceUpdateDoc(t, bulker)
	assert.Equal(t, "my-policy", doc[dl.FieldPolicyBaseID])
	assert.NotContains(t, doc, dl.FieldUpgradedAt)
}

func TestEnrollWithAgentIDExistingActive_UpgradedAt(t *testing.T) {
	tests := []struct {
		name            string
		storedVersion   string
		enrollVersion   string
		useReplaceToken bool
		wantUpgradedAt  bool
	}{
		{
			name:            "version change stamps upgraded_at",
			storedVersion:   "8.9.0",
			enrollVersion:   "9.0.0",
			useReplaceToken: true,
			wantUpgradedAt:  true,
		},
		{
			name:            "downgrade stamps upgraded_at",
			storedVersion:   "9.0.0",
			enrollVersion:   "8.9.0",
			useReplaceToken: true,
			wantUpgradedAt:  true,
		},
		{
			name:            "same version does not stamp upgraded_at",
			storedVersion:   "8.9.0",
			enrollVersion:   "8.9.0",
			useReplaceToken: true,
			wantUpgradedAt:  false,
		},
		{
			name:            "enrollment-id re-enrollment without replace token does not stamp upgraded_at",
			storedVersion:   "8.9.0",
			enrollVersion:   "9.0.0",
			useReplaceToken: false,
			wantUpgradedAt:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			rb := &rollback.Rollback{}
			zlog := zerolog.Logger{}
			verCon := mustBuildConstraints("9.0.0")
			cfg := &config.Server{}
			cfg.InitDefaults()
			c, _ := cache.New(config.Cache{NumCounters: 100, MaxCost: 100000})
			bulker := ftesting.NewMockBulk()
			et, _ := NewEnrollerT(verCon, cfg, bulker, c)

			var req *EnrollRequest
			var source string
			if tt.useReplaceToken {
				agentID := "1234"
				replaceToken := "replace_token"
				var pbkdf2Cfg config.PBKDF2
				pbkdf2Cfg.InitDefaults()
				replaceHash, err := hashReplaceToken(replaceToken, pbkdf2Cfg)
				require.NoError(t, err)
				req = &EnrollRequest{
					Type: "PERMANENT",
					Id:   &agentID,
					Metadata: EnrollMetadata{
						UserProvided: []byte("{}"),
						Local:        []byte("{}"),
					},
					ReplaceToken: &replaceToken,
				}
				source = fmt.Sprintf(`{"active":true,"agent":{"id":"1234","version":"%s"},"type":"PERMANENT","policy_id":"my-policy","replace_token":"%s"}`, tt.storedVersion, replaceHash)
				bulker.On("ReadRaw", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(
					&bulk.MgetResponseItem{Found: true, Source: []byte(source)}, nil)
				bulker.On("APIKeyRead", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&apikey.APIKeyMetadata{ID: "1234"}, nil)
				bulker.On("APIKeyInvalidate", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
			} else {
				enrollmentID := "enrollment-123"
				req = &EnrollRequest{
					Type:         "PERMANENT",
					EnrollmentId: &enrollmentID,
					Metadata: EnrollMetadata{
						UserProvided: []byte("{}"),
						Local:        []byte("{}"),
					},
				}
				// Agent found by enrollment-id has already checked in, so it is not deleted.
				source = fmt.Sprintf(`{"active":true,"agent":{"id":"existing-id","version":"%s"},"type":"PERMANENT","policy_id":"my-policy","enrollment_id":"enrollment-123","last_checkin":"2024-01-01T00:00:00Z"}`, tt.storedVersion)
				bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&es.ResultT{
					Hits: []es.HitT{{ID: "1234", Index: dl.FleetAgents, Source: []byte(source)}},
				}, nil)
			}

			bulker.On("APIKeyCreate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(&apikey.APIKey{ID: "1234", Key: "1234"}, nil)
			bulker.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)

			resp, err := et._enroll(ctx, rb, zlog, req, "my-policy", []string{}, tt.enrollVersion)
			require.NoError(t, err)
			assert.Equal(t, "created", resp.Action)

			doc := replaceUpdateDoc(t, bulker)
			if tt.wantUpgradedAt {
				assert.Contains(t, doc, dl.FieldUpgradedAt)
				assert.NotEmpty(t, doc[dl.FieldUpgradedAt])
			} else {
				assert.NotContains(t, doc, dl.FieldUpgradedAt)
			}
		})
	}
}

func TestEnrollerT_retrieveStaticTokenEnrollmentToken(t *testing.T) {
	bulkerBuilder := func(policies ...model.Policy) func() bulk.Bulk {
		return func() bulk.Bulk {
			bulker := ftesting.NewMockBulk()

			hits := make([]es.HitT, 0, len(policies))
			for _, p := range policies {
				b, _ := json.Marshal(p)
				hits = append(hits, es.HitT{
					Source: b,
				})
			}
			res := &es.ResultT{
				Hits: hits,
			}
			bulker.On("Search", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(res, nil)
			return bulker
		}
	}
	type fields struct {
		staticPolicyTokens config.StaticPolicyTokens
		bulker             func() bulk.Bulk
	}
	type args struct {
		enrollmentAPIKey *apikey.APIKey
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		want    *model.EnrollmentAPIKey
		wantErr bool
	}{
		{
			name: "disabled",
			fields: fields{
				staticPolicyTokens: config.StaticPolicyTokens{
					Enabled: false,
				},
				bulker: bulkerBuilder(),
			},
			args: args{
				enrollmentAPIKey: &apikey.APIKey{},
			},
			want:    nil,
			wantErr: false,
		},
		{
			name: "found in es",
			fields: fields{
				staticPolicyTokens: config.StaticPolicyTokens{
					Enabled: true,
					PolicyTokens: []config.PolicyToken{
						{
							TokenKey: "abcdefg",
							PolicyID: "dummy-policy",
						},
					},
				},
				bulker: bulkerBuilder(model.Policy{
					PolicyID: "dummy-policy",
				}),
			},
			args: args{
				enrollmentAPIKey: &apikey.APIKey{
					Key: "abcdefg",
				},
			},
			want: &model.EnrollmentAPIKey{
				APIKey:   "abcdefg",
				Active:   true,
				PolicyID: "dummy-policy",
			},
			wantErr: false,
		},
		{
			name: "policy not found",
			fields: fields{
				staticPolicyTokens: config.StaticPolicyTokens{
					Enabled: true,
					PolicyTokens: []config.PolicyToken{
						{
							TokenKey: "abcdefg",
							PolicyID: "dummy-policy",
						},
					},
				},
				bulker: bulkerBuilder(),
			},
			args: args{
				enrollmentAPIKey: &apikey.APIKey{
					Key: "abcdefg",
				},
			},
			want:    &model.EnrollmentAPIKey{},
			wantErr: true,
		},
		{
			name: "empty policy id",
			fields: fields{
				staticPolicyTokens: config.StaticPolicyTokens{
					Enabled: true,
					PolicyTokens: []config.PolicyToken{
						{
							TokenKey: "abcdefg",
							PolicyID: "",
						},
					},
				},
				// The mock has no Search expectation so a search for the default policy fails the test.
				bulker: func() bulk.Bulk { return ftesting.NewMockBulk() },
			},
			args: args{
				enrollmentAPIKey: &apikey.APIKey{
					Key: "abcdefg",
				},
			},
			want:    nil,
			wantErr: true,
		},
		{
			name: "static token not found",
			fields: fields{
				staticPolicyTokens: config.StaticPolicyTokens{
					Enabled: true,
					PolicyTokens: []config.PolicyToken{
						{
							TokenKey: "abcdefg",
							PolicyID: "dummy-policy",
						},
					},
				},
				bulker: bulkerBuilder(),
			},
			args: args{
				enrollmentAPIKey: &apikey.APIKey{
					Key: "idonotexists",
				},
			},
			want:    nil,
			wantErr: false, // Should not error as we want to search this in DB
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			et := &EnrollerT{
				cfg: &config.Server{
					StaticPolicyTokens: tt.fields.staticPolicyTokens,
				},
				bulker: tt.fields.bulker(),
			}
			got, err := et.retrieveStaticTokenEnrollmentToken(context.Background(), zerolog.Logger{}, tt.args.enrollmentAPIKey)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPolicyBaseID(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"my-policy#9.2", "my-policy"},
		{"my-policy#9.2.1", "my-policy"},
		{"my-policy", "my-policy"},
		{"my-policy#", "my-policy"},
		{"#versioned", ""},
		{"a#b#c", "a#b"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.want, policyBaseID(tt.input))
		})
	}
}

func TestCreateFleetAgentVersionConflictSucceeds(t *testing.T) {
	bulker := ftesting.NewMockBulk()
	bulker.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return("", es.ErrElasticVersionConflict)

	err := createFleetAgent(t.Context(), bulker, "test-agent-id", model.Agent{}, false)
	assert.NoError(t, err)
}

func assertSyncEnrollParams(t *testing.T, req *http.Request) {
	t.Helper()
	require.Equal(t, "create", req.URL.Query().Get("op_type"), "op_type must be create to prevent duplicate documents")
	require.Equal(t, "wait_for", req.URL.Query().Get("refresh"), "refresh must be wait_for so the document is visible before the response is sent")
}

func TestCreateFleetAgentSyncWrite(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		wantErr bool
	}{
		{
			name:   "a conflict response is a success",
			status: http.StatusConflict,
		},
		{
			name:    "a server error response is an error",
			status:  http.StatusInternalServerError,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mt := &MockTransport{}
			mt.RoundTripFn = func(req *http.Request) (*http.Response, error) {
				assertSyncEnrollParams(t, req)
				return syncEnrollResponse(tt.status), nil
			}
			cli, err := elasticsearch.New(
				elasticsearch.WithTransportOptions(elastictransport.WithTransport(mt)),
			)
			require.NoError(t, err)

			bulker := ftesting.NewMockBulk()
			bulker.On("Client").Return(cli)

			err = createFleetAgent(t.Context(), bulker, "test-agent-id", model.Agent{}, true)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// recordSyncEnrollBody reads the request body and appends it to bodies so tests can
// assert the same document is replayed on every retry attempt.
func recordSyncEnrollBody(t *testing.T, req *http.Request, bodies *[][]byte) {
	t.Helper()
	b, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	*bodies = append(*bodies, b)
}

// requireSameBodies asserts that every recorded body is non-empty and identical.
func requireSameBodies(t *testing.T, bodies [][]byte) {
	t.Helper()
	require.NotEmpty(t, bodies)
	require.NotEmpty(t, bodies[0], "request body must not be empty")
	for i, b := range bodies[1:] {
		require.Equal(t, string(bodies[0]), string(b), "request body on attempt %d must match the first attempt", i+2)
	}
}

// enrollTimeoutErr is a transport timeout, like the response header timeout.
type enrollTimeoutErr struct{}

func (enrollTimeoutErr) Error() string   { return "net/http: timeout awaiting response headers" }
func (enrollTimeoutErr) Timeout() bool   { return true }
func (enrollTimeoutErr) Temporary() bool { return true }

// newEnrollESClient returns a client with the same timeout retry policy as production.
func newEnrollESClient(t *testing.T, mt *MockTransport, maxRetries int) *elasticsearch.Client {
	t.Helper()
	cfg := &config.Config{Output: config.Output{Elasticsearch: config.Elasticsearch{
		Protocol:       "http",
		Hosts:          []string{"localhost:9200"},
		MaxRetries:     maxRetries,
		MaxConnPerHost: 128,
		Timeout:        90 * time.Second,
	}}}
	cli, err := es.NewClient(t.Context(), cfg, false,
		es.NewConfigOption(elasticsearch.WithTransportOptions(elastictransport.WithTransport(mt))),
	)
	require.NoError(t, err)
	return cli
}

func syncEnrollResponse(status int) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(`{}`)),
		Header:     http.Header{"X-Elastic-Product": []string{"Elasticsearch"}},
	}
}

func TestCreateFleetAgentSyncWriteTimeoutIsRetried(t *testing.T) {
	tests := []struct {
		name        string
		finalStatus int
	}{
		{
			name:        "a conflict response after a timeout is a success",
			finalStatus: http.StatusConflict,
		},
		{
			name:        "a created response after a timeout is a success",
			finalStatus: http.StatusCreated,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const agentID = "test-agent-id"
			calls := 0
			var bodies [][]byte
			mt := &MockTransport{}
			mt.RoundTripFn = func(req *http.Request) (*http.Response, error) {
				assertSyncEnrollParams(t, req)
				require.Contains(t, req.URL.Path, agentID, "agent UUID must be the same on every attempt")
				recordSyncEnrollBody(t, req, &bodies)
				calls++
				if calls == 1 {
					return nil, enrollTimeoutErr{}
				}
				return syncEnrollResponse(tt.finalStatus), nil
			}
			bulker := ftesting.NewMockBulk()
			bulker.On("Client").Return(newEnrollESClient(t, mt, 5))

			err := createFleetAgent(t.Context(), bulker, agentID, model.Agent{}, true)
			require.NoError(t, err)
			require.Equal(t, 2, calls, "expected exactly two transport calls")
			requireSameBodies(t, bodies)
		})
	}
}

func TestCreateFleetAgentSyncWriteTimeoutsExhaustClientRetries(t *testing.T) {
	const agentID = "test-agent-id"
	const maxRetries = 2
	calls := 0
	var bodies [][]byte
	mt := &MockTransport{}
	mt.RoundTripFn = func(req *http.Request) (*http.Response, error) {
		assertSyncEnrollParams(t, req)
		require.Contains(t, req.URL.Path, agentID, "agent UUID must be the same on every attempt")
		recordSyncEnrollBody(t, req, &bodies)
		calls++
		return nil, enrollTimeoutErr{}
	}
	bulker := ftesting.NewMockBulk()
	bulker.On("Client").Return(newEnrollESClient(t, mt, maxRetries))

	err := createFleetAgent(t.Context(), bulker, agentID, model.Agent{}, true)
	require.Error(t, err)
	require.Equal(t, 1+maxRetries, calls, "createFleetAgent must not add attempts on top of the client's retry budget")
	requireSameBodies(t, bodies)
}

func TestCreateFleetAgentSyncWriteNonTimeoutErrorNotRetried(t *testing.T) {
	calls := 0
	mt := &MockTransport{}
	mt.RoundTripFn = func(req *http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("unexpected EOF")
	}
	bulker := ftesting.NewMockBulk()
	bulker.On("Client").Return(newEnrollESClient(t, mt, 5))

	err := createFleetAgent(t.Context(), bulker, "test-agent-id", model.Agent{}, true)
	require.Error(t, err)
	require.Equal(t, 1, calls)
}

func TestCreateFleetAgentSyncWriteCallerGaveUpNotRetried(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	mt := &MockTransport{}
	mt.RoundTripFn = func(req *http.Request) (*http.Response, error) {
		calls++
		cancel()
		return nil, enrollTimeoutErr{}
	}
	bulker := ftesting.NewMockBulk()
	bulker.On("Client").Return(newEnrollESClient(t, mt, 5))

	err := createFleetAgent(ctx, bulker, "test-agent-id", model.Agent{}, true)
	require.Error(t, err)
	require.Equal(t, 1, calls)
}

func TestValidateEnrollRequest(t *testing.T) {
	t.Run("invalid json", func(t *testing.T) {
		req, err := validateRequest(context.Background(), strings.NewReader("not a json"))
		assert.Equal(t, "Bad request: unable to decode enroll request: invalid character 'o' in literal null (expecting 'u')", err.Error())
		assert.Nil(t, req)
	})
	t.Run("fips attribute in local metadata", func(t *testing.T) {
		req, err := validateRequest(context.Background(), strings.NewReader(`{"type": "PERMANENT", "metadata": {"local": {"elastic": {"agent": {"fips": true, "snapshot": false}}}}}`))
		assert.NoError(t, err)
		assert.Equal(t, PERMANENT, req.Type)
		assert.Equal(t, json.RawMessage(`{"elastic": {"agent": {"fips": true, "snapshot": false}}}`), req.Metadata.Local)
	})
}

func TestCheckAgent(t *testing.T) {
	errRead := errors.New("network down")
	indexMissing := &es.ErrElastic{
		Status: http.StatusNotFound,
		Type:   "index_not_found_exception",
		Reason: "missing index [.fleet-agents]",
	}
	shardFailed := &es.ErrElastic{
		Status: http.StatusInternalServerError,
		Type:   "failed_shard_exception",
		Reason: "shard unavailable",
	}

	tests := []struct {
		name      string
		source    []byte
		readErr   error
		wantAgent model.Agent
		wantErr   error
	}{
		{
			name:   "active agent is returned",
			source: []byte(`{"active":true,"policy_id":"policy-1"}`),
			wantAgent: model.Agent{
				ESDocument: model.ESDocument{Id: "agent-1"},
				Active:     true,
				PolicyID:   "policy-1",
			},
		},
		{
			name:   "missing agent is treated as absent",
			source: nil,
		},
		{
			name:    "missing agents index is treated as absent",
			readErr: indexMissing,
			wantErr: nil,
		},
		{
			name:    "shard failure is propagated",
			readErr: shardFailed,
			wantErr: shardFailed,
		},
		{
			name:    "transport error is propagated",
			readErr: errRead,
			wantErr: errRead,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bulker := ftesting.NewMockBulk()
			var item *bulk.MgetResponseItem
			readErr := tt.readErr
			if readErr == nil {
				if tt.source != nil {
					item = &bulk.MgetResponseItem{Found: true, Source: tt.source}
				} else {
					readErr = es.ErrElasticNotFound
				}
			}
			bulker.On("ReadRaw", mock.Anything, dl.FleetAgents, "agent-1", mock.Anything).
				Return(item, readErr)

			et := &EnrollerT{bulker: bulker}
			got, err := et._checkAgent(t.Context(), zerolog.Nop(), "agent-1")
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Zero(t, got)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantAgent, got)
		})
	}
}

func TestCheckAgentInactiveAgentIsDeleted(t *testing.T) {
	bulker := ftesting.NewMockBulk()
	bulker.On("ReadRaw", mock.Anything, dl.FleetAgents, "agent-1", mock.Anything).
		Return(&bulk.MgetResponseItem{Found: true, Source: []byte(`{"active":false}`)}, nil)
	bulker.On("Delete", mock.Anything, dl.FleetAgents, "agent-1", mock.Anything).Return(nil)

	et := &EnrollerT{bulker: bulker}
	got, err := et._checkAgent(t.Context(), zerolog.Nop(), "agent-1")
	require.NoError(t, err)
	assert.Zero(t, got)
	bulker.AssertExpectations(t)
}
