// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package bulk

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/elastic/elastic-transport-go/v8/elastictransport"
	"github.com/elastic/go-elasticsearch/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newExtendedAPIWithStatus(t *testing.T, status int, body string) *ExtendedAPI {
	t.Helper()
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		h := make(http.Header)
		h.Set("X-Elastic-Product", "Elasticsearch")
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     h,
		}, nil
	})
	cli, err := elasticsearch.New(
		elasticsearch.WithAddresses("http://localhost:9200"),
		elasticsearch.WithTransportOptions(elastictransport.WithTransport(rt)),
	)
	require.NoError(t, err)
	return &ExtendedAPI{Client: cli}
}

func TestExtendedAPIRead_NotFound_ReturnsSentinel(t *testing.T) {
	api := newExtendedAPIWithStatus(t, http.StatusNotFound, `{"error":{"reason":"No secret with id [abc]"}}`)
	_, err := api.Read(t.Context(), "abc")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrSecretNotFound), "expected ErrSecretNotFound, got: %v", err)
}

func TestExtendedAPIRead_ServerError_ReturnsGenericError(t *testing.T) {
	api := newExtendedAPIWithStatus(t, http.StatusInternalServerError, `{"error":"internal"}`)
	_, err := api.Read(t.Context(), "abc")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrSecretNotFound))
}

func TestExtendedAPIRead_Success(t *testing.T) {
	api := newExtendedAPIWithStatus(t, http.StatusOK, `{"value":"my-secret-value"}`)
	resp, err := api.Read(t.Context(), "abc")
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, "my-secret-value", resp.Value)
}

func TestExtendedAPIDelete_NotFound_ReturnsSentinel(t *testing.T) {
	api := newExtendedAPIWithStatus(t, http.StatusNotFound, `{"error":{"reason":"No secret with id [abc]"}}`)
	err := api.Delete(t.Context(), "abc")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrSecretNotFound), "expected ErrSecretNotFound, got: %v", err)
}

func TestExtendedAPIDelete_ServerError_ReturnsGenericError(t *testing.T) {
	api := newExtendedAPIWithStatus(t, http.StatusInternalServerError, `{"error":"internal"}`)
	err := api.Delete(t.Context(), "abc")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrSecretNotFound))
}
