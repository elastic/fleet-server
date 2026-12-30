// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !integration

package es

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestErrorTranslation(t *testing.T) {
	testCases := []struct {
		Status          int
		Name            string
		Payload         []byte
		IsErrorExpected bool
		ExpectedType    string
		ExpectedReason  string
		ExpectedStatus  int
	}{
		{200, "ok error", []byte("this is ignored"), false, "", "", 0},
		{
			500,
			"nil error",
			nil,
			true,
			"",
			"",
			0,
		},
		{
			500,
			"empty error",
			[]byte{},
			true,
			"",
			"",
			0,
		},
		{
			500,
			"unknown error",
			[]byte("this will be unknown"),
			true,
			unknownErrorType,
			"this will be unknown",
			0,
		},
		{
			500,
			"version conflict error",
			[]byte("this will have elastic version conflict included"),
			true,
			versionConflictErrorType,
			"this will have elastic version conflict included",
			0,
		},
		{
			500,
			"elastic not found error",
			[]byte("this will have elastic not found included"),
			true,
			unknownErrorType,
			"this will have elastic not found included",
			0,
		},
		{
			500,
			"invalid body error",
			[]byte("this will have invalid body included"),
			true,
			unknownErrorType,
			"this will have invalid body included",
			0,
		},
		{
			500,
			"index not found error",
			[]byte("this will have index not found included"),
			true,
			indexNotFoundErrorType,
			"this will have index not found included",
			0,
		},
		{
			500,
			"timeout error",
			[]byte("this will have timeout included"),
			true,
			timeoutErrorType,
			"this will have timeout included",
			0,
		},
		{
			500,
			"not found error",
			[]byte("this will have generic not found included"),
			true,
			unknownErrorType,
			"this will have generic not found included",
			0,
		},
		{
			500,
			"timeout_exception error",
			[]byte("this will have timeout_exception included"),
			true,
			timeoutErrorType,
			"this will have timeout_exception included",
			0,
		},
		{
			500,
			"index_not_found_exception error",
			[]byte("this will have index_not_found_exception included"),
			true,
			indexNotFoundErrorType,
			"this will have index_not_found_exception included",
			0,
		},
		{
			500,
			"version_conflict_engine_exception error",
			[]byte("this will have version_conflict_engine_exception included"),
			true,
			versionConflictErrorType,
			"this will have version_conflict_engine_exception included",
			0,
		},
		{
			500,
			"detailed versioned conflict error",
			errorTinBytes(ErrorT{
				Type:   "version_conflict_engine_exception",
				Reason: "some reason",
			}),
			true,
			"version_conflict_engine_exception",
			"some reason",
			0,
		},
		{
			500,
			"detailed index not found error",
			errorTinBytes(ErrorT{
				Type:   "index_not_found_exception",
				Reason: "some reason",
			}),
			true,
			"index_not_found_exception",
			"some reason",
			0,
		},
		{
			500,
			"detailed timeout conflict error",
			errorTinBytes(ErrorT{
				Type:   "timeout_exception",
				Reason: "some reason",
			}),
			true,
			"timeout_exception",
			"some reason",
			0,
		},
		{
			404,
			"detailed index not found json",
			[]byte(`{
				"root_cause": [
				  {
					"type": "index_not_found_exception",
					"reason": "no such index [.fleet-actions]",
					"resource.type": "index_expression",
					"resource.id": ".fleet-actions",
					"index_uuid": "_na_",
					"index": ".fleet-actions"
				  }
				],
				"type": "index_not_found_exception",
				"reason": "no such index [.fleet-actions]",
				"resource.type": "index_expression",
				"resource.id": ".fleet-actions",
				"index_uuid": "_na_",
				"index": ".fleet-actions"
			  }`),
			true,
			indexNotFoundErrorType,
			`no such index [.fleet-actions]`,
			0,
		},
		{
			404,
			"index not found json",
			[]byte("IndexNotFoundException[no such index [.fleet-actions]]"),
			true,
			indexNotFoundErrorType,
			"IndexNotFoundException[no such index [.fleet-actions]]",
			0,
		},
		{
			http.StatusForbidden,
			"shard restoring error",
			[]byte("this will have shard_restoring_exception included"),
			true,
			shardRestoringErrorType,
			"this will have shard_restoring_exception included",
			0,
		},
		{
			http.StatusForbidden,
			"detailed shard restoring error",
			errorTinBytes(ErrorT{
				Type:   "shard_restoring_exception",
				Reason: "shard is being restored",
			}),
			true,
			shardRestoringErrorType,
			"shard is being restored",
			0,
		},
		{
			NoStatus,
			"rejected execution without status maps to 429",
			errorTinBytes(ErrorT{
				Type:   "es_rejected_execution_exception",
				Reason: "rejected",
			}),
			true,
			rejectedExecutionErrorType,
			"rejected",
			http.StatusTooManyRequests,
		},
		{
			NoStatus,
			"circuit breaking without status maps to 429",
			errorTinBytes(ErrorT{
				Type:   "circuit_breaking_exception",
				Reason: "[parent] Data too large",
			}),
			true,
			circuitBreakingErrorType,
			"[parent] Data too large",
			http.StatusTooManyRequests,
		},
		{
			NoStatus,
			"no shard available without status maps to 503",
			errorTinBytes(ErrorT{
				Type:   "no_shard_available_action_exception",
				Reason: "No shard available for [get [.fleet-agents][agent-1]]",
			}),
			true,
			noShardAvailableErrorType,
			"No shard available for [get [.fleet-agents][agent-1]]",
			http.StatusServiceUnavailable,
		},
		{
			NoStatus,
			"timeout without status maps to 429",
			errorTinBytes(ErrorT{
				Type:   "timeout_exception",
				Reason: "request timed out",
			}),
			true,
			timeoutErrorType,
			"request timed out",
			http.StatusTooManyRequests,
		},
		{
			NoStatus,
			"shard restoring without status maps to 403",
			errorTinBytes(ErrorT{
				Type:   "shard_restoring_exception",
				Reason: "shard is being restored",
			}),
			true,
			shardRestoringErrorType,
			"shard is being restored",
			http.StatusForbidden,
		},
		{
			NoStatus,
			"index closed without status maps to 400",
			errorTinBytes(ErrorT{
				Type:   "index_closed_exception",
				Reason: "closed",
			}),
			true,
			indexClosedErrorType,
			"closed",
			http.StatusBadRequest,
		},
		{
			NoStatus,
			"illegal argument without status maps to 400",
			errorTinBytes(ErrorT{
				Type:   "illegal_argument_exception",
				Reason: "Ids can't be empty",
			}),
			true,
			illegalArgumentErrorType,
			"Ids can't be empty",
			http.StatusBadRequest,
		},
		{
			NoStatus,
			"error caused by rejected execution without status maps to 429",
			[]byte(`{"type":"unmapped_exception","reason":"wrapped failure","caused_by":{"type":"es_rejected_execution_exception","reason":"rejected"}}`),
			true,
			"unmapped_exception",
			"wrapped failure",
			http.StatusTooManyRequests,
		},
		{
			NoStatus,
			"unmapped error type without status falls back to 500",
			errorTinBytes(ErrorT{
				Type:   "unmapped_exception",
				Reason: "some failure",
			}),
			true,
			"unmapped_exception",
			"some failure",
			http.StatusInternalServerError,
		},
		{
			NoStatus,
			"version conflict without status returns ErrElasticVersionConflict",
			errorTinBytes(ErrorT{
				Type:   "version_conflict_engine_exception",
				Reason: "conflict",
			}),
			true,
			versionConflictErrorType,
			"conflict",
			0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			err := TranslateError(tc.Status, tc.Payload)
			if !tc.IsErrorExpected {
				require.True(t, err == nil, "error not expected but returned")
				return
			}

			require.True(t, err != nil, "error is expected but not returned")

			if tc.ExpectedType == versionConflictErrorType {
				require.Equal(t, ErrElasticVersionConflict, err)
				return
			}
			elasticErr, ok := errors.AsType[*ErrElastic](err)
			require.True(t, ok, "elastic error is required")
			wantStatus := cmp.Or(tc.ExpectedStatus, tc.Status)
			require.Equal(t, wantStatus, elasticErr.Status)
			require.Equal(t, tc.ExpectedType, elasticErr.Type)
			require.Equal(t, tc.ExpectedReason, elasticErr.Reason)
			if tc.ExpectedType == shardRestoringErrorType {
				require.True(t, errors.Is(err, ErrShardRestoring))
			}
			if tc.ExpectedType == indexNotFoundErrorType {
				require.ErrorIs(t, err, ErrIndexNotFound)
			}
		})
	}
}

func errorTinBytes(e ErrorT) []byte {
	b, _ := json.Marshal(e)
	return b
}
