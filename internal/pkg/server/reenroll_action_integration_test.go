// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/api"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
)

// Test_Agent_Reenroll_Action verifies the Fleet Server side of the REENROLL
// action, which undoes an UNENROLL while the agent is still pending uninstall.
// The agent is unenrolled (entering the pending-uninstall state), then receives
// and acknowledges a payload-free REENROLL: Fleet Server clears the
// pending-uninstall state and, on the next check-in, re-sends the policy with a
// freshly minted Elasticsearch output key so the agent resumes normal operation.
// It follows the same pattern as Test_Agent_Uninstall_Action.
func Test_Agent_Reenroll_Action(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	srv, err := startTestServer(t, ctx, policyData)
	require.NoError(t, err)

	t.Log("Enroll agent (advertising the uninstallable capability)")
	resp := EnrollAgent(t, ctx, srv, uninstallableEnrollBody)
	defer func() {
		if err := srv.bulker.Delete(ctx, dl.FleetAgents, resp.Item.Id); err != nil {
			t.Log("could not clean up agent")
		}
	}()

	// Consume the initial POLICY_CHANGE action produced on the first checkin.
	initialActionID := AgentCheckinWithBody(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, uninstallableCheckinBody(""))
	AgentAck(t, ctx, srv, initialActionID, resp.Item.Id, resp.Item.AccessApiKey)

	// Give the UNENROLL and REENROLL actions distinct, increasing created_at
	// timestamps so the episode-token (uninstall_transition_at) record-and-compare
	// path is exercised: the REENROLL must be created after the UNENROLL to be
	// accepted as its reversal.
	unenrollTS := time.Now().UTC().Format(time.RFC3339)
	reenrollTS := time.Now().Add(1 * time.Hour).UTC().Format(time.RFC3339)

	t.Log("Create UNENROLL action (first step of the remote-uninstall flow)")
	unenrollActionID := uuid.Must(uuid.NewV4()).String()
	CreateActionDocument(t, ctx, srv, model.Action{
		Agents:     []string{resp.Item.Id},
		Timestamp:  unenrollTS,
		Expiration: time.Now().Add(2000 * time.Hour).Format(time.RFC3339),
		ActionID:   unenrollActionID,
		Type:       string(api.UNENROLL),
	})

	t.Log("Checkin so that the agent receives the UNENROLL action")
	_, gotUnenrollID, unenrollAckToken := CheckinWithBodyToken(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, false, string(api.UNENROLL), uninstallableCheckinBody(""))
	require.Equal(t, unenrollActionID, gotUnenrollID, "expected to receive the created UNENROLL action")

	t.Log("Ack the UNENROLL action; the agent enters the pending-uninstall state")
	AgentAck(t, ctx, srv, gotUnenrollID, resp.Item.Id, resp.Item.AccessApiKey)
	AssertAgentPendingUninstall(t, ctx, srv, resp.Item.Id)
	AssertAgentUninstallTransitionAt(t, ctx, srv, resp.Item.Id, unenrollTS)

	t.Log("Create REENROLL action (payload-free)")
	reenrollActionID := uuid.Must(uuid.NewV4()).String()
	CreateActionDocument(t, ctx, srv, model.Action{
		Agents:     []string{resp.Item.Id},
		Timestamp:  reenrollTS,
		Expiration: time.Now().Add(2000 * time.Hour).Format(time.RFC3339),
		ActionID:   reenrollActionID,
		Type:       string(api.REENROLL),
	})

	t.Log("Checkin so that the pending-uninstall agent receives the REENROLL action")
	// Send the ack_token from the UNENROLL check-in so the action cursor advances
	// past the UNENROLL and only the REENROLL is returned.
	_, gotReenrollID, reenrollAckToken := CheckinWithBodyToken(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, false, string(api.REENROLL), uninstallableCheckinBody(unenrollAckToken))
	require.Equal(t, reenrollActionID, gotReenrollID, "expected to receive the created REENROLL action")

	t.Log("Ack the REENROLL action; Fleet Server clears the pending-uninstall state")
	AgentAck(t, ctx, srv, gotReenrollID, resp.Item.Id, resp.Item.AccessApiKey)
	AssertAgentReenrolled(t, ctx, srv, resp.Item.Id)
	AssertAgentUninstallTransitionAt(t, ctx, srv, resp.Item.Id, reenrollTS)

	t.Log("Checkin again; the re-enrolled agent receives its policy with a fresh Elasticsearch output key")
	// CheckinWithBodyToken asserts the POLICY_CHANGE carries a non-empty default
	// output api_key, i.e. the key invalidated on unenroll was regenerated. The
	// policy_resend marker is still set at this point: it is cleared only when the
	// agent acknowledges the policy, so a lost response keeps forcing the resend.
	_, policyActionID, _ := CheckinWithBodyToken(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, false, "POLICY_CHANGE", uninstallableCheckinBody(reenrollAckToken))

	t.Log("Ack the policy; Fleet Server clears the resend marker once the agent confirms it applied the re-sent policy")
	AgentAck(t, ctx, srv, policyActionID, resp.Item.Id, resp.Item.AccessApiKey)
	AssertAgentPolicyResendCleared(t, ctx, srv, resp.Item.Id)
}

// AssertAgentReenrolled reads the agent document and asserts it has left the
// pending-uninstall state after a REENROLL ack: it stays active, uninstall_pending
// and uninstall_pending_since are cleared, and the policy_resend marker is set so
// the next check-in re-sends the policy.
func AssertAgentReenrolled(t *testing.T, ctx context.Context, srv *tserver, agentID string) {
	t.Helper()

	res, err := srv.bulker.Client().Get(".fleet-agents", agentID)
	require.NoError(t, err)
	defer res.Body.Close()
	require.Falsef(t, res.IsError(), "expected agent document %q to exist, got status %s", agentID, res.Status())

	var getAgentRes GetAgentResponse
	require.NoError(t, json.NewDecoder(res.Body).Decode(&getAgentRes))
	require.True(t, getAgentRes.Agent.Active, "expected agent to remain active after REENROLL")
	require.False(t, getAgentRes.Agent.UninstallPending, "expected uninstall_pending to be cleared after REENROLL")
	require.Empty(t, getAgentRes.Agent.UninstallPendingSince, "expected uninstall_pending_since to be cleared after REENROLL")
	require.True(t, getAgentRes.Agent.PolicyResend, "expected policy_resend to be set so the next check-in re-sends the policy")
}

// AssertAgentUninstallTransitionAt asserts that the agent's episode token
// (uninstall_transition_at) equals the expected action created_at, confirming the
// acknowledged UNENROLL/REENROLL action's timestamp was recorded.
func AssertAgentUninstallTransitionAt(t *testing.T, ctx context.Context, srv *tserver, agentID, expected string) {
	t.Helper()

	res, err := srv.bulker.Client().Get(".fleet-agents", agentID)
	require.NoError(t, err)
	defer res.Body.Close()
	require.Falsef(t, res.IsError(), "expected agent document %q to exist, got status %s", agentID, res.Status())

	var getAgentRes GetAgentResponse
	require.NoError(t, json.NewDecoder(res.Body).Decode(&getAgentRes))
	require.Equal(t, expected, getAgentRes.Agent.UninstallTransitionAt,
		"expected uninstall_transition_at to record the acknowledged action's created_at")
}

// AssertAgentPolicyResendCleared asserts the policy_resend marker has been
// cleared, which happens once the agent acknowledges the re-sent policy.
func AssertAgentPolicyResendCleared(t *testing.T, ctx context.Context, srv *tserver, agentID string) {
	t.Helper()

	res, err := srv.bulker.Client().Get(".fleet-agents", agentID)
	require.NoError(t, err)
	defer res.Body.Close()
	require.Falsef(t, res.IsError(), "expected agent document %q to exist, got status %s", agentID, res.Status())

	var getAgentRes GetAgentResponse
	require.NoError(t, json.NewDecoder(res.Body).Decode(&getAgentRes))
	require.False(t, getAgentRes.Agent.PolicyResend, "expected policy_resend to be cleared once the agent acknowledged the re-sent policy")
}
