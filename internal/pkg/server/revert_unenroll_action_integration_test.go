// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/hashicorp/go-cleanhttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/api"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
)

// Test_Agent_Revert_Unenroll_Action verifies the Fleet Server side of the
// REVERT_UNENROLL action, which undoes an UNENROLL while the agent is still
// pending uninstall. The agent is unenrolled (entering the pending-uninstall
// state), then receives and acknowledges a payload-free REVERT_UNENROLL: Fleet
// Server clears the pending-uninstall state and, on the next check-in, re-sends
// the policy with a freshly minted Elasticsearch output key so the agent
// resumes normal operation. It follows the same pattern as
// Test_Agent_Uninstall_Action.
func Test_Agent_Revert_Unenroll_Action(t *testing.T) {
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
	initialKeyID := defaultOutputAPIKeyID(t, ctx, srv, resp.Item.Id)
	require.NotEmpty(t, initialKeyID, "expected the initial policy to mint a default output key")
	agent, err := dl.GetAgent(ctx, srv.bulker, resp.Item.Id)
	require.NoError(t, err)
	policyID, rev := agent.PolicyID, agent.PolicyRevisionIdx

	// Give the REVERT_UNENROLL an @timestamp before the UNENROLL's, as if the
	// Kibana instance that created it had a clock behind: the transitions are
	// ordered by the action documents' _seq_no, so the REVERT_UNENROLL, created
	// after the UNENROLL, must still be accepted as its reversal.
	unenrollTS := time.Now().UTC().Format(time.RFC3339)
	revertTS := time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)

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
	AssertAgentUninstallTransitionSeqNo(t, ctx, srv, resp.Item.Id, unenrollActionID)
	ftesting.VerifyAPIKeyInvalidated(t, ctx, ftesting.LocalESURL(), initialKeyID, true)

	t.Log("Create REVERT_UNENROLL action (payload-free)")
	revertActionID := uuid.Must(uuid.NewV4()).String()
	CreateActionDocument(t, ctx, srv, model.Action{
		Agents:     []string{resp.Item.Id},
		Timestamp:  revertTS,
		Expiration: time.Now().Add(2000 * time.Hour).Format(time.RFC3339),
		ActionID:   revertActionID,
		Type:       string(api.REVERTUNENROLL),
	})

	t.Log("Checkin so that the pending-uninstall agent receives the REVERT_UNENROLL action")
	// Send the ack_token from the UNENROLL check-in so the action cursor advances
	// past the UNENROLL and only the REVERT_UNENROLL is returned.
	_, gotRevertID, revertAckToken := CheckinWithBodyToken(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, false, string(api.REVERTUNENROLL), uninstallableCheckinBody(unenrollAckToken))
	require.Equal(t, revertActionID, gotRevertID, "expected to receive the created REVERT_UNENROLL action")

	t.Log("Ack the REVERT_UNENROLL action; Fleet Server clears the pending-uninstall state")
	AgentAck(t, ctx, srv, gotRevertID, resp.Item.Id, resp.Item.AccessApiKey)
	AssertAgentUnenrollReverted(t, ctx, srv, resp.Item.Id)
	AssertAgentUninstallTransitionSeqNo(t, ctx, srv, resp.Item.Id, revertActionID)

	t.Log("Checkin again; the agent receives its policy with a fresh Elasticsearch output key")
	// CheckinWithBodyToken asserts the POLICY_CHANGE carries a non-empty default
	// output api_key; comparing the key ID with the initial one below proves the
	// key invalidated on unenroll was regenerated.
	_, policyActionID, _ := CheckinWithBodyToken(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, false, "POLICY_CHANGE", uninstallableCheckinBody(revertAckToken))
	resentKeyID := defaultOutputAPIKeyID(t, ctx, srv, resp.Item.Id)
	require.NotEmpty(t, resentKeyID, "expected the re-sent policy to carry a default output key")
	require.NotEqual(t, initialKeyID, resentKeyID, "expected the output key revoked on unenroll to be regenerated, not reused")
	ftesting.VerifyAPIKeyInvalidated(t, ctx, ftesting.LocalESURL(), resentKeyID, false)

	t.Log("Ack the policy; Fleet Server ignores it until the agent reports the policy")
	AgentAck(t, ctx, srv, policyActionID, resp.Item.Id, resp.Item.AccessApiKey)
	AssertAgentUnenrollReverted(t, ctx, srv, resp.Item.Id)

	t.Log("Checkin reporting the re-sent policy; Fleet Server records the policy revision")
	revertCheckinLongPoll(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, revertAckToken, policyID, rev)
	AssertAgentPolicyRevisionRecorded(t, ctx, srv, resp.Item.Id, rev)
}

// logstashOnlyPolicyData is a policy whose only output is Logstash, so the agent
// has no Elasticsearch output key and the check-in missing-key recovery never
// forces a policy resend.
var logstashOnlyPolicyData = model.PolicyData{
	Outputs: map[string]map[string]any{
		"default": {
			"type":  "logstash",
			"hosts": []string{"localhost:5044"},
		},
	},
	OutputPermissions: json.RawMessage(`{"default": {}}`),
	Inputs: []map[string]any{{
		"type": "fleet-server",
	}},
}

// Test_Agent_Revert_Unenroll_Action_LogstashOnly verifies that the policy
// revision reset alone forces the policy resend after a REVERT_UNENROLL. The
// agent has only a Logstash output, so no missing output key can trigger the
// resend. Like the agent, the check-ins report the policy before the unenroll
// and after the agent stores the re-sent policy, and report none in between.
// The resend repeats until the agent reports the policy, without any
// acknowledgement of it, and a delayed retry of the policy ack from before the
// unenroll does not stop it.
func Test_Agent_Revert_Unenroll_Action_LogstashOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	srv, err := startTestServer(t, ctx, logstashOnlyPolicyData)
	require.NoError(t, err)

	t.Log("Enroll agent (advertising the uninstallable capability)")
	resp := EnrollAgent(t, ctx, srv, uninstallableEnrollBody)
	agentID, key := resp.Item.Id, resp.Item.AccessApiKey
	defer func() {
		if err := srv.bulker.Delete(ctx, dl.FleetAgents, agentID); err != nil {
			t.Log("could not clean up agent")
		}
	}()

	// Consume the initial POLICY_CHANGE action produced on the first checkin.
	initialActionID := AgentCheckinWithBody(t, ctx, srv, agentID, key, uninstallableCheckinBody(""))
	AgentAck(t, ctx, srv, initialActionID, agentID, key)

	agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
	require.NoError(t, err)
	policyID, rev := agent.PolicyID, agent.PolicyRevisionIdx
	require.NotZero(t, rev, "expected the initial policy ack to record the policy revision")

	t.Log("Checkin reporting the current policy; no policy is sent")
	ackToken := revertCheckinLongPoll(t, ctx, srv, agentID, key, "", policyID, rev)

	t.Log("Create, deliver and ack the UNENROLL action")
	unenrollActionID := uuid.Must(uuid.NewV4()).String()
	CreateActionDocument(t, ctx, srv, model.Action{
		Agents:     []string{agentID},
		Expiration: time.Now().Add(2000 * time.Hour).Format(time.RFC3339),
		ActionID:   unenrollActionID,
		Type:       string(api.UNENROLL),
	})
	action, ackToken := revertCheckin(t, ctx, srv, agentID, key, ackToken, policyID, rev)
	require.Equal(t, unenrollActionID, action.Id, "expected to receive the created UNENROLL action")
	AgentAck(t, ctx, srv, action.Id, agentID, key)
	AssertAgentPendingUninstall(t, ctx, srv, agentID)

	t.Log("Create, deliver and ack the REVERT_UNENROLL action")
	revertActionID := uuid.Must(uuid.NewV4()).String()
	CreateActionDocument(t, ctx, srv, model.Action{
		Agents:     []string{agentID},
		Expiration: time.Now().Add(2000 * time.Hour).Format(time.RFC3339),
		ActionID:   revertActionID,
		Type:       string(api.REVERTUNENROLL),
	})
	// The agent stores the UNENROLL in place of the policy, so it reports no
	// policy from here on until it stores the re-sent one.
	action, ackToken = revertCheckin(t, ctx, srv, agentID, key, ackToken, "", 0)
	require.Equal(t, revertActionID, action.Id, "expected to receive the created REVERT_UNENROLL action")
	AgentAck(t, ctx, srv, action.Id, agentID, key)
	AssertAgentUnenrollReverted(t, ctx, srv, agentID)

	t.Log("Retry the policy ack from before the unenroll; it does not restore the revision")
	AgentAck(t, ctx, srv, initialActionID, agentID, key)
	AssertAgentUnenrollReverted(t, ctx, srv, agentID)

	t.Log("Checkin reporting no policy; the revision reset forces the resend")
	first, _ := revertCheckin(t, ctx, srv, agentID, key, ackToken, "", 0)
	require.Equal(t, api.POLICYCHANGE, first.Type, "expected the policy to be re-sent")

	t.Log("Checkin again reporting no policy, as after a lost response; the resend repeats")
	second, _ := revertCheckin(t, ctx, srv, agentID, key, ackToken, "", 0)
	require.Equal(t, api.POLICYCHANGE, second.Type, "expected the policy to be re-sent until the agent reports it")
	require.Equal(t, first.Id, second.Id)

	t.Log("Checkin reporting the re-sent policy without acknowledging it; no policy is sent and the revision is recorded")
	revertCheckinLongPoll(t, ctx, srv, agentID, key, ackToken, policyID, rev)
	AssertAgentPolicyRevisionRecorded(t, ctx, srv, agentID, rev)
}

// revertCheckinBody is a check-in body with the ack_token from the previous
// response when non-empty. It reports the policy the agent runs when policyID
// is non-empty, and no policy otherwise.
func revertCheckinBody(t *testing.T, ackToken, policyID string, rev int64) []byte {
	t.Helper()
	req := map[string]any{
		"status":  "online",
		"message": "checkin ok",
	}
	if policyID != "" {
		req["agent_policy_id"] = policyID
		req["policy_revision_idx"] = rev
	}
	if ackToken != "" {
		req["ack_token"] = ackToken
	}
	body, err := json.Marshal(req)
	require.NoError(t, err)
	return body
}

func doRevertCheckin(ctx context.Context, srv *tserver, agentID, key string, body []byte) (api.CheckinResponse, error) {
	var checkinResp api.CheckinResponse
	req, err := http.NewRequestWithContext(ctx, "POST", srv.buildURL(agentID, "checkin"), bytes.NewReader(body))
	if err != nil {
		return checkinResp, err
	}
	req.Header.Set("Authorization", "ApiKey "+key)
	req.Header.Set("User-Agent", "elastic agent "+serverVersion)
	req.Header.Set("Content-Type", "application/json")
	res, err := cleanhttp.DefaultClient().Do(req)
	if err != nil {
		return checkinResp, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return checkinResp, fmt.Errorf("unexpected checkin status %d", res.StatusCode)
	}
	return checkinResp, json.NewDecoder(res.Body).Decode(&checkinResp)
}

// revertCheckin sends a check-in (see revertCheckinBody) and returns its single
// action and the response's ack_token.
func revertCheckin(t *testing.T, ctx context.Context, srv *tserver, agentID, key, ackToken, policyID string, rev int64) (api.Action, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	checkinResp, err := doRevertCheckin(ctx, srv, agentID, key, revertCheckinBody(t, ackToken, policyID, rev))
	require.NoError(t, err, "expected the checkin to return an action at once")
	require.Len(t, checkinResp.Actions, 1, "expected exactly one action")
	if checkinResp.AckToken != nil {
		ackToken = *checkinResp.AckToken
	}
	return checkinResp.Actions[0], ackToken
}

// revertCheckinLongPoll sends a check-in (see revertCheckinBody) and asserts
// it stays open because no action or policy is due. It returns the ack_token
// unchanged.
func revertCheckinLongPoll(t *testing.T, ctx context.Context, srv *tserver, agentID, key, ackToken, policyID string, rev int64) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	checkinResp, err := doRevertCheckin(ctx, srv, agentID, key, revertCheckinBody(t, ackToken, policyID, rev))
	if errors.Is(err, context.DeadlineExceeded) {
		return ackToken
	}
	require.NoError(t, err)
	require.Failf(t, "expected the checkin to long poll", "got actions: %v", checkinResp.Actions)
	return ackToken
}

// defaultOutputAPIKeyID returns the API key ID of the agent's default output
// recorded on the agent document, or "" when there is none.
func defaultOutputAPIKeyID(t *testing.T, ctx context.Context, srv *tserver, agentID string) string {
	t.Helper()
	agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
	require.NoError(t, err)
	if out, ok := agent.Outputs["default"]; ok && out != nil {
		return out.APIKeyID
	}
	return ""
}

// AssertAgentUnenrollReverted reads the agent document and asserts it has left
// the pending-uninstall state after a REVERT_UNENROLL ack: it stays active,
// uninstall_pending and uninstall_pending_since are cleared, and
// policy_revision_idx is reset so the check-ins re-send the policy.
func AssertAgentUnenrollReverted(t *testing.T, ctx context.Context, srv *tserver, agentID string) {
	t.Helper()

	agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
	require.NoError(t, err)
	require.True(t, agent.Active, "expected agent to remain active after REVERT_UNENROLL")
	require.False(t, agent.UninstallPending, "expected uninstall_pending to be cleared after REVERT_UNENROLL")
	require.Empty(t, agent.UninstallPendingSince, "expected uninstall_pending_since to be cleared after REVERT_UNENROLL")
	require.Zero(t, agent.PolicyRevisionIdx, "expected policy_revision_idx to be reset so the check-ins re-send the policy")
}

// AssertAgentUninstallTransitionSeqNo asserts that the agent's episode token
// (uninstall_transition_seq_no) equals the _seq_no of the given action's
// document addressed to the agent, confirming the acknowledged
// UNENROLL/REVERT_UNENROLL was recorded.
func AssertAgentUninstallTransitionSeqNo(t *testing.T, ctx context.Context, srv *tserver, agentID, actionID string) {
	t.Helper()

	seqNo, err := dl.FindActionSeqNoForAgent(ctx, srv.bulker, actionID, agentID)
	require.NoError(t, err)
	agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
	require.NoError(t, err)
	require.Equal(t, seqNo, agent.UninstallTransitionSeqNo,
		"expected uninstall_transition_seq_no to record the acknowledged action's _seq_no")
}

// AssertAgentPolicyRevisionRecorded asserts the agent document records the
// policy revision the agent reported at check-in. Check-in writes are
// buffered, so it waits for the write to land.
func AssertAgentPolicyRevisionRecorded(t *testing.T, ctx context.Context, srv *tserver, agentID string, rev int64) {
	t.Helper()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
		require.NoError(c, err)
		assert.Equal(c, rev, agent.PolicyRevisionIdx, "expected the reported policy revision to be recorded")
	}, 30*time.Second, 500*time.Millisecond)
}
