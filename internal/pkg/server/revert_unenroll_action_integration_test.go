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
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/hashicorp/go-cleanhttp"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/api"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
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

	// Give the UNENROLL and REVERT_UNENROLL actions distinct, increasing
	// created_at timestamps so the episode-token (uninstall_transition_at)
	// record-and-compare path is exercised: the REVERT_UNENROLL must be created
	// after the UNENROLL to be accepted as its reversal.
	unenrollTS := time.Now().UTC().Format(time.RFC3339)
	revertTS := time.Now().Add(1 * time.Hour).UTC().Format(time.RFC3339)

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
	logActionDocument(t, ctx, srv, unenrollActionID)
	AgentAck(t, ctx, srv, gotUnenrollID, resp.Item.Id, resp.Item.AccessApiKey)
	logAgentDocument(t, ctx, srv, resp.Item.Id)
	AssertAgentPendingUninstall(t, ctx, srv, resp.Item.Id)
	AssertAgentUninstallTransitionAt(t, ctx, srv, resp.Item.Id, unenrollTS)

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
	logActionDocument(t, ctx, srv, revertActionID)
	AgentAck(t, ctx, srv, gotRevertID, resp.Item.Id, resp.Item.AccessApiKey)
	logAgentDocument(t, ctx, srv, resp.Item.Id)
	AssertAgentUnenrollReverted(t, ctx, srv, resp.Item.Id)
	AssertAgentUninstallTransitionAt(t, ctx, srv, resp.Item.Id, revertTS)

	t.Log("Checkin again; the agent receives its policy with a fresh Elasticsearch output key")
	// CheckinWithBodyToken asserts the POLICY_CHANGE carries a non-empty default
	// output api_key; comparing the key ID with the initial one below proves the
	// key invalidated on unenroll was regenerated. The policy_resend marker is
	// still set at this point: it is cleared only when the agent acknowledges the
	// policy, so a lost response keeps forcing the resend.
	_, policyActionID, _ := CheckinWithBodyToken(t, ctx, srv, resp.Item.Id, resp.Item.AccessApiKey, false, "POLICY_CHANGE", uninstallableCheckinBody(revertAckToken))
	resentKeyID := defaultOutputAPIKeyID(t, ctx, srv, resp.Item.Id)
	require.NotEmpty(t, resentKeyID, "expected the re-sent policy to carry a default output key")
	require.NotEqual(t, initialKeyID, resentKeyID, "expected the output key revoked on unenroll to be regenerated, not reused")

	t.Log("Ack the policy; Fleet Server clears the resend marker once the agent confirms it applied the re-sent policy")
	AgentAck(t, ctx, srv, policyActionID, resp.Item.Id, resp.Item.AccessApiKey)
	AssertAgentPolicyResendCleared(t, ctx, srv, resp.Item.Id)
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

// Test_Agent_Revert_Unenroll_Action_LogstashOnly verifies that the
// policy_resend marker alone forces the policy resend after a REVERT_UNENROLL.
// The agent has only a Logstash output and every check-in reports the current
// policy ID and revision, so nothing but the marker can trigger the resend. The
// marker keeps forcing it on each check-in until the agent acknowledges the
// re-sent policy.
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

	t.Log("Checkin reporting the current policy; without the marker no policy is sent")
	ackToken := revertCheckinLongPoll(t, ctx, srv, agentID, key, "", policyID, rev)

	unenrollTS := time.Now().UTC().Format(time.RFC3339)
	revertTS := time.Now().Add(1 * time.Hour).UTC().Format(time.RFC3339)

	t.Log("Create, deliver and ack the UNENROLL action")
	unenrollActionID := uuid.Must(uuid.NewV4()).String()
	CreateActionDocument(t, ctx, srv, model.Action{
		Agents:     []string{agentID},
		Timestamp:  unenrollTS,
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
		Timestamp:  revertTS,
		Expiration: time.Now().Add(2000 * time.Hour).Format(time.RFC3339),
		ActionID:   revertActionID,
		Type:       string(api.REVERTUNENROLL),
	})
	action, ackToken = revertCheckin(t, ctx, srv, agentID, key, ackToken, policyID, rev)
	require.Equal(t, revertActionID, action.Id, "expected to receive the created REVERT_UNENROLL action")
	AgentAck(t, ctx, srv, action.Id, agentID, key)
	AssertAgentUnenrollReverted(t, ctx, srv, agentID)

	t.Log("Checkin reporting the current policy; the marker forces the resend")
	first, _ := revertCheckin(t, ctx, srv, agentID, key, ackToken, policyID, rev)
	require.Equal(t, api.POLICYCHANGE, first.Type, "expected the policy to be re-sent")

	t.Log("Checkin again without acknowledging; the marker still forces the resend")
	second, _ := revertCheckin(t, ctx, srv, agentID, key, ackToken, policyID, rev)
	require.Equal(t, api.POLICYCHANGE, second.Type, "expected the policy to be re-sent until it is acknowledged")
	require.Equal(t, first.Id, second.Id, "expected both resends to carry the same episode-tagged action ID")

	t.Log("Ack the re-sent policy; Fleet Server clears the marker")
	AgentAck(t, ctx, srv, second.Id, agentID, key)
	AssertAgentPolicyResendCleared(t, ctx, srv, agentID)
}

// revertCheckinBody is a check-in body that reports the policy the agent runs,
// with the ack_token from the previous response when non-empty.
func revertCheckinBody(t *testing.T, ackToken, policyID string, rev int64) []byte {
	t.Helper()
	req := map[string]any{
		"status":              "online",
		"message":             "checkin ok",
		"agent_policy_id":     policyID,
		"policy_revision_idx": rev,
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

// revertCheckin sends a check-in reporting the policy the agent runs and
// returns its single action and the response's ack_token.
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

// revertCheckinLongPoll sends a check-in reporting the policy the agent runs
// and asserts it stays open because no action or policy is due. It returns the
// ack_token unchanged.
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

// logActionDocument logs the action document as a search returns it (the raw
// _source and the decoded dl.FindAction result) to diagnose a missing
// created_at when the action is acknowledged.
func logActionDocument(t *testing.T, ctx context.Context, srv *tserver, actionID string) {
	t.Helper()

	cli := srv.bulker.Client()
	res, err := cli.Search(
		cli.Search.WithContext(ctx),
		cli.Search.WithIndex(dl.FleetActions),
		cli.Search.WithBody(strings.NewReader(fmt.Sprintf(`{"query":{"term":{"action_id":%q}}}`, actionID))),
	)
	if err != nil {
		t.Logf("diagnostics: search for action %s failed: %v", actionID, err)
	} else {
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		t.Logf("diagnostics: %s search for action %s: status=%s body=%s", dl.FleetActions, actionID, res.Status(), body)
	}

	actions, err := dl.FindAction(ctx, srv.bulker, actionID)
	if err != nil {
		t.Logf("diagnostics: dl.FindAction(%s) failed: %v", actionID, err)
		return
	}
	for i, a := range actions {
		t.Logf("diagnostics: dl.FindAction(%s)[%d]: id=%s type=%s @timestamp=%q", actionID, i, a.Id, a.Type, a.Timestamp)
	}
	if len(actions) == 0 {
		t.Logf("diagnostics: dl.FindAction(%s) found no action", actionID)
	}
}

// logAgentDocument logs the raw agent document to diagnose its pending-uninstall
// and episode-token fields after an acknowledgement.
func logAgentDocument(t *testing.T, ctx context.Context, srv *tserver, agentID string) {
	t.Helper()

	res, err := srv.bulker.Client().Get(dl.FleetAgents, agentID)
	if err != nil {
		t.Logf("diagnostics: get agent %s failed: %v", agentID, err)
		return
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	t.Logf("diagnostics: agent document %s: status=%s body=%s", agentID, res.Status(), body)
}

// AssertAgentUnenrollReverted reads the agent document and asserts it has left
// the pending-uninstall state after a REVERT_UNENROLL ack: it stays active,
// uninstall_pending and uninstall_pending_since are cleared, and the
// policy_resend marker is set so the next check-in re-sends the policy.
func AssertAgentUnenrollReverted(t *testing.T, ctx context.Context, srv *tserver, agentID string) {
	t.Helper()

	agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
	require.NoError(t, err)
	require.True(t, agent.Active, "expected agent to remain active after REVERT_UNENROLL")
	require.False(t, agent.UninstallPending, "expected uninstall_pending to be cleared after REVERT_UNENROLL")
	require.Empty(t, agent.UninstallPendingSince, "expected uninstall_pending_since to be cleared after REVERT_UNENROLL")
	require.True(t, agent.PolicyResend, "expected policy_resend to be set so the next check-in re-sends the policy")
}

// AssertAgentUninstallTransitionAt asserts that the agent's episode token
// (uninstall_transition_at) equals the expected action created_at, confirming
// the acknowledged UNENROLL/REVERT_UNENROLL action's timestamp was recorded.
func AssertAgentUninstallTransitionAt(t *testing.T, ctx context.Context, srv *tserver, agentID, expected string) {
	t.Helper()

	agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
	require.NoError(t, err)
	require.Equal(t, expected, agent.UninstallTransitionAt,
		"expected uninstall_transition_at to record the acknowledged action's created_at")
}

// AssertAgentPolicyResendCleared asserts the policy_resend marker has been
// cleared, which happens once the agent acknowledges the re-sent policy.
func AssertAgentPolicyResendCleared(t *testing.T, ctx context.Context, srv *tserver, agentID string) {
	t.Helper()

	agent, err := dl.GetAgent(ctx, srv.bulker, agentID)
	require.NoError(t, err)
	require.False(t, agent.PolicyResend, "expected policy_resend to be cleared once the agent acknowledged the re-sent policy")
}
