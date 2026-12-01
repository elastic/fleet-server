// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/rs/zerolog"
	"go.elastic.co/apm/v2"

	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/logger/ecs"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
)

// An UPGRADE action result is recorded from the check-in upgrade_details once the outcome of the
// upgrade is known, instead of from the UPGRADE ack (elastic/fleet-server#8274).

// upgradeRetryGrace is added to the agent-reported retry_until to tolerate clock skew between the
// agent and Fleet Server.
const upgradeRetryGrace = time.Minute

// upgradeOutcome is how an upgrade ended, as recorded on its action result.
type upgradeOutcome struct {
	errMsg   string // empty for a successful upgrade
	rollback bool   // the agent reported UPG_ROLLBACK
}

// errorFor returns the error to record for the UPGRADE action. UPG_ROLLBACK is a failure when the
// agent rolled an upgrade back by itself (e.g. the watch failed), but it is the successful
// outcome of an action that asked for the rollback.
func (o upgradeOutcome) errorFor(action *model.Action) string {
	if o.rollback && action != nil && isRollbackAction(*action) {
		return ""
	}
	return o.errMsg
}

// isRollbackAction reports whether the UPGRADE action asks the agent to roll back (data.rollback).
func isRollbackAction(action model.Action) bool {
	var data struct {
		Rollback bool `json:"rollback"`
	}
	if err := json.Unmarshal(action.Data, &data); err != nil {
		return false
	}
	return data.Rollback
}

// upgradeFailureIsFinal reports whether a UPG_FAILED check-in is the final outcome of the upgrade.
// The agent reports UPG_FAILED for each failed download attempt and keeps retrying until
// metadata.retry_until, without clearing it when the retries are exhausted. A failure is therefore
// final once retry_until has passed; with no retry_until (every non-download failure) it is final
// at once. The decision uses the check-in alone, so any Fleet Server instance reaches the same one.
func upgradeFailureIsFinal(m *UpgradeDetails_Metadata, now time.Time) bool {
	if m == nil {
		return true
	}
	meta, err := m.AsUpgradeMetadataDownloading()
	if err != nil || meta.RetryUntil == nil || meta.RetryUntil.IsZero() {
		return true
	}
	return now.After(meta.RetryUntil.Add(upgradeRetryGrace))
}

// checkinRecordsUpgradeResult reports whether the stored upgrade_details track the action, so that
// its result is recorded from the check-in upgrade_details and an ack without an error needs no
// write. An upgrade stored as UPG_SCHEDULED or UPG_REQUESTED has not progressed, and the agent only
// acks it when it ended without doing so (e.g. an upgrade to the current version, which reports no
// upgrade_details afterwards), so nothing else would record its result. Canceling a scheduled
// upgrade never acks it.
func checkinRecordsUpgradeResult(ud *model.UpgradeDetails, actionID string) bool {
	if ud == nil || ud.ActionID != actionID {
		return false
	}
	switch ud.State {
	case string(UpgradeDetailsStateUPGSCHEDULED), string(UpgradeDetailsStateUPGREQUESTED):
		return false
	}
	return true
}

// noDetailsOutcome decides what to record for the stored upgrade of an agent that checked in
// without upgrade_details; ver is non-empty when the agent's version changed.
//   - A stored UPG_WATCHING, or a changed version, means the upgrade completed: a success.
//   - A stored UPG_FAILED or UPG_ROLLBACK whose upgrade_started_at is still set has no result yet
//     (creating it failed when it was reported, see processUpgradeDetails), so it is recorded now,
//     with the error_msg or reason stored in the details (a generic error without them). Once the
//     result exists upgrade_started_at is cleared and nothing more is recorded.
//   - Any other stored state, e.g. UPG_SCHEDULED after the agent dropped the queued upgrade on a
//     cancel action, never ran: nothing is recorded.
func noDetailsOutcome(agent *model.Agent, ver string) (outcome upgradeOutcome, record bool) {
	unsettled := agent.UpgradeStartedAt != ""
	var stored model.Metadata
	if m := agent.UpgradeDetails.Metadata; m != nil {
		stored = *m
	}
	switch agent.UpgradeDetails.State {
	case string(UpgradeDetailsStateUPGFAILED):
		errMsg := stored.ErrorMsg
		if errMsg == "" {
			errMsg = "upgrade failed"
		}
		return upgradeOutcome{errMsg: errMsg}, unsettled
	case string(UpgradeDetailsStateUPGROLLBACK):
		return upgradeOutcome{errMsg: rollbackMessage(stored.Reason), rollback: true}, unsettled
	case string(UpgradeDetailsStateUPGWATCHING):
		return upgradeOutcome{}, true
	}
	return upgradeOutcome{}, ver != ""
}

// versionIsOnlyEvidence reports whether, for an agent that checked in without upgrade_details, the
// change of the agent's version (ver is non-empty) is the only sign that the stored upgrade
// completed. The other states are decided from the stored state, and so do not depend on seeing the
// version change again; see noDetailsOutcome.
func versionIsOnlyEvidence(ud *model.UpgradeDetails, ver string) bool {
	switch ud.State {
	case string(UpgradeDetailsStateUPGFAILED), string(UpgradeDetailsStateUPGROLLBACK), string(UpgradeDetailsStateUPGWATCHING):
		return false
	}
	return ver != ""
}

// rollbackError builds the action result error for a UPG_ROLLBACK state from metadata.reason, e.g.
// "upgrade rolled back: watch failed". UPG_ROLLBACK carries no error_msg.
func rollbackError(m *UpgradeDetails_Metadata) string {
	if m == nil {
		return rollbackMessage("")
	}
	raw, err := m.MarshalJSON()
	if err != nil {
		return rollbackMessage("")
	}
	var meta struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return rollbackMessage("")
	}
	return rollbackMessage(meta.Reason)
}

// rollbackMessage is the action result error for a rolled back upgrade, with the reason if known.
func rollbackMessage(reason string) string {
	const msg = "upgrade rolled back"
	if reason == "" {
		return msg
	}
	return msg + ": " + reason
}

// createUpgradeResult creates the UPGRADE action result for the agent (no refresh, an existing
// result is not an error). It returns the UPGRADE action, nil if it was not found.
func (ct *CheckinT) createUpgradeResult(ctx context.Context, agent *model.Agent, actionID string, outcome upgradeOutcome) (*model.Action, error) {
	span, ctx := apm.StartSpan(ctx, "Create upgrade result", "update")
	span.Context.SetLabel("action_id", actionID)
	span.Context.SetLabel("agent_id", agent.Agent.ID)
	defer span.End()

	// Always read the action from Elasticsearch: the action cache only retains the action ID and
	// type, so a cache hit would not provide the namespaces the result must carry. This runs once,
	// when the outcome is known, so the extra read is cheap. The action ID can be shared by several
	// action documents (the batches of a bulk upgrade), so ask for the one addressed to this agent.
	actions, err := dl.FindActionForAgent(ctx, ct.bulker, actionID, agent.Id)
	if err != nil {
		return nil, fmt.Errorf("unable to find upgrade action %q: %w", actionID, err)
	}
	var action *model.Action
	if len(actions) > 0 {
		action = &actions[0]
	} else {
		zerolog.Ctx(ctx).Warn().Str(ecs.ActionID, actionID).Str(ecs.AgentID, agent.Agent.ID).Msg("upgrade action not found, creating result without namespaces")
	}

	result := model.ActionResult{
		ActionID: actionID,
		AgentID:  agent.Id,
		Error:    outcome.errorFor(action),
	}
	if action != nil {
		result.Namespaces = action.Namespaces
	}
	return action, dl.CreateActionResult(ctx, ct.bulker, result)
}

// upgradeStartedAtBelongsTo reports whether the agent's upgrade_started_at belongs to the action
// (or to an older one), and so may be cleared once the action's outcome is recorded. A newer value
// belongs to a later upgrade that was scheduled while the agent still reports this action's
// upgrade_details, and must be kept. upgrade_started_at carries no action id, but Kibana writes the
// same timestamp to it and to the action's @timestamp, so the two can be compared without any state
// or Fleet Server clock. When either cannot be read, the value is treated as belonging to the
// action, so an agent cannot be left showing as updating.
func upgradeStartedAtBelongsTo(startedAt string, action *model.Action) bool {
	if startedAt == "" || action == nil {
		return true
	}
	started, err := time.Parse(time.RFC3339, startedAt)
	if err != nil {
		return true
	}
	created, err := time.Parse(time.RFC3339, action.Timestamp)
	if err != nil {
		return true
	}
	return !started.After(created)
}
