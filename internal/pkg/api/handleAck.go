// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miolini/datacounter"
	"github.com/rs/zerolog"
	"go.elastic.co/apm/module/apmhttp/v2"
	"go.elastic.co/apm/v2"

	"github.com/elastic/fleet-server/v7/internal/pkg/apikey"
	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/cache"
	"github.com/elastic/fleet-server/v7/internal/pkg/config"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/logger/ecs"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/policy"
	"github.com/elastic/fleet-server/v7/internal/pkg/secret"
	"github.com/elastic/fleet-server/v7/internal/pkg/smap"
)

const (
	TypeUnenroll  = "UNENROLL"
	TypeUpgrade   = "UPGRADE"
	TypeMigrate   = "MIGRATE"
	TypeUninstall = "UNINSTALL"
)

// ackResponseAction is the value of the action field in every AckResponse.
const ackResponseAction = "acks"

var (
	ErrUpdatingInactiveAgent = errors.New("updating inactive agent")
)

type HTTPError struct {
	Status int
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%d: %s", e.Status, http.StatusText(e.Status))
}

func NewAckResponse(size int) AckResponse {
	return AckResponse{
		Action: ackResponseAction,
		Errors: false,
		Items:  make([]AckResponseItem, size),
	}
}

func (a *AckResponse) setMessage(pos int, status int, message string) {
	if status != http.StatusOK {
		a.Errors = true
	}
	a.Items[pos].Status = status
	a.Items[pos].Message = &message
}

func (a *AckResponse) SetResult(pos int, status int) {
	a.setMessage(pos, status, http.StatusText(status))
}

func (a *AckResponse) SetError(pos int, err error) {
	if esErr, ok := errors.AsType[*es.ErrElastic](err); ok {
		a.setMessage(pos, esErr.Status, esErr.Reason)
	} else if errors.Is(err, bulk.ErrTooManyBulkDispatches) {
		a.SetResult(pos, http.StatusTooManyRequests)
	} else {
		a.SetResult(pos, http.StatusInternalServerError)
	}
}

type AckT struct {
	cfg   *config.Server
	bulk  bulk.Bulk
	cache cache.Cache
}

func NewAckT(cfg *config.Server, bulker bulk.Bulk, cache cache.Cache) *AckT {
	return &AckT{
		cfg:   cfg,
		bulk:  bulker,
		cache: cache,
	}
}

func (ack *AckT) handleAcks(zlog zerolog.Logger, w http.ResponseWriter, r *http.Request, id string) error {
	agent, err := authAgent(r, &id, ack.bulk, ack.cache)
	if err != nil {
		return err
	}
	zlog = zlog.With().Str(LogAccessAPIKeyID, agent.AccessAPIKeyID).Logger()
	ctx := zlog.WithContext(r.Context())
	r = r.WithContext(ctx)

	return ack.processRequest(zlog, w, r, agent)
}

func (ack *AckT) processRequest(zlog zerolog.Logger, w http.ResponseWriter, r *http.Request, agent *model.Agent) error {
	req, err := ack.validateRequest(zlog, w, r)
	if err != nil {
		return err
	}

	zlog = zlog.With().Int("nEvents", len(req.Events)).Logger()

	resp, err := ack.handleAckEvents(r.Context(), zlog, agent, req.Events)
	span, _ := apm.StartSpan(r.Context(), "response", "write")
	defer span.End()
	if err != nil {
		if herr, ok := errors.AsType[*HTTPError](err); ok {
			w.WriteHeader(herr.Status)
		} else {
			// Non-HTTP error will be handled at higher level
			return err
		}
	}

	// Always write response body even if the error HTTP status code was set
	data, err := json.Marshal(&resp)
	if err != nil {
		return fmt.Errorf("handleAcks marshal response: %w", err)
	}

	var nWritten int
	if nWritten, err = w.Write(data); err != nil {
		return err
	}

	cntAcks.bodyOut.Add(uint64(nWritten)) //nolint:gosec // disable G115

	return nil
}

func (ack *AckT) validateRequest(zlog zerolog.Logger, w http.ResponseWriter, r *http.Request) (*AckRequest, error) {
	span, _ := apm.StartSpan(r.Context(), "validateRequest", "validate")
	defer span.End()

	body := r.Body

	// Limit the size of the body to prevent malicious agent from exhausting RAM in server
	if ack.cfg.Limits.AckLimit.MaxBody > 0 {
		body = http.MaxBytesReader(w, body, ack.cfg.Limits.AckLimit.MaxBody)
	}
	readCounter := datacounter.NewReaderCounter(body)

	var req AckRequest
	dec := json.NewDecoder(readCounter)
	if err := dec.Decode(&req); err != nil {
		return nil, &BadRequestErr{msg: "unable to decode ack request", nextErr: err}
	}

	cntAcks.bodyIn.Add(readCounter.Count())
	zlog.Trace().Msg("Ack request")
	return &req, nil
}

func eventToActionResult(agentID, aType string, namespaces []string, ev AckRequest_Events_Item) (acr model.ActionResult) {
	switch aType {
	case string(REQUESTDIAGNOSTICS):
		event, _ := ev.AsDiagnosticsEvent()
		p, _ := json.Marshal(event.Data)
		return model.ActionResult{
			ActionID:   event.ActionId,
			AgentID:    agentID,
			Namespaces: namespaces,
			Data:       p,
			Error:      fromPtr(event.Error),
			Timestamp:  event.Timestamp.Format(time.RFC3339Nano),
		}
	case string(INPUTACTION):
		event, _ := ev.AsInputEvent()
		return model.ActionResult{
			ActionID:        event.ActionId,
			AgentID:         agentID,
			Namespaces:      namespaces,
			ActionInputType: event.ActionInputType,
			StartedAt:       event.StartedAt.Format(time.RFC3339Nano),
			CompletedAt:     event.CompletedAt.Format(time.RFC3339Nano),
			ActionData:      event.ActionData,
			ActionResponse:  event.ActionResponse,
			Error:           fromPtr(event.Error),
			Timestamp:       event.Timestamp.Format(time.RFC3339Nano),
		}
	default: // UPGRADE action acks are also handled by handelUpgrade (deprecated func)
		event, _ := ev.AsGenericEvent()
		return model.ActionResult{
			ActionID:   event.ActionId,
			Namespaces: namespaces,
			AgentID:    agentID,
			Error:      fromPtr(event.Error),
			Timestamp:  event.Timestamp.Format(time.RFC3339Nano),
		}
	}
}

// handleAckEvents can return:
// 1. AckResponse and nil error, when the whole request is successful
// 2. AckResponse and non-nil error, when the request items had errors
func (ack *AckT) handleAckEvents(ctx context.Context, zlog zerolog.Logger, agent *model.Agent, events []AckRequest_Events_Item) (AckResponse, error) {
	span, ctx := apm.StartSpan(ctx, "handleAckEvents", "process")
	defer span.End()
	var policyAcks []string

	var policyIdxs []int
	// invalidateIdxs collects acks that invalidate the agent's API keys and
	// deactivate it: terminal actions (MIGRATE, UNINSTALL) and UNENROLL acks from
	// agents that don't support the remote UNINSTALL flow (legacy behavior).
	// uninstallPendingIdxs collects UNENROLL acks from agents that do support it,
	// which instead keep the agent's access key and move it into the
	// pending-uninstall state so a follow-up UNINSTALL can still reach it, until a
	// later UNINSTALL finally invalidates it. (The agent itself enforces which
	// actions it accepts while awaiting uninstall; Fleet Server does not filter.)
	var invalidateIdxs []int
	var uninstallPendingIdxs []int
	// uninstallAcked records whether an UNINSTALL ack drove the terminal
	// invalidation, so uninstalled_at is written (distinguishing an uninstalled
	// agent from a plain unenrolled one).
	var uninstallAcked bool

	res := NewAckResponse(len(events))

	// Error collects the largest error HTTP Status code from all acked events
	httpErr := HTTPError{http.StatusOK}

	setResult := func(pos, status int) {
		if status > httpErr.Status {
			httpErr.Status = status
		}
		res.SetResult(pos, status)
	}

	setError := func(pos int, err error) {
		if esErr, ok := errors.AsType[*es.ErrElastic](err); ok {
			setResult(pos, esErr.Status)
		} else if errors.Is(err, bulk.ErrTooManyBulkDispatches) {
			setResult(pos, http.StatusTooManyRequests)
		} else {
			setResult(pos, http.StatusInternalServerError)
		}
		res.SetError(pos, err)
		e := apm.CaptureError(ctx, err)
		e.Send()
	}

	for n, ev := range events {
		event, _ := ev.AsGenericEvent()
		span, ctx := apm.StartSpan(ctx, "ackEvent", "process")
		span.Context.SetLabel("agent_id", agent.Agent.ID)
		span.Context.SetLabel("action_id", event.ActionId)
		log := zlog.With().
			Str(ecs.ActionID, event.ActionId).
			Str(ecs.AgentID, event.AgentId).
			Time("timestamp", event.Timestamp).
			Int("n", n).Logger()
		log.Info().Msg("ack event")

		// Check agent id mismatch
		if event.AgentId != "" && event.AgentId != agent.Id {
			log.Error().Msg("agent id mismatch")
			setResult(n, http.StatusBadRequest)
			span.End()
			continue
		}

		// Check if this is the policy change ack
		// The policy change acks are handled after actions
		if strings.HasPrefix(event.ActionId, "policy:") {
			if event.Error == nil {
				// only added if no error on action
				policyAcks = append(policyAcks, event.ActionId)
				policyIdxs = append(policyIdxs, n)
			}
			// Set OK status, this can be overwritten in case of the errors later when the policy change events acked
			setResult(n, http.StatusOK)
			span.End()
			continue
		}

		// Process non-policy change actions
		// Find matching action by action ID
		vSpan, vCtx := apm.StartSpan(ctx, "ackAction", "validate")
		action, ok := ack.cache.GetAction(event.ActionId)
		if !ok {
			// Find action by ID
			var err error
			action, err = dl.FindAction(vCtx, ack.bulk, event.ActionId)
			if errors.Is(err, dl.ErrNotFound) {
				// Set 404 if action is not found. The agent can retry it later.
				log.Error().Msg("no matching action")
				setResult(n, http.StatusNotFound)
				vSpan.End()
				span.End()
				continue
			}
			if err != nil {
				log.Error().Err(err).Msg("find action")
				setError(n, err)
				vSpan.End()
				span.End()
				continue
			}
			ack.cache.SetAction(action)
		}
		vSpan.End()

		if err := ack.handleActionResult(ctx, zlog, agent, action, ev); err != nil {
			setError(n, err)
		} else {
			setResult(n, http.StatusOK)

			// Only act once the action result has been recorded (this else branch)
			// and the agent did not report an error, so a failure to record the
			// result does not revoke keys or change the agent's state. This runs
			// after the ack event has been authenticated, so the agent's ack always
			// succeeds; only subsequent requests are affected.
			if event.Error == nil {
				switch action.Type {
				case TypeUnenroll:
					// UNENROLL is the first step of the remote-uninstall flow, but
					// only for agents that advertise UNINSTALL support (via the
					// "uninstallable" flag in their local_metadata). For those we keep
					// the agent's credentials and move it into the pending-uninstall
					// state so it can still receive the follow-up UNINSTALL (and its
					// CANCEL); it is finally invalidated when the UNINSTALL is acked.
					//
					// Agents that don't advertise support (older agents) keep the
					// legacy behavior: their credentials are invalidated immediately
					// on unenroll.
					if agentSupportsUninstall(log, agent) {
						uninstallPendingIdxs = append(uninstallPendingIdxs, n)
					} else {
						invalidateIdxs = append(invalidateIdxs, n)
					}
				case TypeMigrate, TypeUninstall:
					// Terminal: the agent is effectively gone, so invalidate its API
					// keys and mark it inactive.
					invalidateIdxs = append(invalidateIdxs, n)
					if action.Type == TypeUninstall {
						uninstallAcked = true
					}
				}
			}
		}
		span.End()
	}

	// Process policy acks
	if len(policyAcks) > 0 {
		if err := ack.handleAckForPolicyChange(ctx, zlog, agent, policyAcks...); err != nil {
			for _, idx := range policyIdxs {
				setError(idx, err)
			}
		}
	}

	// Process terminal (MIGRATE/UNINSTALL) acks: invalidate keys and deactivate.
	if len(invalidateIdxs) > 0 {
		if err := ack.handleUnenroll(ctx, zlog, agent, uninstallAcked); err != nil {
			zlog.Error().Err(err).Msg("handle unenroll event")
			for _, idx := range invalidateIdxs {
				setError(idx, err)
			}
		}
	}

	// Process UNENROLL acks: keep credentials, enter the pending-uninstall state.
	// Skip this when the same batch also contained a terminal transition
	// (MIGRATE/UNINSTALL): that takes precedence and already invalidated and
	// deactivated the agent, so setting uninstall_pending here would leave an
	// inactive agent incorrectly marked pending.
	if len(uninstallPendingIdxs) > 0 && len(invalidateIdxs) == 0 {
		if err := ack.handleUninstallPending(ctx, zlog, agent); err != nil {
			zlog.Error().Err(err).Msg("handle unenroll event (pending uninstall)")
			for _, idx := range uninstallPendingIdxs {
				setError(idx, err)
			}
		}
	}

	// Return both the data and error code
	if httpErr.Status > http.StatusOK {
		return res, &httpErr
	}
	return res, nil
}

func (ack *AckT) handleActionResult(ctx context.Context, zlog zerolog.Logger, agent *model.Agent, action model.Action, ev AckRequest_Events_Item) error {
	// Build span links for actions
	var links []apm.SpanLink
	if ack.bulk.HasTracer() && action.Traceparent != "" {
		traceCtx, err := apmhttp.ParseTraceparentHeader(action.Traceparent)
		if err != nil {
			zlog.Trace().Err(err).Msgf("Error parsing traceparent: %s %s", action.Traceparent, err)
		} else {
			links = []apm.SpanLink{
				{
					Trace: traceCtx.Trace,
					Span:  traceCtx.Span,
				},
			}
		}
	}

	span, ctx := apm.StartSpanOptions(ctx, fmt.Sprintf("Process action result %s", action.Type), "process", apm.SpanOptions{Links: links})
	span.Context.SetLabel("action_id", action.Id)
	span.Context.SetLabel("agent_id", agent.Agent.ID)
	defer span.End()

	// An UPGRADE ack that carries no error is a no-op when the stored upgrade_details already track
	// this action: the result is recorded from the check-in upgrade_details once the outcome is known.
	if action.Type == TypeUpgrade && checkinRecordsUpgradeResult(agent.UpgradeDetails, action.ActionID) {
		if event, err := ev.AsUpgradeEvent(); err == nil && event.Error == nil {
			zlog.Debug().Str(ecs.AgentID, agent.Agent.ID).Str(ecs.ActionID, action.Id).Msg("upgrade ack matches stored upgrade_details, no writes")
			return nil
		}
	}

	// Convert ack event to action result document
	acr := eventToActionResult(agent.Id, action.Type, action.Namespaces, ev)

	// Save action result document.
	if err := dl.CreateActionResult(ctx, ack.bulk, acr); err != nil {
		zlog.Error().Err(err).Str(ecs.AgentID, agent.Agent.ID).Str(ecs.ActionID, action.Id).Msg("create action result")
		return err
	}

	if action.Type == TypeUpgrade {
		event, _ := ev.AsUpgradeEvent()
		if err := ack.handleUpgrade(ctx, zlog, agent, event); err != nil {
			zlog.Error().Err(err).Str(ecs.AgentID, agent.Agent.ID).Str(ecs.ActionID, action.Id).Msg("handle upgrade event")
			return err
		}
	}

	return nil
}

func (ack *AckT) handleAckForPolicyChange(ctx context.Context, zlog zerolog.Logger, agent *model.Agent, actionIds ...string) error {
	span, ctx := apm.StartSpan(ctx, "ackPolicyChanges", "process")
	defer span.End()
	// If more than one, pick the winner;
	// 0) Correct policy id
	// 1) Highest revision number

	found := false
	currRev := agent.PolicyRevisionIdx
	vSpan, _ := apm.StartSpan(ctx, "checkPolicyActions", "validate")
	for _, a := range actionIds {
		rev, ok := policy.RevisionFromString(a)

		zlog.Debug().
			Str("agent.policyId", agent.PolicyID).
			Int64("agent.revisionIdx", currRev).
			Str("rev.policyId", rev.PolicyID).
			Int64(ecs.RevisionIdx, rev.RevisionIdx).
			Msg("ack policy revision")

		if ok && rev.PolicyID == agent.PolicyID && rev.RevisionIdx > currRev {
			found = true
			currRev = rev.RevisionIdx
		}
	}

	vSpan.End()
	if !found {
		return nil
	}

	for outputName, output := range agent.Outputs {
		if output.APIKeyID == "" && len(output.ToRetireAPIKeyIds) == 0 {
			continue
		}

		err := ack.updateAPIKey(ctx,
			zlog,
			agent.Id, agent.PolicyID, currRev,
			output.APIKeyID, output.PermissionsHash, output.ToRetireAPIKeyIds, outputName)
		if err != nil {
			return err
		}
	}

	err := ack.updateAgentDoc(ctx, zlog,
		agent.Id,
		currRev,
		agent.PolicyID)
	if err != nil {
		return err
	}

	return nil
}

func (ack *AckT) updateAPIKey(ctx context.Context,
	zlog zerolog.Logger,
	agentID, policyID string, revisionIdx int64,
	apiKeyID, permissionHash string,
	toRetireAPIKeyIDs []model.ToRetireAPIKeyIdsItems, outputName string) error {
	return updateAPIKey(ctx, zlog, ack.bulk, agentID, policyID, revisionIdx, apiKeyID, permissionHash, toRetireAPIKeyIDs, outputName)
}

func updateAPIKey(ctx context.Context,
	zlog zerolog.Logger,
	primaryBulk bulk.Bulk,
	agentID, policyID string, revisionIdx int64,
	apiKeyID, permissionHash string,
	toRetireAPIKeyIDs []model.ToRetireAPIKeyIdsItems, outputName string) error {
	// use output bulker if exists
	outBulk := primaryBulk
	if outputName != "" {
		outputBulk := primaryBulk.GetBulker(outputName)
		if outputBulk != nil {
			zlog.Debug().Str(ecs.PolicyOutputName, outputName).Msg("Using output bulker in updateAPIKey")
			outBulk = outputBulk
		}
	}
	if apiKeyID != "" {
		res, err := outBulk.APIKeyRead(ctx, apiKeyID, true)
		if err != nil {
			// Agent documents live on the primary cluster rather than the remote output cluster.
			if isAgentActive(ctx, zlog, primaryBulk, agentID) {
				zlog.Warn().
					Err(err).
					Str(LogAPIKeyID, apiKeyID).
					Str(ecs.PolicyOutputName, outputName).
					Msg("Failed to read API Key roles")
			} else {
				// race when API key was invalidated before acking
				zlog.Info().
					Err(err).
					Str(LogAPIKeyID, apiKeyID).
					Str(ecs.PolicyOutputName, outputName).
					Msg("Failed to read invalidated API Key roles")

				// prevents future checks
				return ErrUpdatingInactiveAgent
			}
		} else {
			clean, removedRolesCount, err := cleanRoles(res.RoleDescriptors)
			if err != nil {
				zlog.Error().
					Err(err).
					RawJSON("roles", res.RoleDescriptors).
					Str(LogAPIKeyID, apiKeyID).
					Msg("Failed to cleanup roles")
			} else if removedRolesCount > 0 {
				if err := outBulk.APIKeyUpdate(ctx, apiKeyID, permissionHash, clean); err != nil {
					zlog.Error().Err(err).RawJSON("roles", clean).Str(LogAPIKeyID, apiKeyID).Str(ecs.PolicyOutputName, outputName).Msg("Failed to update API Key")
				} else {
					zlog.Debug().
						Str("hash.sha256", permissionHash).
						Str(LogAPIKeyID, apiKeyID).
						RawJSON("roles", clean).
						Int("removedRoles", removedRolesCount).
						Str(ecs.PolicyOutputName, outputName).
						Msg("Updating agent record to pick up reduced roles.")
				}
			}
		}
	}

	// remove API keys that are no longer being used by the agent
	due := dueRetirementRecords(toRetireAPIKeyIDs, policyID, revisionIdx)
	invalidatedIDs := invalidateAPIKeys(ctx, zlog, primaryBulk, due, apiKeyID)
	deletedSecretIDs := deleteRetiredSecrets(ctx, zlog, primaryBulk, due)
	removeRetiredAPIKeyRecords(ctx, zlog, primaryBulk, agentID, outputName, due, invalidatedIDs, deletedSecretIDs)

	return nil
}

// removeRetiredAPIKeyRecords removes the retired records from [toRetireAPIKeyIDs]
func removeRetiredAPIKeyRecords(ctx context.Context,
	zlog zerolog.Logger,
	bulker bulk.Bulk,
	agentID, outputName string,
	toRetireAPIKeyIDs []model.ToRetireAPIKeyIdsItems,
	invalidatedIDs, deletedSecretIDs []string) {

	ids := make([]string, 0, len(toRetireAPIKeyIDs))
	for _, k := range toRetireAPIKeyIDs {
		if !slices.Contains(invalidatedIDs, k.ID) {
			continue
		}
		if k.SecretID != "" && !slices.Contains(deletedSecretIDs, k.SecretID) {
			continue
		}
		ids = append(ids, k.ID)
	}
	if len(ids) == 0 {
		return
	}

	//nolint:goconst // "source" is the Elasticsearch script field name; a constant would not make it clearer.
	body, err := json.Marshal(map[string]any{
		"script": map[string]any{
			"lang": "painless",
			"source": `def output = ctx._source.outputs?.get(params.output_name);
if (output != null && output.` + dl.FieldPolicyOutputToRetireAPIKeyIDs + ` != null) {
  output.` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `.removeIf(r -> params.ids.contains(r.id));
} else {
  ctx.op = 'noop';
}`,
			"params": map[string]any{
				"output_name": outputName,
				"ids":         ids,
			},
		},
	})
	if err != nil {
		zlog.Warn().Err(err).Strs("ids", ids).Str(ecs.PolicyOutputName, outputName).Msg("Failed to render update to remove retired API key records")
		return
	}
	if err := bulker.Update(ctx, dl.FleetAgents, agentID, body, bulk.WithRetryOnConflict(3)); err != nil {
		zlog.Warn().Err(err).Strs("ids", ids).Str(ecs.PolicyOutputName, outputName).Msg("Failed to remove retired API key records")
		return
	}
	zlog.Debug().Strs("ids", ids).Str(ecs.PolicyOutputName, outputName).Msg("Removed retired API key records")
}

// dueRetirementRecords returns the records of [toRetireAPIKeyIDs] whose key may be retired now
// that the agent has applied revisionIdx of policyID.
//
// A record is due when:
//   - it was parked by that policy at revisionIdx or earlier, or
//   - it was parked by another policy: callers only pass the policy the agent is assigned to,
//     so the agent has since been reassigned and the policy it runs no longer carries the key, or
//   - it predates the policy_id/revision_idx fields (both empty), in which case the previous
//     behaviour of retiring on any policy change is kept.
//
// The policy_revision_idx stored on the agent doc must not be used for this check: check-in
// writes are buffered and acks can arrive late, so it can lag behind what the agent runs.
func dueRetirementRecords(toRetireAPIKeyIDs []model.ToRetireAPIKeyIdsItems, policyID string, revisionIdx int64) []model.ToRetireAPIKeyIdsItems {
	due := make([]model.ToRetireAPIKeyIdsItems, 0, len(toRetireAPIKeyIDs))
	for _, k := range toRetireAPIKeyIDs {
		if k.PolicyID == policyID && k.RevisionIdx > revisionIdx {
			continue
		}
		due = append(due, k)
	}
	return due
}

func (ack *AckT) updateAgentDoc(ctx context.Context,
	zlog zerolog.Logger,
	agentID string,
	currRev int64,
	policyID string,
) error {
	span, ctx := apm.StartSpan(ctx, "updateAgentDoc", "update")
	defer span.End()
	body := makeUpdatePolicyBody(
		policyID,
		currRev,
	)

	err := ack.bulk.Update(
		ctx,
		dl.FleetAgents,
		agentID,
		body,
		bulk.WithRetryOnConflict(3),
	)

	zlog.Err(err).
		Str(LogPolicyID, policyID).
		Int64("policyRevision", currRev).
		Msg("ack policy")

	if err != nil {
		return fmt.Errorf("handlePolicyChange update: %w", err)
	}
	return nil
}

func cleanRoles(roles json.RawMessage) (json.RawMessage, int, error) {
	rr := smap.Map{}
	if err := json.Unmarshal(roles, &rr); err != nil {
		return nil, 0, fmt.Errorf("failed to unmarshal provided roles: %w", err)
	}

	keys := make([]string, 0, len(rr))
	for k := range rr {
		if strings.HasSuffix(k, "-rdstale") {
			keys = append(keys, k)
		}
	}

	if len(keys) == 0 {
		return roles, 0, nil
	}

	for _, k := range keys {
		delete(rr, k)
	}

	r, err := json.Marshal(rr)
	if err != nil {
		return r, len(keys), fmt.Errorf("failed to marshal resulting role definition: %w", err)
	}
	return r, len(keys), nil
}

func (ack *AckT) invalidateAPIKeys(ctx context.Context, zlog zerolog.Logger, toRetireAPIKeyIDs []model.ToRetireAPIKeyIdsItems, skip string) {
	invalidateAPIKeys(ctx, zlog, ack.bulk, toRetireAPIKeyIDs, skip)
}

// handleUnenroll performs the terminal invalidation shared by the legacy
// UNENROLL ack (agents that don't support the remote-uninstall flow), MIGRATE,
// and the final UNINSTALL ack: it invalidates all of the agent's API keys
// (access and output), deletes their secrets, marks the agent inactive, and
// stamps unenrolled_at (always paired with active: false). An UNINSTALL ack
// additionally records uninstalled_at to distinguish an uninstalled agent from
// a plain unenrolled one.
func (ack *AckT) handleUnenroll(ctx context.Context, zlog zerolog.Logger, agent *model.Agent, uninstalled bool) error {
	span, ctx := apm.StartSpan(ctx, "ackUnenroll", "process")
	defer span.End()

	apiKeys := agent.APIKeyIDs()
	zlog.Info().Any("fleet.policy.apiKeyIDsToRetire", apiKeys).Msg("handleUnenroll invalidate API keys")
	ack.invalidateAPIKeys(ctx, zlog, apiKeys, "")

	// Delete secrets for all output API keys: retired ones (carried in apiKeys via SecretID)
	// and the current active ones (secret ID embedded in output.APIKey as a reference string).
	allSecretItems := make([]model.ToRetireAPIKeyIdsItems, 0, len(apiKeys)+len(agent.Outputs))
	allSecretItems = append(allSecretItems, apiKeys...)
	for _, output := range agent.Outputs {
		if secretID, ok := secret.ParseSecretReference(output.APIKey); ok {
			allSecretItems = append(allSecretItems, model.ToRetireAPIKeyIdsItems{SecretID: secretID})
		}
	}
	deleteRetiredSecrets(ctx, zlog, ack.bulk, allSecretItems)

	// unenrolled_at is always stamped here, paired with active: false. The
	// pending-uninstall step keeps the agent active and deliberately does not set
	// unenrolled_at, so this terminal ack (legacy UNENROLL, MIGRATE, or the final
	// UNINSTALL) is the only place it is written.
	now := time.Now().UTC().Format(time.RFC3339)
	doc := bulk.UpdateFields{
		dl.FieldActive:                false,
		dl.FieldUnenrolledAt:          now,
		dl.FieldUpdatedAt:             now,
		dl.FieldUninstallPending:      false, // terminal: clear any pending-uninstall state
		dl.FieldUninstallPendingSince: nil,   // paired with uninstall_pending; cleared with it
	}
	if uninstalled {
		// UNINSTALL ack: additionally record the uninstall completion.
		// uninstalled_at (server time) distinguishes an uninstalled agent from a
		// plain unenrolled one.
		doc[dl.FieldUninstalledAt] = now
	}

	body, err := doc.Marshal()
	if err != nil {
		return fmt.Errorf("handleUnenroll marshal: %w", err)
	}

	if err = ack.bulk.Update(ctx, dl.FleetAgents, agent.Id, body, bulk.WithRefresh(), bulk.WithRetryOnConflict(3)); err != nil {
		return fmt.Errorf("handleUnenroll update: %w", err)
	}

	if uninstalled {
		zlog.Info().Msg("ack uninstall")
	} else {
		zlog.Info().Msg("ack unenroll")
	}
	return nil
}

// agentSupportsUninstall reports whether the agent advertises support for the
// Fleet remote UNINSTALL action. The agent reports this through the
// "uninstallable" flag in the elastic.agent section of its local_metadata (the
// same place "upgradeable" lives). Fleet Server stores local_metadata as an
// opaque blob, so it is parsed here on demand.
//
// Older agents that predate the UNINSTALL action omit the flag, so this returns
// false for them and the caller falls back to the legacy unenroll behavior
// (invalidate credentials immediately).
func agentSupportsUninstall(zlog zerolog.Logger, agent *model.Agent) bool {
	if len(agent.LocalMetadata) == 0 {
		return false
	}

	var meta struct {
		Elastic struct {
			Agent struct {
				Uninstallable bool `json:"uninstallable"`
			} `json:"agent"`
		} `json:"elastic"`
	}
	if err := json.Unmarshal(agent.LocalMetadata, &meta); err != nil {
		zlog.Warn().Err(err).Msg("failed to parse local_metadata for uninstall support; assuming legacy unenroll behavior")
		return false
	}

	return meta.Elastic.Agent.Uninstallable
}

// handleUninstallPending processes a UNENROLL ack for the remote-uninstall flow.
// Unlike handleUnenroll it keeps the agent active and keeps its access API key
// valid, so the agent can keep checking in and still receive the follow-up
// UNINSTALL action (and its grace-period CANCEL). The agent itself enforces that
// it only acts on UNINSTALL/CANCEL/REQUEST_DIAGNOSTICS while awaiting uninstall;
// Fleet Server does not filter actions by this state. It does, however,
// invalidate the agent's output API keys (for example Elasticsearch) so the
// unenrolled agent immediately stops shipping data. The access key and the
// agent's active state are removed when the UNINSTALL is acked (handleUnenroll).
func (ack *AckT) handleUninstallPending(ctx context.Context, zlog zerolog.Logger, agent *model.Agent) error {
	span, ctx := apm.StartSpan(ctx, "ackUninstallPending", "process")
	defer span.End()

	// Invalidate the output API keys (but not the access key) so the agent stops
	// shipping data to its outputs once it has been unenrolled.
	outputKeys := agent.OutputAPIKeyIDs()
	if len(outputKeys) > 0 {
		zlog.Info().Any("fleet.policy.apiKeyIDsToRetire", outputKeys).Msg("handleUninstallPending invalidate output API keys")
		ack.invalidateAPIKeys(ctx, zlog, outputKeys, "")
	}

	// Delete the secrets backing the output API keys: the retired ones (carried
	// in outputKeys via SecretID) and the current in-use ones (secret ID embedded
	// in output.APIKey as a reference string). This reads output.APIKey, so it
	// must run before the key fields are cleared below.
	secretItems := make([]model.ToRetireAPIKeyIdsItems, 0, len(outputKeys)+len(agent.Outputs))
	secretItems = append(secretItems, outputKeys...)
	for _, output := range agent.Outputs {
		if secretID, ok := secret.ParseSecretReference(output.APIKey); ok {
			secretItems = append(secretItems, model.ToRetireAPIKeyIdsItems{SecretID: secretID})
		}
	}
	deleteRetiredSecrets(ctx, zlog, ack.bulk, secretItems)

	// Clear the (now-invalidated) output key fields on the agent document so that,
	// when the agent re-enrolls, policy preparation regenerates fresh keys instead
	// of reusing a revoked key or a deleted secret reference. Doing this here (on
	// the unenroll ack) rather than on re-enrollment keeps the consequences of the
	// unenroll with the unenroll. PermissionsHash is deliberately kept: the
	// check-in missing-key recovery guard uses "APIKey empty but PermissionsHash
	// set" to force a policy resend that regenerates the key; ToRetire bookkeeping
	// is also preserved for cleanup.
	for _, output := range agent.Outputs {
		output.APIKey = ""
		output.APIKeyID = ""
	}

	// Enter the pending-uninstall state: keep the agent active so it can receive
	// the follow-up UNINSTALL, and set the additive uninstall_pending flag.
	// Deliberately do NOT set unenrolled_at here. unenrolled_at is only ever
	// written together with active: false (the terminal UNINSTALL / legacy
	// unenroll path), because many consumers treat a set unenrolled_at as meaning
	// the agent is inactive. A pending-uninstall agent stays active, so it must
	// not carry unenrolled_at.
	now := time.Now().UTC().Format(time.RFC3339)
	doc := bulk.UpdateFields{
		dl.FieldUninstallPending: true,
		dl.FieldUpdatedAt:        now,
	}
	// Only stamp uninstall_pending_since when the agent first enters the state, so
	// the timestamp records when it became pending rather than the latest
	// acknowledgement. A redelivered or retried UNENROLL ack still authenticates
	// (the access key is retained) and reaches this handler again — a duplicate
	// action result is treated as success — so without this guard it would
	// overwrite the original time. The agent is loaded via a refreshed GET on each
	// ack, so on a sequential retry UninstallPending is already true here.
	if !agent.UninstallPending {
		doc[dl.FieldUninstallPendingSince] = now
	}
	if len(agent.Outputs) > 0 {
		doc[dl.FieldOutputs] = agent.Outputs
	}

	body, err := doc.Marshal()
	if err != nil {
		return fmt.Errorf("handleUninstallPending marshal: %w", err)
	}

	if err = ack.bulk.Update(ctx, dl.FleetAgents, agent.Id, body, bulk.WithRefresh(), bulk.WithRetryOnConflict(3)); err != nil {
		return fmt.Errorf("handleUninstallPending update: %w", err)
	}

	zlog.Info().Msg("ack unenroll: agent entered pending-uninstall state, output keys invalidated, access key kept")
	return nil
}

func (ack *AckT) handleUpgrade(ctx context.Context, zlog zerolog.Logger, agent *model.Agent, event UpgradeEvent) error {
	span, ctx := apm.StartSpan(ctx, "ackUpgrade", "process")
	defer span.End()
	now := time.Now().UTC().Format(time.RFC3339)
	doc := bulk.UpdateFields{}
	if event.Error != nil {
		// if the payload indicates a retry, mark change the upgrade status to retrying.
		if event.Payload == nil {
			zlog.Info().Msg("marking agent upgrade as failed, agent logs contain failure message")
			doc = bulk.UpdateFields{
				dl.FieldUpgradeStartedAt: nil,
			}
		} else if event.Payload.Retry {
			zlog.Info().Int("retry_attempt", event.Payload.RetryAttempt).Msg("marking agent upgrade as retrying")
		} else {
			zlog.Info().Int("retry_attempt", event.Payload.RetryAttempt).Msg("marking agent upgrade as failed, agent logs contain failure message")
			doc = bulk.UpdateFields{
				dl.FieldUpgradeStartedAt: nil,
			}
		}
	} else {
		doc = bulk.UpdateFields{
			dl.FieldUpgradeStartedAt: nil,
			dl.FieldUpgradedAt:       now,
		}
		if agent.UpgradeDetails == nil {
			doc[dl.FieldUpgradeAttempts] = nil
		}
	}

	body, err := doc.Marshal()
	if err != nil {
		return fmt.Errorf("handleUpgrade marshal: %w", err)
	}

	if err = ack.bulk.Update(ctx, dl.FleetAgents, agent.Id, body, bulk.WithRetryOnConflict(3)); err != nil {
		return fmt.Errorf("handleUpgrade update: %w", err)
	}

	zlog.Info().
		Str("lastReportedVersion", agent.Agent.Version).
		Str("upgradedAt", now).
		Str(ecs.AgentID, agent.Agent.ID).
		Str(ecs.ActionID, event.ActionId).
		Msg("ack upgrade")

	return nil
}

func isAgentActive(ctx context.Context, zlog zerolog.Logger, bulk bulk.Bulk, agentID string) bool {
	agent, err := dl.FindAgent(ctx, bulk, dl.QueryAgentByID, dl.FieldID, agentID)
	if err != nil {
		zlog.Error().
			Err(err).
			Msg("failed to find agent by ID")
		return true
	}

	return agent.Active // it is a valid error in case agent is active (was not invalidated)
}

// Generate an update script that validates that the policy_id
// has not changed underneath us by an upstream process (Kibana or otherwise).
// We have a race condition where a user could have assigned a new policy to
// an agent while we were busy updating the old one.  A blind update to the
// agent record without a check could set the revision for the wrong
// policy.  This script should be coupled with a "retry_on_conflict" parameter
// to allow for *other* changes to the agent record while we running the script.
// (For example, say the background bulk check-in timestamp update task fires)
//
// WARNING: This assumes the input data is sanitized.

const kUpdatePolicyPrefix = `{"script":{"lang":"painless","source":"if (ctx._source.policy_id == params.id) {ctx._source.remove('default_api_key_history');ctx._source.` +
	dl.FieldPolicyRevisionIdx +
	` = params.rev;ctx._source.` +
	dl.FieldUpdatedAt +
	` = params.ts;} else {ctx.op = \"noop\";}","params": {"id":"`

func makeUpdatePolicyBody(policyID string, newRev int64) []byte {
	var buf bytes.Buffer
	buf.Grow(410)

	//  Not pretty, but fast.
	buf.WriteString(kUpdatePolicyPrefix)
	buf.WriteString(policyID)
	buf.WriteString(`","rev":`)
	buf.WriteString(strconv.FormatInt(newRev, 10))
	buf.WriteString(`,"ts":"`)
	buf.WriteString(time.Now().UTC().Format(time.RFC3339))
	buf.WriteString(`"}}}`)

	return buf.Bytes()
}

// invalidateAPIKeys retires the given API keys against the correct cluster.
//
// Each item's Output field names the output the key belongs to.
// An empty Output routes directly to the primary cluster (bulk).
// A non-empty Output triggers a remote-bulker lookup: GetBulker is tried first (hot path),
// then CreateAndGetBulker via QueryOutputFromPolicy (cold/restart path). If neither resolves
// a bulker, the primary cluster is used as a fallback for local outputs. Keys recorded as
// remote_elasticsearch, or of an output that is remote now, are skipped and kept for a retry.
//
// This mirrors the fail-safe pattern in updateAPIKey, which starts with the primary bulker
// and only upgrades to a remote one when available.
//
// It returns the IDs of the keys that were invalidated on the cluster they were created on,
// including keys of the primary cluster that it does not have anymore, see missingAPIKeys.
func invalidateAPIKeys(ctx context.Context, zlog zerolog.Logger, bulk bulk.Bulk, toRetireAPIKeyIDs []model.ToRetireAPIKeyIdsItems, skip string) []string {
	invalidated := make([]string, 0, len(toRetireAPIKeyIDs))
	ids := make([]string, 0, len(toRetireAPIKeyIDs))
	remoteIds := make(map[string][]string)
	knownRemote := make(map[string]bool)
	for _, k := range toRetireAPIKeyIDs {
		if k.ID == skip || k.ID == "" {
			continue
		}
		// Route by output_type when available. OTLP keys are always on the primary cluster
		// so they go directly into the primary bucket. All other types stay on the name-based
		// path: "elasticsearch" is ambiguous because older fleet-servers recorded it for remote
		// ES too, and remote_elasticsearch keys need the output's cluster.
		switch k.OutputType {
		case policy.OutputTypeOTLP:
			ids = append(ids, k.ID)
		default:
			if k.Output != "" {
				if remoteIds[k.Output] == nil {
					remoteIds[k.Output] = make([]string, 0)
				}
				remoteIds[k.Output] = append(remoteIds[k.Output], k.ID)
				if k.OutputType == policy.OutputTypeRemoteElasticsearch {
					knownRemote[k.Output] = true
				}
			} else {
				ids = append(ids, k.ID)
			}
		}
	}
	if len(ids) > 0 {
		zlog.Info().Strs("fleet.policy.apiKeyIDsToRetire", ids).Msg("Invalidate old API keys")
		confirmed, err := bulk.APIKeyInvalidate(ctx, ids...)
		if err != nil {
			zlog.Warn().Err(err).Strs("ids", ids).Msg("Failed to invalidate API keys. API keys will be orphaned.")
		} else {
			confirmed = append(confirmed, missingAPIKeys(ctx, zlog, bulk, ids, confirmed)...)
		}
		invalidated = append(invalidated, confirmed...)
	}
	// using remote es bulker to invalidate api key
	for outputName, outputIds := range remoteIds {
		outputBulk := bulk.GetBulker(outputName)
		usedPrimaryFallback := false

		var outputPolicy *model.Policy
		if outputBulk == nil {
			// read output config from .fleet-policies, not filtering by policy id as agent could be reassigned
			var err error
			outputPolicy, err = dl.QueryOutputFromPolicy(ctx, bulk, outputName)
			if err != nil || outputPolicy == nil {
				zlog.Warn().Err(err).Str(ecs.PolicyOutputName, outputName).Any("ids", outputIds).Msg("Output policy not found, falling back to primary cluster for key invalidation")
			} else if err = resolveOutputSecrets(ctx, bulk, outputPolicy, outputName); err != nil {
				// Only remote Elasticsearch outputs have secrets to resolve. The primary cluster only
				// stores a copy of their keys and cannot revoke them, so the keys are kept for a retry.
				zlog.Warn().Err(err).Str(ecs.PolicyOutputName, outputName).Any("ids", outputIds).Msg("Failed to read output secrets, skipping API key invalidation, so output API keys may remain orphaned")
				continue
			} else if knownRemote[outputName] && outputPolicy.Data.Outputs[outputName]["type"] != policy.OutputTypeRemoteElasticsearch {
				// The latest configuration of the output cannot reach the remote cluster the keys were created on.
				zlog.Warn().Str(ecs.PolicyOutputName, outputName).Any("ids", outputIds).
					Msg("Cannot invalidate remote ES API keys: the output is no longer remote Elasticsearch, API keys will be orphaned")
				continue
			} else {
				outputBulk, _, err = bulk.CreateAndGetBulker(ctx, zlog, outputName, outputPolicy.Data.Outputs)
				if err != nil {
					zlog.Warn().Err(err).Str(ecs.PolicyOutputName, outputName).Any("ids", outputIds).Msg("Failed to recreate output bulker, falling back to primary cluster for key invalidation")
				}
			}
		}
		if outputBulk == nil {
			// Keys recorded as remote_elasticsearch, or of an output that is remote now, are not on
			// the primary cluster, so they are kept for a retry instead.
			if knownRemote[outputName] || (outputPolicy != nil && outputPolicy.Data.Outputs[outputName]["type"] == policy.OutputTypeRemoteElasticsearch) {
				zlog.Warn().Str(ecs.PolicyOutputName, outputName).Any("ids", outputIds).
					Msg("Cannot invalidate remote ES API keys: remote cluster unreachable, API keys will be orphaned")
				continue
			}
			outputBulk = bulk
			usedPrimaryFallback = true
		}
		confirmed, err := outputBulk.APIKeyInvalidate(ctx, outputIds...)
		if err != nil {
			zlog.Warn().Err(err).Strs("ids", outputIds).Str(ecs.PolicyOutputName, outputName).
				Bool("fallback_to_primary", usedPrimaryFallback).
				Msg("Failed to invalidate output API keys. API keys will be orphaned.")
		}
		invalidated = append(invalidated, confirmed...)
	}
	return invalidated
}

// missingAPIKeys returns the IDs of the keys, other than the confirmed ones, that do not exist on
// the cluster anymore, for example because they were invalidated earlier and Elasticsearch has
// since deleted them. It must only be used with the cluster the keys were created on.
func missingAPIKeys(ctx context.Context, zlog zerolog.Logger, bulk bulk.Bulk, ids, confirmed []string) []string {
	var missing []string
	for _, id := range ids {
		if slices.Contains(confirmed, id) {
			continue
		}
		if _, err := bulk.APIKeyRead(ctx, id, true); errors.Is(err, apikey.ErrAPIKeyDoesNotExist) {
			zlog.Info().Str(LogAPIKeyID, id).Msg("API key no longer exists, treating it as invalidated")
			missing = append(missing, id)
		}
	}
	return missing
}

// resolves output secrets for remote Elasticsearch outputs.
func resolveOutputSecrets(ctx context.Context, bulker bulk.Bulk, outputPolicy *model.Policy, outputName string) error {
	output := outputPolicy.Data.Outputs[outputName]
	if output[policy.FieldOutputType] != policy.OutputTypeRemoteElasticsearch {
		return nil
	}
	ids := secret.OutputSecretIDs(output)
	if len(ids) == 0 {
		return nil
	}
	secretValues, err := bulker.ReadSecrets(ctx, ids)
	if err != nil {
		return err
	}
	_, err = secret.ProcessOutputSecret(output, secretValues)
	return err
}

func deleteRetiredSecrets(ctx context.Context, zlog zerolog.Logger, bulker bulk.Bulk, toRetireAPIKeyIDs []model.ToRetireAPIKeyIdsItems) []string {
	deleted := make([]string, 0, len(toRetireAPIKeyIDs))
	for _, k := range toRetireAPIKeyIDs {
		if k.SecretID == "" {
			continue
		}
		if err := bulker.DeleteSecret(ctx, k.SecretID); err != nil && !errors.Is(err, bulk.ErrSecretNotFound) {
			zlog.Warn().Err(err).Str("secret_id", k.SecretID).Msg("Failed to delete retired output API key secret")
			continue
		}
		deleted = append(deleted, k.SecretID)
	}
	return deleted
}
