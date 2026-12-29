// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"go.elastic.co/apm/v2"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/fleet-server/v7/internal/pkg/apikey"
	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/logger/ecs"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/secret"
	"github.com/elastic/fleet-server/v7/internal/pkg/smap"
)

const (
	OutputTypeElasticsearch       = "elasticsearch"
	OutputTypeRemoteElasticsearch = "remote_elasticsearch"
	OutputTypeLogstash            = "logstash"
	OutputTypeKafka               = "kafka"
	OutputTypeOTLP                = "otlp"

	// OTelExporterType* constants identify the exporter-id prefix (e.g. "elasticsearch/default" → "elasticsearch").
	// These share string values with the OutputType* constants but represent a different namespace.
	OTelExporterTypeElasticsearch = "elasticsearch"
	OTelExporterTypeOTLP          = "otlp"
	OTelExporterTypeOTLPHTTP      = "otlphttp"
)

var (
	ErrNoOutputPerms    = errors.New("output permission sections not found")
	ErrFailInjectAPIKey = errors.New("fail inject api key")
)

type Output struct {
	Name         string
	Type         string
	ServiceToken string
	Role         *RoleT

	// PolicyID and RevisionIdx belongs to the policy that is preparing this output.
	PolicyID    string
	RevisionIdx int64
}

// OutputSecretCandidate identifies a secret whose reference may or may not have
// been committed to an agent document after an ambiguous update failure.
type OutputSecretCandidate struct {
	AgentID    string
	OutputName string
	SecretID   string
	SecretRef  string
}

// OutputSecretCandidateCollector accepts secrets for out-of-band reconciliation.
type OutputSecretCandidateCollector interface {
	Add(OutputSecretCandidate) bool
}

type outputPrepareConfig struct {
	secretCandidateCollector OutputSecretCandidateCollector
}

// OutputPrepareOption configures output preparation.
type OutputPrepareOption func(*outputPrepareConfig)

// WithOutputSecretCandidateCollector records secrets created before ambiguous
// agent update failures so they can be reconciled outside the request path.
func WithOutputSecretCandidateCollector(collector OutputSecretCandidateCollector) OutputPrepareOption {
	return func(c *outputPrepareConfig) {
		c.secretCandidateCollector = collector
	}
}

// Prepare prepares the output p to be sent to the elastic-agent
// The agent might be mutated for an elasticsearch output
func (p *Output) Prepare(ctx context.Context, zlog zerolog.Logger, bulker bulk.Bulk, agent *model.Agent, outputMap map[string]map[string]any, opts ...OutputPrepareOption) error {
	cfg := outputPrepareConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}

	span, ctx := apm.StartSpan(ctx, "prepareOutput", "process")
	defer span.End()
	span.Context.SetLabel("output_type", p.Type)
	zlog = zlog.With().
		Str(ecs.AgentID, agent.Id).
		Str(ecs.PolicyOutputName, p.Name).Logger()

	switch p.Type {
	case OutputTypeElasticsearch:
		zlog.Debug().Msg("preparing elasticsearch output")
		if err := p.prepareElasticsearch(ctx, zlog, bulker, bulker, agent, outputMap, false, cfg.secretCandidateCollector); err != nil {
			return fmt.Errorf("failed to prepare elasticsearch output %q: %w", p.Name, err)
		}
	case OutputTypeRemoteElasticsearch:
		zlog.Debug().Msg("preparing remote elasticsearch output")
		newBulker, hasConfigChanged, err := bulker.CreateAndGetBulker(ctx, zlog, p.Name, outputMap)
		if err != nil {
			return err
		}
		// the outputBulker is different for remote ES, it is used to create/update Api keys in the remote ES client
		if err := p.prepareElasticsearch(ctx, zlog, bulker, newBulker, agent, outputMap, hasConfigChanged, cfg.secretCandidateCollector); err != nil {
			return fmt.Errorf("failed to prepare remote elasticsearch output %q: %w", p.Name, err)
		}
	case OutputTypeLogstash:
		zlog.Debug().Msg("preparing logstash output")
		if err := p.prepareWithoutAPIKey(ctx, zlog, bulker, agent, outputMap); err != nil {
			return fmt.Errorf("failed to prepare logstash output %q: %w", p.Name, err)
		}
	case OutputTypeKafka:
		zlog.Debug().Msg("preparing kafka output")
		if err := p.prepareWithoutAPIKey(ctx, zlog, bulker, agent, outputMap); err != nil {
			return fmt.Errorf("failed to prepare kafka output %q: %w", p.Name, err)
		}
	case OutputTypeOTLP:
		zlog.Debug().Msg("preparing OTLP output")
		if err := p.prepareOTLP(ctx, zlog, bulker, agent, outputMap, cfg.secretCandidateCollector); err != nil {
			return fmt.Errorf("failed to prepare OTLP output %q: %w", p.Name, err)
		}
	default:
		zlog.Error().Msgf("unknown output type: %s; skipping preparation", p.Type)
		return fmt.Errorf("encountered unexpected output type while preparing outputs: %s", p.Type)
	}
	return nil
}

func (p *Output) prepareElasticsearch(
	ctx context.Context,
	zlog zerolog.Logger,
	bulker bulk.Bulk,
	outputBulker bulk.Bulk,
	agent *model.Agent,
	outputMap map[string]map[string]any,
	hasConfigChanged bool,
	secretCandidateCollector OutputSecretCandidateCollector) error {
	// The role is required to do api key management
	if p.Role == nil {
		zlog.Error().
			Msg("policy does not contain required output permission section")
		return ErrNoOutputPerms
	}
	if _, ok := outputMap[p.Name]; !ok {
		zlog.Error().Err(ErrFailInjectAPIKey).Msg("Unable to find output in map")
		return ErrFailInjectAPIKey
	}

	output, foundOutput := agent.Outputs[p.Name]
	if !foundOutput {
		if agent.Outputs == nil {
			agent.Outputs = map[string]*model.PolicyOutput{}
		}

		zlog.Debug().Msgf("creating agent.Outputs[%s]", p.Name)
		output = &model.PolicyOutput{}
		agent.Outputs[p.Name] = output
	}

	if err := p.retireRemovedOutputs(ctx, zlog, bulker, agent, outputMap); err != nil {
		return err
	}

	// Determine whether we need to generate an output ApiKey.
	// This is accomplished by comparing the sha2 hash stored in the corresponding
	// output in the agent record with the precalculated sha2 hash of the role.

	// Note: This will need to be updated when doing multi-cluster elasticsearch support
	// Currently, we assume all ES outputs are the same ES fleet-server is connected to.
	needNewKey := false
	needUpdateKey := false
	switch {
	case output.APIKey == "":
		zlog.Debug().Msg("must generate api key as default API key is not present")
		needNewKey = true
	case hasConfigChanged:
		zlog.Debug().Msg("must generate api key as remote output config changed")
		needNewKey = true
	case output.Type != "" && agentDocOutputType(output.Type) != OutputTypeElasticsearch:
		zlog.Debug().Str("persistedType", output.Type).Msg("must generate api key as output type changed")
		needNewKey = true
	case p.Role.Sha2 != output.PermissionsHash:
		// the is actually the OutputPermissionsHash for the default hash. The Agent
		// document on ES does not have OutputPermissionsHash for any other output
		// besides the default one. It seems to me error-prone to rely on the default
		// output permissions hash to generate new API keys for other outputs.
		zlog.Debug().Msg("must update api key as policy output permissions changed")
		needUpdateKey = true
	default:
		zlog.Debug().Msg("policy output permissions are the same")
	}

	if needUpdateKey {
		if err := updateOutputAPIKeyRoles(ctx, zlog, bulker, outputBulker, agent, p.Name, OutputTypeElasticsearch, output, p.Role); err != nil {
			return err
		}
	} else if needNewKey {
		zlog.Debug().
			RawJSON("fleet.policy.roles", p.Role.Raw).
			Str("fleet.policy.default.oldHash", output.PermissionsHash).
			Str("fleet.policy.default.newHash", p.Role.Sha2).
			Msg("Generating a new API key")

		ctx := zlog.WithContext(ctx)
		outputAPIKey, err :=
			generateOutputAPIKey(ctx, outputBulker, agent.Id, p.Name, p.Role.Raw)

		// reporting output health and not returning the error to keep fleet-server running
		if outputAPIKey == nil && p.Type == OutputTypeRemoteElasticsearch {
			if err != nil {
				doc := model.OutputHealth{
					Output:  p.Name,
					State:   client.UnitStateDegraded.String(),
					Message: fmt.Sprintf("remote ES could not create API key due to error: %v", err),
				}
				zerolog.Ctx(ctx).Warn().Err(err).Str(ecs.PolicyOutputName, p.Name).Msg(doc.Message)

				if err := dl.CreateOutputHealth(ctx, bulker, doc); err != nil {
					zlog.Error().Err(err).Str(ecs.PolicyOutputName, p.Name).Msg("error writing output health")
				}
			}

			// replace type remote_elasticsearch with elasticsearch as agent doesn't recognize remote_elasticsearch
			outputMap[p.Name][FieldOutputType] = OutputTypeElasticsearch
			// remove the service token from the agent policy sent to the agent
			delete(outputMap[p.Name], FieldOutputServiceToken)
			return nil
		} else if p.Type == OutputTypeRemoteElasticsearch {
			doc := model.OutputHealth{
				Output:  p.Name,
				State:   client.UnitStateHealthy.String(),
				Message: "",
			}
			if err := dl.CreateOutputHealth(ctx, bulker, doc); err != nil {
				zlog.Error().Err(err).Msg("create output health")
			}
		}
		if err != nil {
			return fmt.Errorf("failed generate output API key: %w", err)
		}

		// When a new keys is generated we need to update the Agent record,
		// this will need to be updated when multiples remote Elasticsearch output
		// are supported.
		zlog.Info().
			Str("fleet.policy.role.hash.sha256", p.Role.Sha2).
			Str(ecs.DefaultOutputAPIKeyID, outputAPIKey.ID).
			Msg("Updating agent record to pick up default output key.")

		if err := p.persistNewOutputAPIKey(ctx, zlog, bulker, agent, OutputTypeElasticsearch, output, outputAPIKey, secretCandidateCollector); err != nil {
			return err
		}
	}

	if p.Type == OutputTypeRemoteElasticsearch {

		// replace type remote_elasticsearch with elasticsearch as agent doesn't recognize remote_elasticsearch
		outputMap[p.Name][FieldOutputType] = OutputTypeElasticsearch
		// remove the service token from the agent policy sent to the agent
		delete(outputMap[p.Name], FieldOutputServiceToken)
	}

	// Always insert the `api_key` as part of the output block, this is required
	// because only fleet server knows the api key for the specific agent, if we don't
	// add it the agent will not receive the `api_key` and will not be able to connect
	// to Elasticsearch.
	//
	// We need to investigate allocation with the new LS output, we had optimization
	// in place to reduce number of agent policy allocation when sending the updated
	// agent policy to multiple agents.
	// See: https://github.com/elastic/fleet-server/issues/1301
	apiKey := output.APIKey
	if secretID, ok := secret.ParseSecretReference(apiKey); ok {
		resolved, err := bulker.ReadSecrets(ctx, []string{secretID})
		if err != nil {
			return fmt.Errorf("failed resolving output API key secret: %w", err)
		}
		val, ok := resolved[secretID]
		if !ok || val == "" {
			return fmt.Errorf("output API key secret %q not found", secretID)
		}
		apiKey = val
	}
	outputMap[p.Name]["api_key"] = apiKey
	return nil
}

// prepareWithoutAPIKey prepares an output that has no per-agent API key, such as a
// logstash, kafka or external OTLP output. API keys of previous outputs are parked on the agent doc
// so they can be retired when the output is removed.
func (p *Output) prepareWithoutAPIKey(
	ctx context.Context,
	zlog zerolog.Logger,
	bulker bulk.Bulk,
	agent *model.Agent,
	outputMap map[string]map[string]any) error {
	// Ensure an in-memory entry exists so retireRemovedOutputs can park records for
	// any concurrently removed outputs onto this surviving output's agent doc entry.
	if agent.Outputs == nil {
		agent.Outputs = map[string]*model.PolicyOutput{}
	}
	if _, ok := agent.Outputs[p.Name]; !ok {
		agent.Outputs[p.Name] = &model.PolicyOutput{}
	}
	if err := p.retireRemovedOutputs(ctx, zlog, bulker, agent, outputMap); err != nil {
		return err
	}

	prev := agent.Outputs[p.Name]
	if prev.APIKeyID == "" && prev.APIKey == "" {
		return nil
	}
	// The output had an API key before, e.g. mOTLP → external OTLP or elasticsearch → logstash:
	// park a retirement record on this entry and clear the active key fields. The entry
	// persists so the ack/checkin gate can retire the key — the same deferred pattern used
	// by retireRemovedOutputs for surviving outputs.
	retiring := p.newRetirementRecord(p.Name, prev)
	body, err := renderRetireActiveKeyPainlessScript(p.Name, retiring)
	if err != nil {
		return fmt.Errorf("could not render update script to retire previous output API key: %w", err)
	}
	if err = bulker.Update(ctx, dl.FleetAgents, agent.Id, body, bulk.WithRetryOnConflict(3)); err != nil {
		zlog.Error().Err(err).Msg("fail to park retirement record for previous output API key")
		return fmt.Errorf("fail update agent record: %w", err)
	}
	prev.ToRetireAPIKeyIds = append(prev.ToRetireAPIKeyIds, retiring)
	prev.APIKeyID = ""
	prev.APIKey = ""
	prev.PermissionsHash = ""
	return nil
}

func (p *Output) prepareOTLP(
	ctx context.Context,
	zlog zerolog.Logger,
	bulker bulk.Bulk,
	agent *model.Agent,
	outputMap map[string]map[string]any,
	secretCandidateCollector OutputSecretCandidateCollector) error {
	// External OTLP output — Kibana embeds auth credentials directly in the exporter config.
	// Only mOTLP outputs carry an output_permissions block and need API key management.
	if p.Role == nil {
		zlog.Debug().Msg("no output permissions for OTLP output; skipping API key management")
		return p.prepareWithoutAPIKey(ctx, zlog, bulker, agent, outputMap)
	}

	if _, ok := outputMap[p.Name]; !ok {
		zlog.Error().Err(ErrFailInjectAPIKey).Msg("unable to find output in map")
		return ErrFailInjectAPIKey
	}

	output, foundOutput := agent.Outputs[p.Name]
	if !foundOutput {
		if agent.Outputs == nil {
			agent.Outputs = map[string]*model.PolicyOutput{}
		}
		zlog.Debug().Msgf("creating agent.Outputs[%s]", p.Name)
		output = &model.PolicyOutput{}
		agent.Outputs[p.Name] = output
	}

	if err := p.retireRemovedOutputs(ctx, zlog, bulker, agent, outputMap); err != nil {
		return err
	}

	_, isSecretRef := secret.ParseSecretReference(output.APIKey)
	needNewKey := false
	needUpdateKey := false
	switch {
	case output.APIKey == "":
		zlog.Debug().Msg("must generate OTLP API key as it is not present")
		needNewKey = true
	case output.Type != "" && output.Type != OutputTypeOTLP:
		zlog.Debug().Str("persistedType", output.Type).Msg("must generate OTLP API key as output type changed")
		needNewKey = true
	case !isSecretRef:
		// Managed OTLP always stores keys via fleet-secrets. A plain id:key means the entry
		// was written by a different output type under the same name (e.g., elasticsearch).
		zlog.Debug().Msg("must generate OTLP API key as existing key is not a secret reference")
		needNewKey = true
	case p.Role.Sha2 != output.PermissionsHash:
		zlog.Debug().Msg("must update OTLP API key as policy output permissions changed")
		needUpdateKey = true
	default:
		zlog.Debug().Msg("OTLP policy output permissions are the same")
	}

	if needUpdateKey {
		if err := updateOutputAPIKeyRoles(ctx, zlog, bulker, bulker, agent, p.Name, OutputTypeOTLP, output, p.Role); err != nil {
			return err
		}
	} else if needNewKey {
		zlog.Debug().
			RawJSON("fleet.policy.roles", p.Role.Raw).
			Str("fleet.policy.otlp.oldHash", output.PermissionsHash).
			Str("fleet.policy.otlp.newHash", p.Role.Sha2).
			Msg("Generating a new OTLP API key")

		ctx := zlog.WithContext(ctx)
		outputAPIKey, err := generateOutputAPIKey(ctx, bulker, agent.Id, p.Name, p.Role.Raw)
		if err != nil {
			return fmt.Errorf("failed to generate OTLP output API key: %w", err)
		}

		zlog.Info().
			Str("fleet.policy.role.hash.sha256", p.Role.Sha2).
			Str(ecs.DefaultOutputAPIKeyID, outputAPIKey.ID).
			Msg("Updating agent record to pick up OTLP output key.")

		if err := p.persistNewOutputAPIKey(ctx, zlog, bulker, agent, OutputTypeOTLP, output, outputAPIKey, secretCandidateCollector); err != nil {
			return err
		}
	}

	// Resolve the secret reference and write the raw id:secret to the output map.
	// OTLP always uses fleet-secrets storage — output.APIKey is always a $co.elastic.secret{} reference.
	// prepareOTelExporters reads this resolved value to inject the Authorization header.
	secretID, ok := secret.ParseSecretReference(output.APIKey)
	if !ok {
		return fmt.Errorf("unexpected non-reference OTLP api_key for output %q", p.Name)
	}
	resolved, err := bulker.ReadSecrets(ctx, []string{secretID})
	if err != nil {
		return fmt.Errorf("failed resolving OTLP output API key secret: %w", err)
	}
	val, ok := resolved[secretID]
	if !ok || val == "" {
		return fmt.Errorf("OTLP output API key secret %q not found", secretID)
	}
	outputMap[p.Name]["api_key"] = val
	return nil
}

func fetchAPIKeyRoles(ctx context.Context, b bulk.Bulk, apiKeyID string) (*RoleT, error) {
	res, err := b.APIKeyRead(ctx, apiKeyID, true)
	if err != nil {
		return nil, err
	}

	roleMap, err := smap.Parse(res.RoleDescriptors)
	if err != nil {
		return nil, err
	}
	r := &RoleT{
		Raw: res.RoleDescriptors,
	}

	// Stable hash on permissions payload
	if r.Sha2, err = roleMap.Hash(); err != nil {
		return nil, err
	}

	return r, nil
}

// mergeRoles takes old and new role sets and merges them following these rules:
// - take all new roles
// - append all old roles
// to avoid name collisions every old entry has a `rdstale` suffix
// if rdstale suffix already exists it uses `{index}-rdstale` to avoid further collisions
// everything ending with `rdstale` is removed on ack.
// in case we have key `123` in both old and new result will be: {"123", "123-0-rdstale"}
// in case old contains {"123", "123-0-rdstale"} and new contains {"123"} result is: {"123", "123-rdstale", "123-0-rdstale"}
func mergeRoles(zlog zerolog.Logger, old, new *RoleT) (*RoleT, error) {
	if old == nil {
		return new, nil
	}
	if new == nil {
		return old, nil
	}

	oldMap, err := smap.Parse(old.Raw)
	if err != nil {
		return nil, err
	}
	if oldMap == nil {
		return new, nil
	}

	newMap, err := smap.Parse(new.Raw)
	if err != nil {
		return nil, err
	}
	if newMap == nil {
		return old, nil
	}

	destMap := smap.Map{}
	// copy all from new
	maps.Copy(destMap, newMap)

	findNewKey := func(m smap.Map, candidate string) string {
		if before, ok := strings.CutSuffix(candidate, "-rdstale"); ok {
			candidate = before
			dashIdx := strings.LastIndex(candidate, "-")
			if dashIdx >= 0 {
				candidate = candidate[:dashIdx]
			}

		}

		// 1 should be enough, 100 is just to have some space
		for i := range 100 {
			c := fmt.Sprintf("%s-%d-rdstale", candidate, i)

			if _, exists := m[c]; !exists {
				return c
			}
		}

		return ""
	}
	// copy old
	for k, v := range oldMap {
		newKey := findNewKey(destMap, k)
		if newKey == "" {
			zlog.Warn().Msg("Failed to find a key for role assignement.")

			zlog.Debug().
				RawJSON("roles", new.Raw).
				Str("candidate", k).
				Msg("roles not included.")

			continue
		}
		destMap[newKey] = v
	}

	r := &RoleT{}
	if r.Sha2, err = destMap.Hash(); err != nil {
		return nil, err
	}
	if r.Raw, err = json.Marshal(destMap); err != nil {
		return nil, err
	}

	return r, nil
}

func renderUpdatePainlessScript(outputName string, fields map[string]any) ([]byte, error) {
	var source strings.Builder

	// prepare agent.elasticsearch_outputs[OUTPUT_NAME]
	source.WriteString(`
if (ctx._source['outputs']==null)
  {ctx._source['outputs']=new HashMap();}
if (ctx._source['outputs'][params.output_name]==null)
  {ctx._source['outputs'][params.output_name]=new HashMap();}
`)

	for field := range fields {
		if field == dl.FieldPolicyOutputToRetireAPIKeyIDs {
			// dl.FieldPolicyOutputToRetireAPIKeyIDs is a special case.
			// It's an array that gets deleted when the keys are invalidated.
			// Thus, append the old API key ID, create the field if necessary.
			fmt.Fprintf(&source, `
if (ctx._source['outputs'][params.output_name].%s==null)
  {ctx._source['outputs'][params.output_name].%s=new ArrayList();}
if (!ctx._source['outputs'][params.output_name].%s.contains(params.%s))
  {ctx._source['outputs'][params.output_name].%s.add(params.%s);}
`, field, field, field, field, field, field)
		} else {
			// Update the other fields
			fmt.Fprintf(&source, `
ctx._source['outputs'][params.output_name].%s=params.%s;`, field, field)
		}
	}
	params := make(map[string]any, len(fields)+1)
	maps.Copy(params, fields)
	params["output_name"] = outputName

	return painlessScriptBody(source.String(), params)
}

// retireRemovedOutputScript moves the removed output's retirement records onto the surviving
// output and removes the removed output's entry. Records are read from the stored document, so
// records removed earlier in the same check-in are not copied back. If the entry is already
// gone the update is a noop. If the stored api_key_id no longer matches the in memory active key,
// the script fails so the policy is not delivered. Will be retried on the next check-in.
const retireRemovedOutputScript = `
def outputs = ctx._source['outputs'];
if (outputs == null) { ctx.op = 'noop'; return; }
def removed = outputs.get(params.removed_output_name);
if (removed == null) { ctx.op = 'noop'; return; }
def storedKeyID = removed.get('` + dl.FieldPolicyOutputAPIKeyID + `');
boolean hasStoredKey = storedKeyID != null && storedKeyID != '';
if (hasStoredKey && (params.active == null || storedKeyID != params.active.get('id'))) { throw new IllegalStateException('` + StaleOutputMsg + `'); }
if (outputs.get(params.output_name) == null) { outputs.put(params.output_name, new HashMap()); }
def survivor = outputs.get(params.output_name);
if (survivor.get('` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `') == null) { survivor.put('` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `', new ArrayList()); }
def records = survivor.get('` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `');
def ids = new HashSet();
for (def r : records) { ids.add(r.get('id')); }
def pending = removed.get('` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `');
if (pending != null) {
  for (def r : pending) {
    if (!ids.contains(r.get('id'))) { records.add(r); ids.add(r.get('id')); }
  }
}
if (hasStoredKey && !ids.contains(storedKeyID)) { records.add(params.active); }
outputs.remove(params.removed_output_name);
`

// renderRetireRemovedOutputPainlessScript renders a single update that retires removedOutputName
// onto survivingOutputName, see [retireRemovedOutputScript]. active is the record for the removed
// output's active API key, or nil if it has none.
func renderRetireRemovedOutputPainlessScript(survivingOutputName, removedOutputName string, active *model.ToRetireAPIKeyIdsItems) ([]byte, error) {
	return painlessScriptBody(retireRemovedOutputScript, map[string]any{
		"output_name":         survivingOutputName, //nolint:goconst // Painless script parameter name
		"removed_output_name": removedOutputName,
		"active":              active,
	})
}

const StaleOutputMsg = "output API key changed since the agent was read"

// retireActiveKeyScript parks params.record on the output and clears its active key fields. If
// the entry is already gone the update is a noop. If the stored api_key_id no longer matches the
// retired key, another request replaced the key after the agent was read: the script fails so the
// newer key is not cleared without being parked, and the next check-in prepares the policy again.
const retireActiveKeyScript = `
def outputs = ctx._source['outputs'];
if (outputs == null) { ctx.op = 'noop'; return; }
def output = outputs.get(params.output_name);
if (output == null) { ctx.op = 'noop'; return; }
def storedKeyID = output.get('` + dl.FieldPolicyOutputAPIKeyID + `');
if ((storedKeyID == null ? '' : storedKeyID) != params.record.get('id')) { throw new IllegalStateException('` + StaleOutputMsg + `'); }
if (output.get('` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `') == null) { output.put('` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `', new ArrayList()); }
def records = output.get('` + dl.FieldPolicyOutputToRetireAPIKeyIDs + `');
boolean parked = false;
for (def r : records) { if (r.get('id') == params.record.get('id')) { parked = true; } }
if (!parked) { records.add(params.record); }
output.put('` + dl.FieldPolicyOutputAPIKeyID + `', '');
output.put('` + dl.FieldPolicyOutputAPIKey + `', '');
output.put('` + dl.FieldPolicyOutputPermissionsHash + `', '');
`

// renderRetireActiveKeyPainlessScript renders a single update that parks record, the retirement
// record of outputName's active API key, and clears the active key fields, see [retireActiveKeyScript].
func renderRetireActiveKeyPainlessScript(outputName string, record model.ToRetireAPIKeyIdsItems) ([]byte, error) {
	return painlessScriptBody(retireActiveKeyScript, map[string]any{
		"output_name": outputName,
		"record":      record,
	})
}

func painlessScriptBody(source string, params map[string]any) ([]byte, error) {
	return json.Marshal(map[string]any{
		"script": map[string]any{
			"lang":   "painless",
			"source": source,
			"params": params,
		},
	})
}

func (p *Output) newRetirementRecord(outputName string, retired *model.PolicyOutput) model.ToRetireAPIKeyIdsItems {
	record := model.ToRetireAPIKeyIdsItems{
		ID:          retired.APIKeyID,
		RetiredAt:   time.Now().UTC().Format(time.RFC3339),
		Output:      outputName,
		OutputType:  retired.Type,
		PolicyID:    p.PolicyID,
		RevisionIdx: p.RevisionIdx,
	}
	if secretID, ok := secret.ParseSecretReference(retired.APIKey); ok {
		record.SecretID = secretID
	}
	return record
}

func generateOutputAPIKey(
	ctx context.Context,
	bulk bulk.Bulk,
	agentID,
	outputName string,
	roles []byte) (*apikey.APIKey, error) {
	name := fmt.Sprintf("%s:%s", agentID, outputName)
	zerolog.Ctx(ctx).Info().Str(ecs.AgentID, agentID).Msgf("generating output API key %s",
		name)
	return bulk.APIKeyCreate(
		ctx,
		name,
		"",
		roles,
		apikey.NewMetadata(agentID, outputName, apikey.TypeOutput),
	)
}

// agentDocOutputType normalizes the type stored in the agent doc. remote_elasticsearch is
// written as elasticsearch in the agent doc (prepareElasticsearch always passes
// OutputTypeElasticsearch), so comparisons against persisted type must normalize both sides.
// The ack and checkin gates that drive cleanup depend on this mapping.
func agentDocOutputType(t string) string {
	if t == OutputTypeRemoteElasticsearch {
		return OutputTypeElasticsearch
	}
	return t
}

// retireRemovedOutputs retires all outputs present in agent.Outputs but absent from outputMap.
// For each, it parks a retirement record on the surviving output p and removes the stale doc entry.
//
// This is called once per surviving output, so the in-memory delete is essential: without it
// every surviving output's Prepare call would find the same stale entry and park a duplicate
// retirement record. Individual integrations can each specify a different output_id, so a single
// policy revision can remove more than one output — the full loop handles all of them.
func (p *Output) retireRemovedOutputs(
	ctx context.Context,
	zlog zerolog.Logger,
	bulker bulk.Bulk,
	agent *model.Agent,
	outputMap map[string]map[string]any,
) error {
	survivingOutputName := p.Name
	for agentOutputName, agentOutput := range agent.Outputs {
		if _, stillInPolicy := outputMap[agentOutputName]; stillInPolicy {
			continue
		}

		zlog.Info().Str(ecs.APIKeyID, agentOutput.APIKeyID).Str(ecs.PolicyOutputName, agentOutputName).Msg("Output removed, will retire API key")

		var active *model.ToRetireAPIKeyIdsItems
		if agentOutput.APIKeyID != "" {
			record := p.newRetirementRecord(agentOutputName, agentOutput)
			active = &record
		}
		body, err := renderRetireRemovedOutputPainlessScript(survivingOutputName, agentOutputName, active)
		if err != nil {
			return fmt.Errorf("could not create request body to update agent: %w", err)
		}
		if err = bulker.Update(ctx, dl.FleetAgents, agent.Id, body, bulk.WithRetryOnConflict(3)); err != nil {
			zlog.Error().Err(err).Msg("fail update agent record")
			return fmt.Errorf("fail update agent record: %w", err)
		}
		// Remove from the in-memory map so that the next surviving output's retireRemovedOutputs
		// call does not re-park the same entry. Safe to delete during range per Go spec.
		delete(agent.Outputs, agentOutputName)
	}
	return nil
}

// updateOutputAPIKeyRoles merges new role permissions onto an existing API key and persists
// the updated hash and type to the agent doc. outputBulker is used for the API key read/update
// operations (differs from bulker for remote-elasticsearch outputs); bulker is always used
// for the agent-doc update.
func updateOutputAPIKeyRoles(
	ctx context.Context,
	zlog zerolog.Logger,
	bulker bulk.Bulk,
	outputBulker bulk.Bulk,
	agent *model.Agent,
	outputName string,
	agentDocType string,
	output *model.PolicyOutput,
	role *RoleT,
) error {
	zlog.Debug().
		RawJSON("roles", role.Raw).
		Str("oldHash", output.PermissionsHash).
		Str("newHash", role.Sha2).
		Msg("Generating a new API key")

	// query current api key for roles so we don't lose permissions in the meantime
	currentRoles, err := fetchAPIKeyRoles(ctx, outputBulker, output.APIKeyID)
	if err != nil {
		zlog.Error().
			Str("apiKeyID", output.APIKeyID).
			Err(err).Msg("fail fetching roles for key")
		return err
	}

	// merge roles with role
	newRoles, err := mergeRoles(zlog, currentRoles, role)
	if err != nil {
		zlog.Error().
			Str("apiKeyID", output.APIKeyID).
			Err(err).Msg("fail merging roles for key")
		return err
	}

	// hash provided is only for merging request together and not persisted
	err = outputBulker.APIKeyUpdate(ctx, output.APIKeyID, newRoles.Sha2, newRoles.Raw)
	if err != nil {
		zlog.Error().Err(err).Msg("fail generate output key")
		zlog.Debug().RawJSON("roles", newRoles.Raw).Str("sha", newRoles.Sha2).Err(err).Msg("roles not updated")
		return err
	}

	output.Type = agentDocType
	output.PermissionsHash = role.Sha2
	zlog.Debug().
		Str("hash.sha256", role.Sha2).
		Str("roles", string(role.Raw)).
		Msg("Updating agent record to pick up most recent roles.")

	fields := map[string]any{
		dl.FieldPolicyOutputPermissionsHash: role.Sha2,
		dl.FiledType:                        agentDocType,
	}

	// Using painless script to update permission hash for updated key
	body, err := renderUpdatePainlessScript(outputName, fields)
	if err != nil {
		return err
	}

	if err = bulker.Update(ctx, dl.FleetAgents, agent.Id, body, bulk.WithRefresh(), bulk.WithRetryOnConflict(3)); err != nil {
		zlog.Error().Err(err).Msg("fail update agent record")
		return err
	}
	return nil
}

// persistNewOutputAPIKey writes a new API key secret to .fleet-secrets, updates the agent
// doc with the new key reference (and a retirement record for the previous key if one exists),
// and syncs the in-memory output. agentDocType is part of key state: it determines ack-time
// routing and whether a type transition requires rotation, so it is written unconditionally
// alongside every new key.
func (p *Output) persistNewOutputAPIKey(
	ctx context.Context,
	zlog zerolog.Logger,
	bulker bulk.Bulk,
	agent *model.Agent,
	agentDocType string,
	output *model.PolicyOutput,
	outputAPIKey *apikey.APIKey,
	secretCandidateCollector OutputSecretCandidateCollector,
) error {
	outputName := p.Name
	secretID, err := bulker.WriteSecret(ctx, outputAPIKey.Agent())
	if err != nil {
		return fmt.Errorf("failed writing output API key secret: %w", err)
	}
	apiKeyRef := secret.MakeSecretReference(secretID)

	fields := map[string]any{
		dl.FieldPolicyOutputAPIKey:          apiKeyRef,
		dl.FieldPolicyOutputAPIKeyID:        outputAPIKey.ID,
		dl.FieldPolicyOutputPermissionsHash: p.Role.Sha2,
		dl.FiledType:                        agentDocType,
	}
	if output.APIKeyID != "" {
		fields[dl.FieldPolicyOutputToRetireAPIKeyIDs] = p.newRetirementRecord(outputName, output)
	}

	// Using painless script to append the old keys to the history
	body, err := renderUpdatePainlessScript(outputName, fields)
	if err != nil {
		return fmt.Errorf("could not update painless script: %w", err)
	}

	if err = bulker.Update(ctx, dl.FleetAgents, agent.Id, body, bulk.WithRefresh(), bulk.WithRetryOnConflict(3)); err != nil {
		zlog.Error().Err(err).Msg("fail update agent record")
		// The update may have been committed by Elasticsearch even when the client
		// returns an error, for example when the request context expires while
		// waiting for the response. Deleting the secret here can therefore leave
		// the agent document pointing at a missing secret.
		if secretCandidateCollector != nil {
			candidate := OutputSecretCandidate{
				AgentID:    agent.Id,
				OutputName: outputName,
				SecretID:   secretID,
				SecretRef:  apiKeyRef,
			}
			if !secretCandidateCollector.Add(candidate) {
				zlog.Warn().Str("secret.id", secretID).Msg("failed to enqueue output secret reconciliation candidate")
			}
		}
		return fmt.Errorf("fail update agent record: %w", err)
	}

	// Now that all is done, we can update the output on the agent variable
	// Right not it's more for consistency and to ensure the in-memory agent
	// data is correct and in sync with ES, so it can be safely used after
	// this method returns.
	output.Type = agentDocType
	output.APIKey = apiKeyRef
	output.APIKeyID = outputAPIKey.ID
	output.PermissionsHash = p.Role.Sha2 // for the sake of consistency
	return nil
}
