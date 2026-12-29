// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"go.elastic.co/apm/v2"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/secret"
	"github.com/elastic/fleet-server/v7/internal/pkg/smap"
)

const (
	FieldOutputs            = "outputs"
	FieldOutputType         = "type"
	FieldOutputFleetServer  = "fleet_server"
	FieldOutputServiceToken = "service_token"
	FieldOutputPermissions  = "output_permissions"
)

var (
	ErrOutputsNotFound             = errors.New("outputs not found")
	ErrDefaultOutputNotFound       = errors.New("default output not found")
	ErrMultipleDefaultOutputsFound = errors.New("multiple default outputs found")
	ErrInvalidPermissionsFormat    = errors.New("invalid permissions format")
)

type RoleT struct {
	Raw  []byte
	Sha2 string
}

type RoleMapT map[string]RoleT

type ParsedPolicyDefaults struct {
	Name string
}

type ParsedPolicy struct {
	Policy     model.Policy
	Roles      RoleMapT
	Outputs    map[string]Output
	Default    ParsedPolicyDefaults
	Inputs     []map[string]any
	Agent      map[string]any
	Fleet      map[string]any
	SecretKeys []string
	Links      apm.SpanLink
}

// Clone returns a copy of pp with independent backing storage for every field
// that processPolicy mutates during concurrent fan-out. Inputs elements are not
// mutated in processPolicy (only the slice header is overwritten), so a slice
// clone suffices. Agent and Fleet are derived from the cloned Policy.Data to
// preserve the aliasing invariant established in NewParsedPolicy.
func (pp *ParsedPolicy) Clone() *ParsedPolicy {
	clone := &ParsedPolicy{
		Policy:     pp.Policy,
		Default:    pp.Default,
		Links:      pp.Links,
		SecretKeys: slices.Clone(pp.SecretKeys),
		// Inputs elements are not mutated in processPolicy (only the slice header is
		// overwritten via pp.Policy.Data.Inputs = pp.Inputs); a slice clone suffices.
		Inputs:  slices.Clone(pp.Inputs),
		Roles:   make(RoleMapT, len(pp.Roles)),
		Outputs: make(map[string]Output, len(pp.Outputs)),
	}
	clone.Policy.Data = model.ClonePolicyData(pp.Policy.Data)
	// Agent and Fleet alias Policy.Data.Agent/Fleet (as set in NewParsedPolicy);
	// point them at the cloned maps to preserve that invariant.
	clone.Agent = clone.Policy.Data.Agent
	clone.Fleet = clone.Policy.Data.Fleet
	clone.Policy.Namespaces = slices.Clone(pp.Policy.Namespaces)
	for k, r := range pp.Roles {
		clone.Roles[k] = RoleT{Raw: bytes.Clone(r.Raw), Sha2: r.Sha2}
	}
	for k, out := range pp.Outputs {
		if out.Role != nil {
			roleCopy := RoleT{Raw: bytes.Clone(out.Role.Raw), Sha2: out.Role.Sha2}
			out.Role = &roleCopy
		}
		clone.Outputs[k] = out
	}
	return clone
}

func NewParsedPolicy(ctx context.Context, bulker bulk.Bulk, p model.Policy) (*ParsedPolicy, error) {
	var err error
	secretKeys := make([]string, 0)
	// Interpret the output permissions if available
	var roles map[string]RoleT
	if roles, err = parsePerms(p.Data.OutputPermissions); err != nil {
		return nil, err
	}

	// Get secret values so secret references in outputs and inputs can be replaced
	// with their corresponding values.
	secretValues, err := secret.GetSecretValues(ctx, p.Data.SecretReferences, bulker)
	if err != nil {
		return nil, fmt.Errorf("failed to get secret values: %w", err)
	}

	policyOutputs, err := constructPolicyOutputs(p.Data.Outputs, roles, p.PolicyID, p.RevisionIdx)
	if err != nil {
		return nil, err
	}
	for name, policyOutput := range p.Data.Outputs {
		ks, err := secret.ProcessOutputSecret(policyOutput, secretValues)
		if err != nil {
			return nil, fmt.Errorf("failed to replace secrets in output section of policy '%s': %w", name, err)
		}
		for _, key := range ks {
			secretKeys = append(secretKeys, "outputs."+name+"."+key)
		}
	}
	defaultName, err := findDefaultOutputName(p.Data.Outputs)
	if err != nil {
		return nil, err
	}
	policyInputs, keys := secret.ProcessInputsSecrets(p.Data, secretValues)
	secretKeys = append(secretKeys, keys...)

	// Replace secrets in 'agent.download' section of policy
	if agentDownload, exists := p.Data.Agent["download"]; exists {
		if section, ok := agentDownload.(map[string]any); ok {
			agentDownloadSecretKeys, err := secret.ProcessMapSecrets(section, secretValues)
			if err != nil {
				return nil, fmt.Errorf("failed to replace secrets in agent.download section of policy: %w", err)
			}
			for _, key := range agentDownloadSecretKeys {
				secretKeys = append(secretKeys, "agent.download."+key)
			}
			p.Data.Agent["download"] = section
		}
	}

	// Replace secrets in `fleet` section of policy
	fleetSecretKeys, err := secret.ProcessMapSecrets(p.Data.Fleet, secretValues)
	if err != nil {
		return nil, fmt.Errorf("failed to replace secrets in fleet section of policy: %w", err)
	}
	for _, key := range fleetSecretKeys {
		secretKeys = append(secretKeys, "fleet."+key)
	}

	// Replace secrets in OTEL sections of policy
	otelSections := []struct {
		name string
		data map[string]any
	}{
		{"receivers", p.Data.Receivers},
		{"exporters", p.Data.Exporters},
		{"processors", p.Data.Processors},
		{"extensions", p.Data.Extensions},
		{"connectors", p.Data.Connectors},
	}
	for _, section := range otelSections {
		for componentName, component := range section.data {
			if componentMap, ok := component.(map[string]any); ok {
				ks, err := secret.ProcessMapSecrets(componentMap, secretValues)
				if err != nil {
					return nil, fmt.Errorf("failed to replace secrets in %s.%s section of policy: %w", section.name, componentName, err)
				}
				for _, key := range ks {
					secretKeys = append(secretKeys, section.name+"."+componentName+"."+key)
				}
				section.data[componentName] = componentMap
			}
		}
	}

	// Done replacing secrets.
	p.Data.SecretReferences = nil

	// We are cool and the gang
	pp := &ParsedPolicy{
		Policy:  p,
		Roles:   roles,
		Outputs: policyOutputs,
		Default: ParsedPolicyDefaults{
			Name: defaultName,
		},
		Inputs:     policyInputs,
		Agent:      p.Data.Agent,
		Fleet:      p.Data.Fleet,
		SecretKeys: secretKeys,
	}

	if trace := apm.TransactionFromContext(ctx); trace != nil {
		// Pass current transaction link (should be a monitor transaction) to caller (likely a client request).
		tCtx := trace.TraceContext()
		pp.Links = apm.SpanLink{
			Trace: tCtx.Trace,
			Span:  tCtx.Span,
		}
	}

	return pp, nil
}

func constructPolicyOutputs(outputs map[string]map[string]any, roles map[string]RoleT, policyID string, revisionIdx int64) (map[string]Output, error) {
	result := make(map[string]Output, len(outputs))

	for k, v := range outputs {
		typeStr, ok := v["type"].(string)
		if !ok {
			return nil, fmt.Errorf("missing or invalid output type: %+v", v)
		}
		p := Output{
			Name:        k,
			Type:        typeStr,
			PolicyID:    policyID,
			RevisionIdx: revisionIdx,
		}

		if role, ok := roles[k]; ok {
			p.Role = &role
		}

		result[k] = p
	}

	return result, nil
}

func parsePerms(permsRaw json.RawMessage) (RoleMapT, error) {
	permMap, err := smap.Parse(permsRaw)
	if err != nil {
		return nil, err
	}

	// iterate across the keys
	m := make(RoleMapT, len(permMap))
	for k := range permMap {
		v := permMap.GetMap(k)

		if v != nil {
			var r RoleT

			// Stable hash on permissions payload
			// permission hash created here
			if r.Sha2, err = v.Hash(); err != nil {
				return nil, err
			}

			// Re-marshal, the payload for each section
			if r.Raw, err = json.Marshal(v); err != nil {
				return nil, err
			}
			m[k] = r
		}
	}

	return m, nil
}

// findDefaultName returns the name of the 1st output with the "elasticsearch" type or falls back to behaviour that relies on deprecated fields.
//
// Previous fleet-server and elastic-agent released had a default output which was removed Sept 2021.
func findDefaultOutputName(outputs map[string]map[string]any) (string, error) {
	// iterate across the keys finding the defaults
	var defaults []string
	var ESdefaults []string
	for k, v := range outputs {
		if v != nil {
			typeStr, ok := v["type"].(string)
			if ok && typeStr == OutputTypeElasticsearch {
				ESdefaults = append(ESdefaults, k)
				continue
			}

			fleetServer, ok := v[FieldOutputFleetServer]
			if !ok {
				defaults = append(defaults, k)
				continue
			}
			fsMap, ok := fleetServer.(map[string]any)
			if ok {
				str, ok := fsMap[FieldOutputServiceToken].(string)
				if ok && str == "" {
					defaults = append(defaults, k)
					continue
				}
			}
		}
	}
	// Prefer ES outputs over other types
	defaults = append(ESdefaults, defaults...)

	// Note: When updating this logic to support multiple outputs, this logic
	// should change to not be order dependent.
	if len(defaults) > 0 {
		return defaults[0], nil
	}

	return "", ErrDefaultOutputNotFound
}
