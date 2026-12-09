// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package model

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/elastic/beats/v7/pkg/str"

	"github.com/elastic/fleet-server/v7/internal/pkg/smap"
)

var (
	errInvalidStartTime     = errors.New("invalid start time")
	errAgentIndexOutOfRange = errors.New("agent index out of range")
)

// Time returns the time for the current leader.
func (m *PolicyLeader) Time() (time.Time, error) {
	return time.Parse(time.RFC3339Nano, m.Timestamp)
}

// SetTime sets the timestamp.
func (m *PolicyLeader) SetTime(t time.Time) {
	m.Timestamp = t.Format(time.RFC3339Nano)
}

// Time returns the time for the server.
func (m *Server) Time() (time.Time, error) {
	return time.Parse(time.RFC3339Nano, m.Timestamp)
}

// SetTime sets the timestamp.
func (m *Server) SetTime(t time.Time) {
	m.Timestamp = t.Format(time.RFC3339Nano)
}

// CheckDifferentVersion returns Agent version if it is different from ver, otherwise return empty string
func (a *Agent) CheckDifferentVersion(ver string) string {
	if a == nil {
		return ""
	}

	if a.Agent == nil || ver != a.Agent.Version {
		return ver
	}

	return ""
}

// APIKeyIDs returns all the API keys, the valid, in-use as well as the one
// marked to be retired. This includes the access API key (used to communicate
// with Fleet) and all output API keys.
func (a *Agent) APIKeyIDs() []ToRetireAPIKeyIdsItems {
	if a == nil {
		return nil
	}
	keys := make([]ToRetireAPIKeyIdsItems, 0, len(a.Outputs)+1)
	if a.AccessAPIKeyID != "" {
		keys = append(keys, ToRetireAPIKeyIdsItems{
			ID:        a.AccessAPIKeyID,
			Output:    "",
			RetiredAt: "",
		})
	}

	keys = append(keys, a.OutputAPIKeyIDs()...)

	return keys
}

// OutputAPIKeyIDs returns the API keys used by the agent's outputs (for example
// the Elasticsearch output), both the in-use keys and the ones marked to be
// retired. Unlike APIKeyIDs it deliberately excludes the access API key, so it
// can be used to invalidate an agent's output keys (stopping it from shipping
// data) while keeping it able to communicate with Fleet.
func (a *Agent) OutputAPIKeyIDs() []ToRetireAPIKeyIdsItems {
	if a == nil {
		return nil
	}
	keys := make([]ToRetireAPIKeyIdsItems, 0, len(a.Outputs))
	for outputName, output := range a.Outputs {
		if output.APIKeyID != "" {
			name := ""
			if outputName != "default" {
				name = outputName
			}
			keys = append(keys, ToRetireAPIKeyIdsItems{
				ID:         output.APIKeyID,
				Output:     name,
				RetiredAt:  "",
				OutputType: output.Type,
			})
		}
		for _, key := range output.ToRetireAPIKeyIds {
			if key.ID != "" {
				keys = append(keys, key)
			}
		}
	}

	return keys
}

// FeatureIncludeTagsInEvents is the policy feature that adds the agent tags to the events.
const FeatureIncludeTagsInEvents = "include_tags_in_events"

// FeatureEnabled reports whether agent.features.<name>.enabled is true in the policy.
func (d *PolicyData) FeatureEnabled(name string) bool {
	if d == nil {
		return false
	}
	features, _ := d.Agent["features"].(map[string]any)
	feature, _ := features[name].(map[string]any)
	enabled, _ := feature["enabled"].(bool)
	return enabled
}

func ClonePolicyData(d *PolicyData) *PolicyData {
	if d == nil {
		return nil
	}
	res := &PolicyData{
		Agent:             maps.Clone(d.Agent),
		Fleet:             maps.Clone(d.Fleet),
		ID:                d.ID,
		Inputs:            nil, // populated below; stays nil when d.Inputs is nil
		OutputPermissions: bytes.Clone(d.OutputPermissions),
		Outputs:           cloneMap(d.Outputs),
		Revision:          d.Revision,
		SecretReferences:  slices.Clone(d.SecretReferences),

		// OTel config: deep-clone so prepareOTelExporters can mutate per-component
		// maps in-place without racing across concurrent processPolicy calls.
		Connectors: cloneOTelSection(d.Connectors),
		Exporters:  cloneOTelSection(d.Exporters),
		Extensions: cloneOTelSection(d.Extensions),
		Processors: cloneOTelSection(d.Processors),
		Receivers:  cloneOTelSection(d.Receivers),
	}
	if len(d.Inputs) > 0 {
		res.Inputs = make([]map[string]any, len(d.Inputs))
		for i, m := range d.Inputs {
			res.Inputs[i] = maps.Clone(m)
		}
	}
	if d.Signed != nil {
		res.Signed = &Signed{
			Data:      d.Signed.Data,
			Signature: d.Signed.Signature,
		}
	}
	if d.Service != nil {
		res.Service = cloneOTelService(d.Service)
	}
	return res
}

func (a *Agent) ComputeTagsHash() (string, error) {
	tags := str.MakeSet(a.Tags...).ToSlice()
	if len(tags) == 0 {
		return "", nil
	}
	return smap.Map{"tags": tags}.Hash()
}

// ActionRollout builds per-agent actions for an Action across its rollout window.
type ActionRollout struct {
	action   Action
	start    time.Time
	duration time.Duration
	total    int
}

// NewActionRollout prepares an Action for per-agent dispatch by parsing its start time once.
func NewActionRollout(a Action) (ActionRollout, error) {
	r := ActionRollout{
		action:   a,
		duration: time.Duration(a.RolloutDurationSeconds) * time.Second,
		total:    len(a.Agents),
	}
	r.action.Agents = nil
	r.action.StartTime = ""

	if a.StartTime == "" {
		return r, nil
	}
	start, err := time.Parse(time.RFC3339, a.StartTime)
	if err != nil {
		return r, fmt.Errorf("%w: %w", errInvalidStartTime, err)
	}
	r.start = start
	return r, nil
}

// ForAgent returns the action for the target agent at position i with its start time in the
// rollout.
func (r ActionRollout) ForAgent(i int) (Action, error) {
	if i < 0 || i >= r.total {
		return Action{}, fmt.Errorf("%w: %d for %d agents", errAgentIndexOutOfRange, i, r.total)
	}
	a := r.action
	if !r.start.IsZero() {
		offset := (r.duration * time.Duration(i)) / time.Duration(r.total)
		a.StartTime = r.start.Add(offset).Format(time.RFC3339)
	}
	return a, nil
}

func cloneOTelService(s *Service) *Service {
	var clone Service
	clone.Extensions = slices.Clone(s.Extensions)
	if len(s.Pipelines) > 0 {
		clone.Pipelines = make(map[string]*PipelinesItem)
		for id, pipeline := range s.Pipelines {
			clone.Pipelines[id] = &PipelinesItem{
				Exporters:  slices.Clone(pipeline.Exporters),
				Processors: slices.Clone(pipeline.Processors),
				Receivers:  slices.Clone(pipeline.Receivers),
			}
		}
	}
	return &clone
}

// deepCloneMapAny recursively deep-clones a map[string]any. This is required
// for output and OTel configs because secret.ProcessOutputSecret/setSecretPath
// and prepareOTelExporters mutate nested map entries in-place.
func deepCloneMapAny(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	r := make(map[string]any, len(m))
	for k, v := range m {
		switch vt := v.(type) {
		case map[string]any:
			r[k] = deepCloneMapAny(vt)
		case []any:
			r[k] = deepCloneSliceAny(vt)
		default:
			r[k] = v
		}
	}
	return r
}

func deepCloneSliceAny(s []any) []any {
	if s == nil {
		return nil
	}
	r := make([]any, len(s))
	for i, v := range s {
		switch vt := v.(type) {
		case map[string]any:
			r[i] = deepCloneMapAny(vt)
		case []any:
			r[i] = deepCloneSliceAny(vt)
		default:
			r[i] = v
		}
	}
	return r
}

// cloneMap does a deep copy on a map of objects
// TODO generics?
func cloneMap(m map[string]map[string]any) map[string]map[string]any {
	if m == nil {
		return nil
	}
	r := make(map[string]map[string]any)
	for k, v := range m {
		r[k] = deepCloneMapAny(v)
	}
	return r
}

// cloneOTelSection deep-clones a map[string]any where values are map[string]any
// component configs. prepareOTelExporters mutates these inner maps in-place, so a
// shallow clone of the outer map is not enough for concurrent safety.
func cloneOTelSection(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	r := make(map[string]any, len(m))
	for k, v := range m {
		if vmap, ok := v.(map[string]any); ok {
			r[k] = deepCloneMapAny(vmap)
		} else {
			r[k] = v
		}
	}
	return r
}
