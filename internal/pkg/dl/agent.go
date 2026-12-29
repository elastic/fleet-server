// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package dl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/dsl"
	"github.com/elastic/fleet-server/v7/internal/pkg/es"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"

	"go.elastic.co/apm/v2"
)

const (
	FieldAccessAPIKeyID = "access_api_key_id"
)

var (
	queryAgentByAccessAPIKeyID = prepareAgentFindByAccessAPIKeyID()
	queryAgentByEnrollmentID   = prepareAgentFindByEnrollmentID()
)

func prepareAgentFindByAccessAPIKeyID() *dsl.Tmpl {
	return prepareAgentFindByField(FieldAccessAPIKeyID)
}

func prepareAgentFindByEnrollmentID() *dsl.Tmpl {
	return prepareAgentFindByField(FieldEnrollmentID)
}

func prepareAgentFindByField(field string) *dsl.Tmpl {
	return prepareFindByField(field, map[string]any{"version": true})
}

func GetAgent(ctx context.Context, bulker bulk.Bulk, agentID string, opt ...Option) (model.Agent, error) {
	o := newOption(FleetAgents, opt...)
	var agent model.Agent
	data, err := bulker.ReadRaw(ctx, o.indexName, agentID, o.bulkOpts...)
	if err != nil {
		if errors.Is(err, es.ErrElasticNotFound) {
			return model.Agent{}, ErrNotFound
		}
		return model.Agent{}, fmt.Errorf("failed getting agent: %w", err)
	}
	err = json.Unmarshal(data.Source, &agent)
	if err != nil {
		return model.Agent{}, fmt.Errorf("could not unmarshal ES document into model.Agent: %w", err)
	}

	agent.Id = agentID
	agent.SeqNo = data.SeqNo
	agent.Version = data.Version

	return agent, nil
}

func FindAgentByEnrollmentID(ctx context.Context, bulker bulk.Bulk, enrollmentID string, opt ...Option) (model.Agent, error) {
	return findAgent(ctx, bulker, queryAgentByEnrollmentID, FieldEnrollmentID, enrollmentID, opt...)
}

func FindAgentByAccessAPIKeyID(ctx context.Context, bulker bulk.Bulk, apiKeyID string, opt ...Option) (model.Agent, error) {
	return findAgent(ctx, bulker, queryAgentByAccessAPIKeyID, FieldAccessAPIKeyID, apiKeyID, opt...)
}

func findAgent(ctx context.Context, bulker bulk.Bulk, tmpl *dsl.Tmpl, name string, v any, opt ...Option) (model.Agent, error) {
	o := newOption(FleetAgents, opt...)
	res, err := SearchWithOneParam(ctx, bulker, tmpl, o.indexName, name, v, o.bulkOpts...)
	if err != nil {
		return model.Agent{}, fmt.Errorf("failed searching for agent: %w", err)
	}

	if len(res.Hits) == 0 {
		return model.Agent{}, ErrNotFound
	}

	var agent model.Agent
	if err = res.Hits[0].Unmarshal(&agent); err != nil {
		return model.Agent{}, fmt.Errorf("could not unmarshal ES document into model.Agent: %w", err)
	}

	return agent, nil
}

func UpdateAgent(ctx context.Context, bulker bulk.Bulk, agentID string, fields bulk.UpdateFields, opts ...bulk.Opt) error {
	span, ctx := apm.StartSpan(ctx, "updateAgent", "update")
	defer span.End()

	body, err := fields.Marshal()
	if err != nil {
		return err
	}
	return bulker.Update(ctx, FleetAgents, agentID, body, append(opts, bulk.WithRetryOnConflict(3))...)
}
