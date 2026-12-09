// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package dl

import "github.com/elastic/fleet-server/v7/internal/pkg/sqn"

// Indices names
const (
	FleetActions           = ".fleet-actions"
	FleetActionsResults    = ".fleet-actions-results"
	FleetAgents            = ".fleet-agents"
	FleetArtifacts         = ".fleet-artifacts"
	FleetEnrollmentAPIKeys = ".fleet-enrollment-api-keys"
	FleetPolicies          = ".fleet-policies"
	FleetOutputHealth      = "logs-fleet_server.output_health-default"
)

// Query fields
const (
	FieldSeqNo  = "_seq_no"
	FieldSource = "_source"
	FieldID     = "_id"

	FieldMaxSeqNo    = "max_seq_no"
	FieldActionSeqNo = "action_seq_no"

	FieldActionID                      = "action_id"
	FieldAgent                         = "agent"
	FieldAgentVersion                  = "version"
	FieldLastCheckin                   = "last_checkin"
	FieldLastCheckinStatus             = "last_checkin_status"
	FieldLastCheckinMessage            = "last_checkin_message"
	FieldLocalMetadata                 = "local_metadata"
	FieldComponents                    = "components"
	FieldAgentPolicyID                 = "agent_policy_id"
	FieldDefaultFleetServer            = "default_fleet_server"
	FieldPolicyID                      = "policy_id"
	FieldPolicyBaseID                  = "policy_base_id"
	FieldOutputs                       = "outputs"
	FieldPolicyOutputAPIKey            = "api_key"
	FieldPolicyOutputAPIKeyID          = "api_key_id"
	FieldPolicyOutputPermissionsHash   = "permissions_hash"
	FieldPolicyOutputToRetireAPIKeyIDs = "to_retire_api_key_ids" //nolint:gosec // false positive
	FieldPolicyRevisionIdx             = "policy_revision_idx"
	FieldPolicyResend                  = "policy_resend"
	FieldRevisionIdx                   = "revision_idx"
	FieldUnenrolledReason              = "unenrolled_reason"
	FiledType                          = "type"
	FieldUnhealthyReason               = "unhealthy_reason"
	FieldSequenceNum                   = "sequence_num"
	FieldHealth                        = "health"
	FieldCapabilities                  = "capabilities"
	FieldEffectiveConfig               = "effective_config"

	FieldActive                = "active"
	FieldNamespaces            = "namespaces"
	FieldTags                  = "tags"
	FieldTagsHash              = "tags_hash"
	FieldUpdatedAt             = "updated_at"
	FieldUnenrolledAt          = "unenrolled_at"
	FieldUninstallPending      = "uninstall_pending"
	FieldUninstallPendingSince = "uninstall_pending_since"
	FieldUninstallTransitionAt = "uninstall_transition_at"
	FieldUpgradedAt            = "upgraded_at"
	FieldUpgradeStartedAt      = "upgrade_started_at"
	FieldUpgradeDetails        = "upgrade_details"
	FieldUpgradeAttempts       = "upgrade_attempts"
	FieldUpgradeInfo           = "upgrade"
	FieldAvailableRollbacks    = "rollbacks"

	FieldAuditUnenrolledTime   = "audit_unenrolled_time"
	FieldAuditUnenrolledReason = "audit_unenrolled_reason"
	FieldUninstalledAt         = "uninstalled_at"

	FieldArtifactManifest = "artifact_manifest"
	FieldArtifacts        = "artifacts"
	FieldDecodedSha256    = "decoded_sha256"
	FieldIdentifier       = "identifier"
	FieldSharedID         = "shared_id"
	FieldEnrollmentID     = "enrollment_id"
)

// Private constants
const (
	defaultSeqNo     = sqn.UndefinedSeqNo
	seqNoPrimaryTerm = "seq_no_primary_term"
)
