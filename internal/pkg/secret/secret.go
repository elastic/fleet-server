// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package secret

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/smap"
)

const (
	FieldSecrets = "secrets"
)

var (
	secretRegex = regexp.MustCompile(`\$co\.elastic\.secret{([^}]*)}`)
)

// read secret values that belong to the agent policy's secret references, returns secrets as id:value map
func GetSecretValues(ctx context.Context, secretRefs []model.SecretReferencesItems, bulker bulk.Bulk) (map[string]string, error) {
	if len(secretRefs) == 0 {
		return nil, nil
	}

	ids := make([]string, 0, len(secretRefs))
	for _, ref := range secretRefs {
		ids = append(ids, ref.ID)
	}

	results, err := bulker.ReadSecrets(ctx, ids)
	if err != nil {
		return nil, err
	}

	return results, nil
}

// read inputs and secret_references from agent policy
// replace values of secret refs in inputs and input streams properties
func ProcessInputsSecrets(data *model.PolicyData, secretValues map[string]string) ([]map[string]any, []string) {
	if len(data.Inputs) == 0 {
		// No inputs, so no secret references in them to replace.
		return nil, nil
	}

	if len(data.SecretReferences) == 0 {
		// No list of secret references to replace. Return inputs as is.
		return data.Inputs, nil
	}

	// Unfortunately, there are two ways (formats) of specifying secret references in
	// policies: inline and path (see https://github.com/elastic/fleet-server/pull/5852).
	// So we try replacing secret references in both formats.

	inputs, keys := processInputsWithInlineSecrets(data, secretValues)

	data.Inputs = inputs
	i, k := processInputsWithPathSecrets(data, secretValues)

	inputs = i
	keys = append(keys, k...)

	return inputs, keys
}

// processInputsWithInlineSecrets reads inputs and secret_references from agent policy and replaces
// the values of secret refs in inputs and input streams properties using the old format
// for specifying secrets: <path>: $co.elastic.secret{<secret ref>}
func processInputsWithInlineSecrets(data *model.PolicyData, secretValues map[string]string) ([]map[string]any, []string) {
	result := make([]map[string]any, 0, len(data.Inputs))
	keys := make([]string, 0)
	for i, input := range data.Inputs {
		replacedInput, ks := replaceInlineSecretRefsInMap(input, secretValues)
		for _, key := range ks {
			keys = append(keys, "inputs."+strconv.Itoa(i)+"."+key)
		}
		result = append(result, replacedInput)
	}
	return result, keys
}

// processInputsWithPathSecrets reads inputs and secret_references from agent policy and replaces
// the values of secret refs in inputs and input streams properties using the new format
// for specifying secrets: secrets.<path-to-key>.<key>.id:<secret ref>
func processInputsWithPathSecrets(data *model.PolicyData, secretValues map[string]string) ([]map[string]any, []string) {
	result := make([]map[string]any, 0, len(data.Inputs))
	keys := make([]string, 0)

	for i, inp := range data.Inputs {
		input := smap.Map(inp)
		replacedInput, ks := replacePathSecretRefsInMap(input, secretValues)
		for _, key := range ks {
			keys = append(keys, "inputs."+strconv.Itoa(i)+"."+key)
		}
		result = append(result, replacedInput)
	}

	return result, keys
}

func replacePathSecretRefsInMap(m smap.Map, secretValues map[string]string) (map[string]any, []string) {
	result := make(map[string]any, len(m))
	keys := make([]string, 0)

	// Check if there are any secrets at the top level of the map
	// and replace them.
	mSecrets := m.GetMap(FieldSecrets)
	delete(m, FieldSecrets)

	secrets := getSecretIDAndPath(mSecrets)

	for _, secret := range secrets {
		var key string
		for _, p := range secret.Path {
			if key == "" {
				key = p
				continue
			}
			key = key + "." + p
		}
		keys = append(keys, key)
		setSecretPath(m, secretValues[secret.ID], secret.Path)
	}

	// Next, recurse into nested fields and replace any secrets found there.
	for k, v := range m {
		var r any
		var ks []string

		switch t := v.(type) {
		case map[string]any:
			r, ks = replacePathSecretRefsInMap(t, secretValues)
			for _, key := range ks {
				keys = append(keys, k+"."+key)
			}
		case []any:
			r, ks = replacePathSecretRefsInSlice(t, secretValues)
			for _, key := range ks {
				keys = append(keys, k+"."+key)
			}
		default:
			r = v
		}
		result[k] = r
	}

	return result, keys
}

func replacePathSecretRefsInSlice(arr []any, secretValues map[string]string) ([]any, []string) {
	result := make([]any, len(arr))
	keys := make([]string, 0, len(arr))

	for i, v := range arr {
		var r any
		var ks []string

		switch value := v.(type) {
		case map[string]any:
			r, ks = replacePathSecretRefsInMap(value, secretValues)
		case []any:
			r, ks = replacePathSecretRefsInSlice(value, secretValues)
		default:
			r = v
		}

		for _, key := range ks {
			keys = append(keys, strconv.Itoa(i)+"."+key)
		}
		result[i] = r
	}

	return result, keys
}

// ReplaceActionSecrets replaces secret references in the action data with their
// current values and clears the references from the action.
func ReplaceActionSecrets(ctx context.Context, action *model.Action, bulker bulk.Bulk) error {
	if len(action.SecretReferences) == 0 {
		return nil
	}

	data, err := GetActionDataWithSecrets(ctx, action.Data, action.SecretReferences, bulker)
	if err != nil {
		return err
	}

	action.Data = data
	action.SecretReferences = nil
	return nil
}

func GetActionDataWithSecrets(ctx context.Context, data json.RawMessage, refs []model.SecretReferencesItems, bulker bulk.Bulk) (json.RawMessage, error) {
	if len(refs) == 0 {
		return data, nil
	}

	secretValues, err := GetSecretValues(ctx, refs, bulker)
	if err != nil {
		return data, err
	}

	parsedData, err := smap.Parse(data)
	if err != nil {
		return data, err
	}

	result, _ := replaceInlineSecretRefsInMap(parsedData, secretValues)

	b, err := json.Marshal(result)
	if err != nil {
		return data, err
	}

	return b, nil
}

// replaceInlineSecretRefsInMap replaces all nested secret values in the passed input and returns the resulting input along with a list of keys where inputs have been replaced.
func replaceInlineSecretRefsInMap(input map[string]any, secrets map[string]string) (map[string]any, []string) {
	keys := make([]string, 0)
	result := make(map[string]any, len(input))
	var r any

	for k, v := range input {
		switch value := v.(type) {
		case string:
			ref, replaced := replaceStringRef(value, secrets)
			if replaced {
				keys = append(keys, k)
			}
			r = ref
		case map[string]any:
			ref, ks := replaceInlineSecretRefsInMap(value, secrets)
			for _, key := range ks {
				keys = append(keys, k+"."+key)
			}
			r = ref
		case []any:
			ref, ks := replaceInlineSecretRefsInSlice(value, secrets)
			for _, key := range ks {
				keys = append(keys, k+"."+key)
			}
			r = ref
		default:
			r = v
		}
		result[k] = r
	}
	return result, keys
}

// replaceInlineSecretRefsInSlice replaces all nested secrets within the passed slice and returns the resulting slice along with a list of keys that indicate where values have been replaced.
func replaceInlineSecretRefsInSlice(arr []any, secrets map[string]string) ([]any, []string) {
	keys := make([]string, 0)
	result := make([]any, len(arr))
	var r any

	for i, v := range arr {
		switch value := v.(type) {
		case string:
			ref, replaced := replaceStringRef(value, secrets)
			if replaced {
				keys = append(keys, strconv.Itoa(i))
			}
			r = ref
		case map[string]any:
			ref, ks := replaceInlineSecretRefsInMap(value, secrets)
			for _, key := range ks {
				keys = append(keys, strconv.Itoa(i)+"."+key)
			}
			r = ref
		case []any:
			ref, ks := replaceInlineSecretRefsInSlice(value, secrets)
			for _, key := range ks {
				keys = append(keys, strconv.Itoa(i)+"."+key)
			}
			r = ref
		default:
			r = v
		}
		result[i] = r
	}
	return result, keys
}

type Secret struct {
	Path []string
	ID   string
}

func getSecretIDAndPath(secret smap.Map) []Secret {
	secrets := make([]Secret, 0)

	secretID := secret.GetString("id")
	if secretID != "" {
		secrets = append(secrets, Secret{
			Path: make([]string, 0),
			ID:   secretID,
		})

		return secrets
	}

	for secretKey := range secret {
		newSecrets := getSecretIDAndPath(secret.GetMap(secretKey))

		for _, newSecret := range newSecrets {
			path := append([]string{secretKey}, newSecret.Path...)
			secrets = append(secrets, Secret{
				Path: path,
				ID:   newSecret.ID,
			})
		}
	}

	return secrets
}

func setSecretPath(section smap.Map, secretValue string, secretPaths []string) {
	// Break the recursion
	if len(secretPaths) == 1 {
		section[secretPaths[0]] = secretValue
		return
	}
	path, secretPaths := secretPaths[0], secretPaths[1:]

	if section.GetMap(path) == nil {
		section[path] = make(map[string]any)
	}

	setSecretPath(section.GetMap(path), secretValue, secretPaths)
}

// Read secret from output and mutate output with secret value
func ProcessOutputSecret(output smap.Map, secretValues map[string]string) ([]string, error) {

	// Unfortunately, there are two ways (formats) of specifying secret references in
	// policies: inline and path (see https://github.com/elastic/fleet-server/pull/5852).
	// So we try replacing secret references in both formats.

	keys, err := processMapWithInlineSecrets(output, secretValues)
	if err != nil {
		return nil, fmt.Errorf("failed processing output secret with inline secrets: %w", err)
	}
	k := processMapWithPathSecrets(output, secretValues)

	keys = append(keys, k...)
	return keys, nil
}

// OutputSecretIDs returns the IDs of the secrets referenced by output in either the inline or the
// path format, so only those secrets need to be read to resolve it.
func OutputSecretIDs(output smap.Map) []string {
	pathSecrets := getSecretIDAndPath(output.GetMap(FieldSecrets))
	ids := make([]string, 0, len(pathSecrets))
	for _, s := range pathSecrets {
		ids = append(ids, s.ID)
	}
	return appendInlineSecretIDs(ids, map[string]any(output))
}

func appendInlineSecretIDs(ids []string, v any) []string {
	switch value := v.(type) {
	case string:
		for _, m := range secretRegex.FindAllStringSubmatch(value, -1) {
			ids = append(ids, m[1])
		}
	case map[string]any:
		for _, nested := range value {
			ids = appendInlineSecretIDs(ids, nested)
		}
	case []any:
		for _, nested := range value {
			ids = appendInlineSecretIDs(ids, nested)
		}
	}
	return ids
}

// processMapWithPathSecrets reads secrets from the output and mutates the output with the secret values using
// the new format for specifying secrets: secrets.<path-to-field>.<field>.id:<secret ref>
func processMapWithPathSecrets(m smap.Map, secretValues map[string]string) []string {
	secrets := m.GetMap(FieldSecrets)

	delete(m, FieldSecrets)
	outputSecrets := getSecretIDAndPath(secrets)
	secretReferences := make([]model.SecretReferencesItems, 0, len(outputSecrets))
	keys := make([]string, 0, len(outputSecrets))

	for _, secret := range outputSecrets {
		secretReferences = append(secretReferences, model.SecretReferencesItems{
			ID: secret.ID,
		})
	}
	if len(secretReferences) == 0 {
		return nil
	}

	for _, secret := range outputSecrets {
		var key string
		for _, p := range secret.Path {
			if key == "" {
				key = p
				continue
			}
			key = key + "." + p
		}
		keys = append(keys, key)
		setSecretPath(m, secretValues[secret.ID], secret.Path)
	}
	return keys
}

func processMapWithInlineSecrets(m smap.Map, secretValues map[string]string) ([]string, error) {
	replacedM, keys := replaceInlineSecretRefsInMap(m, secretValues)
	for _, key := range keys {
		rm := smap.Map(replacedM)
		if err := m.Set(key, rm.Get(key)); err != nil {
			return nil, fmt.Errorf("failed processing map with inline secrets: failed to set secret value for key %s: %w", key, err)
		}
	}
	return keys, nil
}

// ProcessMapSecrets reads and replaces secrets in the agent.download section of the policy
func ProcessMapSecrets(m smap.Map, secretValues map[string]string) ([]string, error) {
	// Unfortunately, there are two ways (formats) of specifying secret references in
	// policies: inline and path (see https://github.com/elastic/fleet-server/pull/5852).
	// So we try replacing secret references in both formats.

	keys, err := processMapWithInlineSecrets(m, secretValues)
	if err != nil {
		return nil, fmt.Errorf("failed processing map secrets with inline secrets: %w", err)
	}
	k := processMapWithPathSecrets(m, secretValues)

	keys = append(keys, k...)
	return keys, nil
}

// ParseSecretReference returns the secret ID if value is a $co.elastic.secret{id} reference, otherwise returns ("", false).
func ParseSecretReference(value string) (string, bool) {
	matches := secretRegex.FindStringSubmatch(value)
	if len(matches) > 1 {
		return matches[1], true
	}
	return "", false
}

// MakeSecretReference formats a secret ID as a $co.elastic.secret{id} reference string.
func MakeSecretReference(secretID string) string {
	return "$co.elastic.secret{" + secretID + "}"
}

// replaceStringRef replaces values matching a secret ref regex, e.g. $co.elastic.secret{<secret ref>} -> <secret value>
// and does this for multiple matches
// returns the resulting string value, and if any replacements were made
func replaceStringRef(ref string, secretValues map[string]string) (string, bool) {
	hasReplaced := false
	matches := secretRegex.FindStringSubmatch(ref)
	for len(matches) > 1 {
		secretRef := matches[1]
		if val, ok := secretValues[secretRef]; ok {
			hasReplaced = true
			ref = strings.Replace(ref, matches[0], val, 1)
			matches = secretRegex.FindStringSubmatch(ref)
			continue
		}
		break
	}
	return ref, hasReplaced
}
