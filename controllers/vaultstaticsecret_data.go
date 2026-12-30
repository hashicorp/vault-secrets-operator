// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package controllers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	secretsv1beta1 "github.com/hashicorp/vault-secrets-operator/api/v1beta1"
	"github.com/hashicorp/vault-secrets-operator/consts"
	"github.com/hashicorp/vault-secrets-operator/vault"
)

const (
	// keyConflictPrefix prefixes all keys with the path of their Vault secret.
	keyConflictPrefix = "Prefix"
	// keyConflictOverwrite uses the value from the last path that contains the key.
	keyConflictOverwrite = "Overwrite"

	// maxStaticSecretPaths is the maximum number of Vault secrets that can be
	// merged into a single K8s Secret.
	maxStaticSecretPaths = 200
	// maxStaticSecretDepth is the maximum number of folder levels that are listed
	// below, and including, spec.pathPrefix.
	maxStaticSecretDepth = 10
)

// invalidSecretKeyCharsRe matches all characters that are not allowed in the
// key of a K8s Secret.
var invalidSecretKeyCharsRe = regexp.MustCompile(`[^-._a-zA-Z0-9]`)

// staticSecretConfigError is returned when the VaultStaticSecret can not be
// synced because of its configuration, or the contents of the Vault secrets, as
// opposed to a failed Vault request.
type staticSecretConfigError struct {
	msg string
}

func (e *staticSecretConfigError) Error() string {
	return e.msg
}

func newStaticSecretConfigError(format string, args ...any) error {
	return &staticSecretConfigError{msg: fmt.Sprintf(format, args...)}
}

// staticSecretData holds the data from all Vault secrets of a VaultStaticSecret.
type staticSecretData struct {
	// data contains the merged key/value pairs.
	data map[string]any
	// raw is the data that is stored in the destination's _raw key.
	raw map[string]any
	// paths of the Vault secrets that data was read from, relative to the mount.
	paths []string
}

// readVaultStaticSecretData reads all Vault secrets configured in spec, from
// either spec.path, spec.paths, or spec.pathPrefix. It is all or nothing: an
// error is returned if any of the requests fail, so that the destination never
// ends up with partial data.
func readVaultStaticSecretData(ctx context.Context, c vault.ClientBase,
	spec secretsv1beta1.VaultStaticSecretSpec, headers http.Header,
) (*staticSecretData, error) {
	switch spec.Type {
	case consts.KVSecretTypeV1, consts.KVSecretTypeV2:
	default:
		return nil, newStaticSecretConfigError("unsupported secret type %q", spec.Type)
	}

	var root string
	var paths []string
	switch {
	case len(spec.Paths) > 0 && spec.PathPrefix != "":
		return nil, newStaticSecretConfigError("paths and pathPrefix are mutually exclusive")
	case spec.PathPrefix != "" && spec.KeyConflict == keyConflictOverwrite:
		return nil, newStaticSecretConfigError("keyConflict=%s is only supported with paths", keyConflictOverwrite)
	case spec.PathPrefix != "":
		var err error
		root = strings.Trim(spec.PathPrefix, "/")
		paths, err = listVaultStaticSecretPaths(ctx, c, spec, root, headers)
		if err != nil {
			return nil, err
		}
	case len(spec.Paths) > 0:
		for _, p := range spec.Paths {
			p = strings.Trim(p, "/")
			if p == "" {
				return nil, newStaticSecretConfigError("paths contains an empty path")
			}
			// only read duplicates once, at their last position to honor the order for
			// keyConflictOverwrite.
			if i := slices.Index(paths, p); i >= 0 {
				paths = slices.Delete(paths, i, i+1)
			}
			paths = append(paths, p)
		}
	case spec.Path == "":
		// not enforced by the CRD, since that would block updates to pre-existing
		// resources that have an empty path, including the removal of their finalizer.
		return nil, newStaticSecretConfigError("one of path, paths, or pathPrefix must be set")
	default:
		kvReq, err := newKVRequest(spec, headers)
		if err != nil {
			return nil, err
		}

		resp, err := c.Read(ctx, kvReq)
		if err != nil {
			return nil, err
		}

		return &staticSecretData{
			data:  resp.Data(),
			raw:   resp.Secret().Data,
			paths: []string{spec.Path},
		}, nil
	}

	result := &staticSecretData{
		data: make(map[string]any),
	}
	// sources maps each key to the path of its Vault secret.
	sources := make(map[string]string)
	conflicts := make(map[string][]string)
	for _, p := range paths {
		reqSpec := spec
		reqSpec.Path = p
		reqSpec.Version = 0
		kvReq, err := newKVRequest(reqSpec, headers)
		if err != nil {
			return nil, err
		}

		resp, err := c.Read(ctx, kvReq)
		if err != nil {
			return nil, fmt.Errorf("failed to read path %q: %w", p, err)
		}

		data := resp.Data()
		if data == nil {
			// the latest version of a kv-v2 secret has been deleted, it is still
			// included when listing its folder.
			if spec.PathPrefix != "" {
				continue
			}
			return nil, newStaticSecretConfigError("no data found at path %q, it may have been deleted", p)
		}

		result.paths = append(result.paths, p)
		for k, v := range data {
			if spec.KeyConflict == keyConflictPrefix {
				k = prefixedSecretKey(root, p, k)
			}

			if other, ok := sources[k]; ok && spec.KeyConflict != keyConflictOverwrite {
				if len(conflicts[k]) == 0 {
					conflicts[k] = []string{other}
				}
				conflicts[k] = append(conflicts[k], p)
				continue
			}
			sources[k] = p
			result.data[k] = v
		}
	}

	if len(result.paths) == 0 {
		// do not wipe the destination because of a typo, or an emptied folder.
		return nil, newStaticSecretConfigError("no secrets found under pathPrefix %q", spec.PathPrefix)
	}

	if len(conflicts) > 0 {
		var msgs []string
		for k, v := range conflicts {
			msgs = append(msgs, fmt.Sprintf("%q in [%s]", k, strings.Join(v, ", ")))
		}
		slices.Sort(msgs)
		return nil, newStaticSecretConfigError(
			"found the same key in more than one secret, consider setting keyConflict: %s",
			strings.Join(msgs, "; "))
	}

	// follow the structure of a single secret's response.
	result.raw = result.data
	if spec.Type == consts.KVSecretTypeV2 {
		result.raw = map[string]any{"data": result.data}
	}

	return result, nil
}

// listVaultStaticSecretPaths returns the sorted paths of all secrets under root,
// including those from its sub-folders if spec.recursive is set.
func listVaultStaticSecretPaths(ctx context.Context, c vault.ClientBase,
	spec secretsv1beta1.VaultStaticSecretSpec, root string, headers http.Header,
) ([]string, error) {
	var paths []string
	var walk func(folder string, depth int) error
	walk = func(folder string, depth int) error {
		if depth > maxStaticSecretDepth {
			return newStaticSecretConfigError(
				"pathPrefix %q exceeds the maximum of %d folder levels", spec.PathPrefix, maxStaticSecretDepth)
		}

		parts := []string{spec.Mount}
		if spec.Type == consts.KVSecretTypeV2 {
			parts = append(parts, "metadata")
		}
		if folder != "" {
			parts = append(parts, folder)
		}

		// Vault handles this as a LIST request.
		resp, err := c.Read(ctx, vault.NewReadRequest(
			vault.JoinPath(parts...), url.Values{"list": []string{"true"}}, headers))
		if err != nil {
			return fmt.Errorf("failed to list folder %q: %w", folder, err)
		}

		keys, ok := resp.Data()["keys"].([]any)
		if !ok {
			return fmt.Errorf("failed to list folder %q: invalid response, no keys found", folder)
		}

		for _, v := range keys {
			name, ok := v.(string)
			if !ok || strings.Trim(name, "/") == "" {
				return fmt.Errorf("failed to list folder %q: invalid key %v", folder, v)
			}

			p := name
			if folder != "" {
				p = vault.JoinPath(folder, name)
			}

			if strings.HasSuffix(p, "/") {
				if spec.Recursive {
					if err := walk(strings.TrimSuffix(p, "/"), depth+1); err != nil {
						return err
					}
				}
				continue
			}

			if len(paths) == maxStaticSecretPaths {
				return newStaticSecretConfigError(
					"pathPrefix %q exceeds the maximum of %d secrets", spec.PathPrefix, maxStaticSecretPaths)
			}
			paths = append(paths, p)
		}

		return nil
	}

	if err := walk(root, 1); err != nil {
		return nil, err
	}

	slices.Sort(paths)
	return paths, nil
}

// prefixedSecretKey returns the K8s Secret key for a key from the Vault secret at
// path. The prefix is relative to root.
func prefixedSecretKey(root, path, key string) string {
	if root != "" {
		path = strings.TrimPrefix(path, root+"/")
	}
	return invalidSecretKeyCharsRe.ReplaceAllString(path+"_"+key, "_")
}

// vaultEventPaths returns the Vault event path for each of the secret paths. For
// KV v2, Vault emits events with the API path including /data/.
func vaultEventPaths(spec secretsv1beta1.VaultStaticSecretSpec, paths []string) []string {
	result := make([]string, 0, len(paths))
	for _, p := range paths {
		if spec.Type == consts.KVSecretTypeV2 {
			result = append(result, vault.JoinPath(spec.Mount, "data", p))
		} else {
			result = append(result, vault.JoinPath(spec.Mount, p))
		}
	}
	return result
}
