// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package v1beta1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// VaultStaticSecretSpec defines the desired state of VaultStaticSecret
// +kubebuilder:validation:XValidation:rule="[has(self.path) && size(self.path) > 0, has(self.paths) && size(self.paths) > 0, has(self.pathPrefix) && size(self.pathPrefix) > 0].filter(x, x).size() <= 1",message="path, paths, and pathPrefix are mutually exclusive"
// +kubebuilder:validation:XValidation:rule="!has(self.version) || self.version == 0 || ((!has(self.paths) || size(self.paths) == 0) && (!has(self.pathPrefix) || size(self.pathPrefix) == 0))",message="version is only supported with path"
// +kubebuilder:validation:XValidation:rule="!has(self.pathPrefix) || size(self.pathPrefix) == 0 || (has(self.refreshAfter) && size(self.refreshAfter) > 0)",message="refreshAfter is required with pathPrefix"
// +kubebuilder:validation:XValidation:rule="!has(self.recursive) || !self.recursive || (has(self.pathPrefix) && size(self.pathPrefix) > 0)",message="recursive is only supported with pathPrefix"
// +kubebuilder:validation:XValidation:rule="!has(self.keyConflict) || self.keyConflict != 'Overwrite' || !has(self.pathPrefix) || size(self.pathPrefix) == 0",message="keyConflict Overwrite is only supported with paths"
type VaultStaticSecretSpec struct {
	// VaultAuthRef to the VaultAuth resource, can be prefixed with a namespace,
	// eg: `namespaceA/vaultAuthRefB`. If no namespace prefix is provided it will default to the
	// namespace of the VaultAuth CR. If no value is specified for VaultAuthRef the Operator will
	// default to the `default` VaultAuth, configured in the operator's namespace.
	VaultAuthRef string `json:"vaultAuthRef,omitempty"`
	// Namespace of the secrets engine mount in Vault. If not set, the namespace that's
	// part of VaultAuth resource will be inferred.
	Namespace string `json:"namespace,omitempty"`
	// RefreshAfter a period of time, in duration notation e.g. 30s, 1m, 24h
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(s|m|h))$`
	RefreshAfter string `json:"refreshAfter,omitempty"`
	// HMACSecretData determines whether the Operator computes the
	// HMAC of the Secret's data. The MAC value will be stored in
	// the resource's Status.SecretMac field, and will be used for drift detection
	// and during incoming Vault secret comparison.
	// Enabling this feature is recommended to ensure that Secret's data stays consistent with Vault.
	// +kubebuilder:default=true
	HMACSecretData *bool `json:"hmacSecretData,omitempty"`
	// RolloutRestartTargets should be configured whenever the application(s) consuming the Vault secret does
	// not support dynamically reloading a rotated secret.
	// In that case one, or more RolloutRestartTarget(s) can be configured here. The Operator will
	// trigger a "rollout-restart" for each target whenever the Vault secret changes between reconciliation events.
	// All configured targets will be ignored if HMACSecretData is set to false.
	// See RolloutRestartTarget for more details.
	RolloutRestartTargets []RolloutRestartTarget `json:"rolloutRestartTargets,omitempty"`
	// Destination provides configuration necessary for syncing the Vault secret to Kubernetes.
	Destination Destination `json:"destination"`
	// SyncConfig configures sync behavior from Vault to VSO
	SyncConfig *SyncConfig `json:"syncConfig,omitempty"`

	VaultStaticSecretCommon `json:",inline"`

	// Paths of the secrets in Vault to merge into the destination Secret. All
	// paths are read from Mount. The sync fails if any one of the paths cannot be
	// read, or does not contain any data. Mutually exclusive with Path and
	// PathPrefix.
	// The order is significant when KeyConflict is set to `Overwrite`.
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=200
	// +kubebuilder:validation:items:MinLength=1
	Paths []string `json:"paths,omitempty"`
	// PathPrefix is a folder in Vault. All secrets found directly under it are
	// merged into the destination Secret. Set Recursive to include its sub-folders.
	// Use `/` for the root of Mount. Requires RefreshAfter, since that is how newly
	// added secrets are discovered. The Vault policy must grant the `list`
	// capability on `<mount>/metadata/<pathPrefix>/*` for kv-v2, or
	// `<mount>/<pathPrefix>/*` for kv-v1, in addition to `read` on the secrets.
	// At most 200 secrets, and 10 levels of folders are supported.
	// Mutually exclusive with Path and Paths.
	PathPrefix string `json:"pathPrefix,omitempty"`
	// Recursive includes the secrets from all sub-folders of PathPrefix.
	Recursive bool `json:"recursive,omitempty"`
	// KeyConflict controls how the keys of multiple secrets are merged. Only
	// applies to Paths and PathPrefix.
	// `Error`: the sync fails if the same key is found in more than one secret.
	// `Overwrite`: the value from the last of Paths that contains the key is used.
	// Not supported with PathPrefix, since the order of its secrets depends on their
	// names, any new secret could unexpectedly replace the value of another.
	// `Prefix`: all keys are prefixed with the path of their secret, relative to
	// PathPrefix if set. Any characters that are not valid in a Secret's key are
	// replaced by `_`, e.g. the key `password` from `app/db` becomes
	// `app_db_password`.
	// Templates are rendered from the merged keys, `.Metadata` is always empty for
	// Paths and PathPrefix.
	// Defaults to `Error`.
	// +kubebuilder:validation:Enum={Error,Overwrite,Prefix}
	KeyConflict string `json:"keyConflict,omitempty"`
}

type VaultStaticSecretCommon struct {
	// Mount for the secret in Vault
	Mount string `json:"mount"`
	// Path of the secret in Vault, corresponds to the `path` parameter for:
	// kv-v1: https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v1#read-secret
	// kv-v2: https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#read-secret-version
	// +optional
	Path string `json:"path,omitempty"`
	// Version of the secret to fetch. Only valid for type kv-v2. Corresponds to version query parameter:
	// https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#version
	// This field should normally be omitted, unless you want to lock the sync to a specific version of the secret and ignore updates.
	// +kubebuilder:validation:Minimum=0
	Version int `json:"version,omitempty"`
	// Type of the Vault static secret
	// +kubebuilder:validation:Enum={kv-v1,kv-v2}
	Type string `json:"type"`
}

// VaultStaticSecretCollectable defines a static secret that is included in a CSISecrets resource.
// +kubebuilder:validation:XValidation:rule="has(self.path)",message="path is required"
type VaultStaticSecretCollectable struct {
	VaultStaticSecretCommon `json:",inline"`
	// Transformation provides configuration for transforming the secret data before
	// it is stored in the CSI volume.
	Transformation *Transformation `json:"transformation,omitempty"`
}

// SyncConfig configures sync behavior from Vault to VSO
type SyncConfig struct {
	// InstantUpdates is a flag to indicate that event-driven updates are
	// enabled for this secret. When enabled, VSO subscribes to Vault's event
	// streaming API and reconciles immediately when a change is detected.
	// On event-triggered reconciles, VSO automatically attaches the
	// X-Vault-Index header to Vault requests to prevent stale reads on Vault
	// Performance Standbys. Requires Vault 1.20+ for X-Vault-Index support.
	InstantUpdates bool `json:"instantUpdates,omitempty"`
}

// VaultStaticSecretStatus defines the observed state of VaultStaticSecret
type VaultStaticSecretStatus struct {
	// LastGeneration is the Generation of the last reconciled resource.
	LastGeneration int64 `json:"lastGeneration"`
	// SecretMAC used when deciding whether new Vault secret data should be synced.
	//
	// The controller will compare the "new" Vault secret data to this value using HMAC,
	// if they are different, then the data will be synced to the Destination.
	//
	// The SecretMac is also used to detect drift in the Destination Secret's Data.
	// If drift is detected the data will be synced to the Destination.
	SecretMAC string `json:"secretMAC,omitempty"`
	// VaultClientMeta contains the status of the Vault client and is used during
	// resource reconciliation.
	VaultClientMeta VaultClientMeta `json:"vaultClientMeta,omitempty"`
	// Conditions hold information that can be used by other apps to determine the
	// health of the resource instance.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

// VaultStaticSecret is the Schema for the vaultstaticsecrets API
// +kubebuilder:printcolumn:name="Synced",type="string",JSONPath=`.status.conditions[?(@.type == "SecretSynced")].status`,description="secret sync status"
// +kubebuilder:printcolumn:name="Healthy",type="string",JSONPath=`.status.conditions[?(@.type == "Healthy")].status`,description="health status"
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=`.status.conditions[?(@.type == "Ready")].status`,description="resource ready"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=`.metadata.creationTimestamp`,description="resource age"
type VaultStaticSecret struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   VaultStaticSecretSpec   `json:"spec,omitempty"`
	Status VaultStaticSecretStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// VaultStaticSecretList contains a list of VaultStaticSecret
type VaultStaticSecretList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VaultStaticSecret `json:"items"`
}

func init() {
	SchemeBuilder.Register(&VaultStaticSecret{}, &VaultStaticSecretList{})
}
