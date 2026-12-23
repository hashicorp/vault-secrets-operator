// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package controllers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	vsoconsts "github.com/hashicorp/vault-secrets-operator/consts"
	"github.com/hashicorp/vault-secrets-operator/credentials/provider"
	"github.com/hashicorp/vault-secrets-operator/credentials/vault/consts"

	"github.com/hashicorp/vault-secrets-operator/api/v1beta1"
	secretsv1beta1 "github.com/hashicorp/vault-secrets-operator/api/v1beta1"
	"github.com/hashicorp/vault-secrets-operator/helpers"
	"github.com/hashicorp/vault-secrets-operator/internal/testutils"
	"github.com/hashicorp/vault-secrets-operator/vault"
)

func Test_computeRelativeHorizon(t *testing.T) {
	tests := map[string]struct {
		vds              *secretsv1beta1.VaultDynamicSecret
		expectedInWindow bool
		expectedHorizon  time.Duration
	}{
		"full lease elapsed": {
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 600,
					},
					LastRenewalTime: nowFunc().Unix() - 600,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 67,
				},
			},
			expectedInWindow: true,
			expectedHorizon: time.Until(time.Unix(nowFunc().Unix()-600, 0).Add(
				computeStartRenewingAt(time.Second*600, 67))),
		},
		"two thirds elapsed": {
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 600,
					},
					LastRenewalTime: nowFunc().Unix() - 450,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 67,
				},
			},
			expectedInWindow: true,
			expectedHorizon: time.Unix(nowFunc().Unix()-450, 0).Add(
				computeStartRenewingAt(time.Second*600, 67)).Sub(nowFunc()),
		},
		"one third elapsed": {
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 600,
					},
					LastRenewalTime: nowFunc().Unix() - 200,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 67,
				},
			},
			expectedInWindow: false,
			expectedHorizon: time.Unix(nowFunc().Unix()-200, 0).Add(
				computeStartRenewingAt(time.Second*600, 67)).Sub(nowFunc()),
		},
		"past end of lease": {
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 600,
					},
					LastRenewalTime: nowFunc().Unix() - 800,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 67,
				},
			},
			expectedInWindow: true,
			expectedHorizon: time.Unix(nowFunc().Unix()-800, 0).Add(
				computeStartRenewingAt(time.Second*600, 67)).Sub(nowFunc()),
		},
		"renewalPercent is 0": {
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 600,
					},
					LastRenewalTime: nowFunc().Unix() - 400,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 0,
				},
			},
			expectedInWindow: true,
			expectedHorizon: time.Unix(nowFunc().Unix()-400, 0).Add(
				computeStartRenewingAt(time.Second*600, 0)).Sub(nowFunc()),
		},
		"renewalPercent is cap": {
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 600,
					},
					LastRenewalTime: nowFunc().Unix() - 400,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: renewalPercentCap,
				},
			},
			expectedInWindow: false,
			expectedHorizon: time.Unix(nowFunc().Unix()-400, 0).Add(
				computeStartRenewingAt(time.Second*600, renewalPercentCap)).Sub(nowFunc()),
		},
		"renewalPercent exceeds cap": {
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 600,
					},
					LastRenewalTime: nowFunc().Unix() - 400,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: renewalPercentCap + 1,
				},
			},
			expectedInWindow: false,
			expectedHorizon: time.Unix(nowFunc().Unix()-400, 0).Add(
				computeStartRenewingAt(time.Second*600, renewalPercentCap+1)).Sub(nowFunc()),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			actualHorizon, actualInWindow := computeRelativeHorizon(tt.vds)
			assert.Equal(t, math.Floor(tt.expectedHorizon.Seconds()),
				math.Floor(actualHorizon.Seconds()),
			)
			assert.Equal(t, tt.expectedInWindow, actualInWindow)
		})
	}
}

func TestVaultDynamicSecretReconciler_syncSecret(t *testing.T) {
	type fields struct {
		Client        client.Client
		runtimePodUID types.UID
	}
	type args struct {
		ctx     context.Context
		vClient *vault.MockRecordingVaultClient
		o       *secretsv1beta1.VaultDynamicSecret
	}
	tests := []struct {
		name           string
		fields         fields
		args           args
		want           *secretsv1beta1.VaultSecretLease
		expectRequests []*vault.MockRequest
		wantErr        assert.ErrorAssertionFunc
	}{
		{
			name: "without-params",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:  "baz",
						Path:   "foo",
						Params: nil,
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					Method: http.MethodGet,
					Path:   "baz/foo",
					Params: nil,
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "with-params",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount: "baz",
						Path:  "foo",
						Params: map[string]string{
							"qux": "bar",
						},
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					Method: http.MethodPut,
					Path:   "baz/foo",
					Params: map[string]any{
						"qux": "bar",
					},
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "with-method-put-and-params",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:             "baz",
						Path:              "foo",
						RequestHTTPMethod: http.MethodPut,
						Params: map[string]string{
							"qux": "bar",
						},
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					Method: http.MethodPut,
					Path:   "baz/foo",
					Params: map[string]any{
						"qux": "bar",
					},
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "with-method-post-and-params",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:             "baz",
						Path:              "foo",
						RequestHTTPMethod: http.MethodPost,
						Params: map[string]string{
							"qux": "bar",
						},
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					// the vault client API always translates POST to PUT
					Method: http.MethodPut,
					Path:   "baz/foo",
					Params: map[string]any{
						"qux": "bar",
					},
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "with-method-get-and-params",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:             "baz",
						Path:              "foo",
						RequestHTTPMethod: http.MethodGet,
						Params: map[string]string{
							"qux": "bar",
						},
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					Method: http.MethodPut,
					Path:   "baz/foo",
					Params: map[string]any{
						"qux": "bar",
					},
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "without-params-and-method-get",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:             "baz",
						Path:              "foo",
						RequestHTTPMethod: http.MethodGet,
						Params:            nil,
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					Method: http.MethodGet,
					Path:   "baz/foo",
					Params: nil,
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "without-params-and-method-put",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:             "baz",
						Path:              "foo",
						RequestHTTPMethod: http.MethodPut,
						Params:            nil,
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					Method: http.MethodPut,
					Path:   "baz/foo",
					Params: nil,
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "without-params-and-method-post",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:             "baz",
						Path:              "foo",
						RequestHTTPMethod: http.MethodPost,
						Params:            nil,
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want: &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			},
			expectRequests: []*vault.MockRequest{
				{
					// the vault client API always translates POST to PUT
					Method: http.MethodPut,
					Path:   "baz/foo",
					Params: nil,
				},
			},
			wantErr: assert.NoError,
		},
		{
			name: "with-unsupported-method",
			fields: fields{
				Client:        fake.NewClientBuilder().Build(),
				runtimePodUID: "",
			},
			args: args{
				ctx:     nil,
				vClient: &vault.MockRecordingVaultClient{},
				o: &secretsv1beta1.VaultDynamicSecret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "baz",
						Namespace: "default",
					},
					Spec: secretsv1beta1.VaultDynamicSecretSpec{
						Mount:             "baz",
						Path:              "foo",
						RequestHTTPMethod: http.MethodOptions,
						Params:            nil,
						Destination: secretsv1beta1.Destination{
							Name:   "baz",
							Create: true,
						},
					},
					Status: secretsv1beta1.VaultDynamicSecretStatus{},
				},
			},
			want:           nil,
			expectRequests: nil,
			wantErr: func(t assert.TestingT, err error, i ...interface{}) bool {
				return assert.EqualError(t, err, fmt.Sprintf(
					"unsupported HTTP method %q for sync", http.MethodOptions), i...)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &VaultDynamicSecretReconciler{
				Client: tt.fields.Client,
			}
			got, _, err := r.syncSecret(tt.args.ctx, tt.args.vClient, tt.args.o, nil, nil)
			if !tt.wantErr(t, err, fmt.Sprintf("syncSecret(%v, %v, %v, %v, %v)", tt.args.ctx, tt.args.vClient, tt.args.o, nil, nil)) {
				return
			}
			assert.Equalf(t, tt.want, got, "syncSecret(%v, %v, %v, %v, %v)", tt.args.ctx, tt.args.vClient, tt.args.o, nil, nil)
			assert.Equalf(t, tt.expectRequests, tt.args.vClient.Requests, "syncSecret(%v, %v, %v, %v, %v)", tt.args.ctx, tt.args.vClient, tt.args.o, nil, nil)
		})
	}
}

type reconcileTestClientFactory struct {
	client vault.Client
	// err, if non-nil, is returned by Get instead of client. Used to simulate
	// Vault being unreachable (e.g. HA failover, 500 from a non-leader node).
	err error
}

func (f *reconcileTestClientFactory) Get(context.Context, client.Client, client.Object) (vault.Client, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.client, nil
}

func (f *reconcileTestClientFactory) RegisterClientCallbackHandler(vault.ClientCallbackHandler) {}

// reconcileTestVaultClient wraps MockRecordingVaultClient with a cacheKey and
// satisfies the full vault.Client interface via a nil vault.Client embedding.
// MockRecordingVaultClient is a named field (not embedded) to avoid Go's
// method ambiguity with the embedded vault.Client interface.
type reconcileTestVaultClient struct {
	vault.Client
	MockRecordingVaultClient *vault.MockRecordingVaultClient
	cacheKey                 vault.ClientCacheKey
}

func (c *reconcileTestVaultClient) Read(ctx context.Context, r vault.ReadRequest) (vault.Response, error) {
	return c.MockRecordingVaultClient.Read(ctx, r)
}

func (c *reconcileTestVaultClient) Write(ctx context.Context, r vault.WriteRequest) (vault.Response, error) {
	return c.MockRecordingVaultClient.Write(ctx, r)
}

func (c *reconcileTestVaultClient) ID() string {
	return c.MockRecordingVaultClient.ID()
}

func (c *reconcileTestVaultClient) Taint() {
	c.MockRecordingVaultClient.Taint()
}

func (c *reconcileTestVaultClient) GetCacheKey() (vault.ClientCacheKey, error) {
	return c.cacheKey, nil
}

func (c *reconcileTestVaultClient) GetMountType(_ context.Context, mountPath string) (string, error) {
	if mountPath == "" {
		return "", fmt.Errorf("mount path cannot be empty")
	}
	return mountPath, nil
}

// staticCredsFixture holds the common test objects for the stale-TTL regression
// tests (syncSecret and Reconcile). It pre-computes the HMAC so both tests
// share identical setup.
type staticCredsFixture struct {
	secretData    map[string][]byte
	freshResponse *vaultResponse
	hmacKeySecret *corev1.Secret
	validator     helpers.HMACValidator
	secretMAC     string // base64-encoded
}

func newStaticCredsFixture(t *testing.T) *staticCredsFixture {
	t.Helper()

	secretData := map[string][]byte{
		"username": []byte("db-user"),
		"password": []byte("db-pass"),
	}

	hmacKey := []byte("0123456789abcdef") // 16 bytes
	hmacObjKey := client.ObjectKey{Namespace: "default", Name: "hmac-key"}
	hmacKeySecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      hmacObjKey.Name,
			Namespace: hmacObjKey.Namespace,
		},
		Data: map[string][]byte{
			helpers.HMACKeyName: hmacKey,
		},
	}
	validator := helpers.NewHMACValidator(hmacObjKey)

	filteredData, err := helpers.FilterData(staticTransOpt, secretData)
	require.NoError(t, err)
	message, err := json.Marshal(filteredData)
	require.NoError(t, err)
	messageMAC, err := helpers.MACMessage(hmacKey, message)
	require.NoError(t, err)

	return &staticCredsFixture{
		secretData: secretData,
		freshResponse: &vaultResponse{
			secret: &api.Secret{},
			data: map[string]any{
				"last_vault_rotation": "2026-04-21T12:00:00Z",
				"rotation_period":     600,
				"ttl":                 540,
				"username":            "db-user",
				"password":            "db-pass",
			},
			k8s: secretData,
		},
		hmacKeySecret: hmacKeySecret,
		validator:     validator,
		secretMAC:     base64.StdEncoding.EncodeToString(messageMAC),
	}
}

// Table-driven test for static credentials metadata changes.
// Tests that metadata field changes don't trigger sync when credentials haven't changed,
// for both allowStaticCreds=true and allowStaticCreds=false.
// This is a regression test for the rolling restart bug where configuration changes
// to rotation settings would unnecessarily restart pods.
func TestVaultDynamicSecretReconciler_syncSecret_staticCreds_metadataChanges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		allowStaticCreds  bool
		vaultResponses    []vault.Response
		initialTTL        int64
		initialRotPeriod  int64
		expectedTTL       int64
		expectedRotPeriod int64
		expectedRequests  int
		description       string
	}{
		{
			name:             "allowStaticCreds=true refreshes status on matching HMAC",
			allowStaticCreds: true,
			vaultResponses: func() []vault.Response {
				f := newStaticCredsFixture(t)
				// Two reads: initial doVault + one inside awaitVaultSecretRotation backoff loop
				return []vault.Response{f.freshResponse, f.freshResponse}
			}(),
			initialTTL:        600,
			initialRotPeriod:  600,
			expectedTTL:       540,
			expectedRotPeriod: 600,
			expectedRequests:  2,
			description:       "On ForceSync (VaultAuth token expiry), syncSecret must refresh StaticCredsMetaData.TTL even when HMAC matches",
		},
		{
			name:             "allowStaticCreds=false metadata changes do not trigger sync",
			allowStaticCreds: false,
			vaultResponses: []vault.Response{
				&vaultResponse{
					secret: &api.Secret{},
					data: map[string]any{
						"last_vault_rotation": "2026-04-21T12:00:00Z",
						"rotation_period":     1200,                   // Changed from 600
						"rotation_policy":     "custom-policy",        // New field
						"next_vault_rotation": "2026-04-22T00:00:00Z", // New field
						"rotation_window":     7200,                   // New field
						"ttl":                 540,
						"username":            "db-user",
						"password":            "db-pass", // Same credentials
					},
					k8s: map[string][]byte{
						"username": []byte("db-user"),
						"password": []byte("db-pass"),
					},
				},
				&vaultResponse{
					secret: &api.Secret{},
					data: map[string]any{
						"last_vault_rotation": "2026-04-21T12:00:00Z",
						"rotation_period":     1200,
						"rotation_policy":     "custom-policy",
						"next_vault_rotation": "2026-04-22T00:00:00Z",
						"rotation_window":     7200,
						"ttl":                 540,
						"username":            "db-user",
						"password":            "db-pass",
					},
					k8s: map[string][]byte{
						"username": []byte("db-user"),
						"password": []byte("db-pass"),
					},
				},
			},
			initialTTL:        600,
			initialRotPeriod:  600,
			expectedTTL:       540,
			expectedRotPeriod: 1200, // Metadata updated
			expectedRequests:  2,
			description:       "Metadata changes (rotation_period, rotation_policy, etc.) should not trigger sync when credentials unchanged",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			f := newStaticCredsFixture(t)

			vClient := &vault.MockRecordingVaultClient{
				ReadResponses: map[string][]vault.Response{
					"database/static-creds/app": tt.vaultResponses,
				},
			}

			secretClient := testutils.NewFakeClientBuilder().WithObjects(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "app",
					Namespace: "default",
				},
				Data: f.secretData,
			}, f.hmacKeySecret).Build()

			obj := &secretsv1beta1.VaultDynamicSecret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "app",
					Namespace: "default",
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount:            "database",
					Path:             "static-creds/app",
					AllowStaticCreds: tt.allowStaticCreds,
					Destination: secretsv1beta1.Destination{
						Name:   "app",
						Create: true,
					},
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretMAC: f.secretMAC,
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC).Unix(),
						RotationPeriod:    tt.initialRotPeriod,
						TTL:               tt.initialTTL,
					},
				},
			}

			r := &VaultDynamicSecretReconciler{
				Client:        secretClient,
				SecretsClient: secretClient,
				HMACValidator: f.validator,
			}

			lease, updated, err := r.syncSecret(ctx, vClient, obj, nil, nil)
			require.NoError(t, err, tt.description)

			// Common assertions
			assert.False(t, updated, "sync should be skipped when only metadata changes")
			assert.Equal(t, f.secretMAC, obj.Status.SecretMAC, "HMAC should remain unchanged")
			assert.Equal(t, &secretsv1beta1.VaultSecretLease{
				LeaseDuration: 0,
				Renewable:     false,
			}, lease)

			// Verify metadata was updated in status
			assert.Equal(t, tt.expectedTTL, obj.Status.StaticCredsMetaData.TTL, "TTL should be updated")
			assert.Equal(t, tt.expectedRotPeriod, obj.Status.StaticCredsMetaData.RotationPeriod, "rotation_period should be updated")
			assert.Equal(t, time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC).Unix(), obj.Status.StaticCredsMetaData.LastVaultRotation)

			// Verify expected number of Vault requests
			assert.Len(t, vClient.Requests, tt.expectedRequests, "unexpected number of Vault requests")
		})
	}
}

// Regression test: on ForceSync (VaultAuth token expiry), Reconcile must
// persist the refreshed TTL and use it for RequeueAfter, even when the HMAC
// matches (no rotation). Exercises the full Reconcile path.
//
// Status before: TTL=600  |  Vault response: TTL=540 (same LastVaultRotation)
func TestVaultDynamicSecretReconciler_Reconcile_forceSyncStaticCredsUsesRefreshedTTL(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newStaticCredsFixture(t)

	obj := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "app",
			Namespace:  "default",
			UID:        types.UID("vds-app"),
			Generation: 7,
		},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount:            "database",
			Path:             "static-creds/app",
			AllowStaticCreds: true,
			Destination: secretsv1beta1.Destination{
				Name:   "app",
				Create: true,
			},
		},
		Status: secretsv1beta1.VaultDynamicSecretStatus{
			LastGeneration: 7,
			SecretMAC:      f.secretMAC,
			VaultClientMeta: secretsv1beta1.VaultClientMeta{
				CacheKey: "cache-key",
				ID:       "client-1",
			},
			StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC).Unix(),
				RotationPeriod:    600,
				TTL:               600,
			},
		},
	}

	destSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "app",
			Namespace: "default",
		},
		Data: f.secretData,
	}

	secretClient := testutils.NewFakeClientBuilder().
		WithStatusSubresource(obj).
		WithObjects(obj, destSecret, f.hmacKeySecret).
		Build()

	vClient := &reconcileTestVaultClient{
		MockRecordingVaultClient: &vault.MockRecordingVaultClient{
			Id: "client-1",
			ReadResponses: map[string][]vault.Response{
				// Two reads: initial doVault + one inside the awaitVaultSecretRotation
				// backoff loop (triggered because inLastSyncRotation=true).
				"database/static-creds/app": {f.freshResponse, f.freshResponse},
			},
		},
		cacheKey: "cache-key",
	}

	syncRegistry := NewSyncRegistry()
	objKey := client.ObjectKeyFromObject(obj)
	syncRegistry.Add(objKey)

	r := &VaultDynamicSecretReconciler{
		Client:                      secretClient,
		SecretsClient:               secretClient,
		ClientFactory:               &reconcileTestClientFactory{client: vClient},
		HMACValidator:               f.validator,
		Recorder:                    record.NewFakeRecorder(10),
		SyncRegistry:                syncRegistry,
		BackOffRegistry:             NewBackOffRegistry(),
		referenceCache:              NewResourceReferenceCache(),
		GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
	}

	result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
	require.NoError(t, err)
	// Two requests: initial doVault + one backoff-loop doVault (inLastSyncRotation=true)
	assert.Len(t, vClient.MockRecordingVaultClient.Requests, 2)
	assert.False(t, syncRegistry.Has(objKey))
	// horizon = TTL(540s) + 500ms (periodic static-creds buffer) + jitter [0, 150ms]
	assert.GreaterOrEqual(t, result.RequeueAfter, 540*time.Second+500*time.Millisecond)
	assert.LessOrEqual(t, result.RequeueAfter, 540*time.Second+650*time.Millisecond)

	updated := &secretsv1beta1.VaultDynamicSecret{}
	require.NoError(t, secretClient.Get(ctx, objKey, updated))
	assert.Equal(t, int64(540), updated.Status.StaticCredsMetaData.TTL)
	assert.Equal(t, int64(600), updated.Status.StaticCredsMetaData.RotationPeriod)
	assert.Equal(t, int64(7), updated.Status.LastGeneration)
	assert.Equal(t, f.secretMAC, updated.Status.SecretMAC)
	// LastVaultRotation is unchanged: no rotation occurred, only the TTL decreased
	assert.Equal(t, time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC).Unix(), updated.Status.StaticCredsMetaData.LastVaultRotation)

	// Verify pendingVaultIndex one-time consumption on the static-creds path
	// (LoadAndDelete semantics):
	//   1. A vault_index stored in pendingVaultIndex (as routeEvent() would do
	//      on an instant-update event) is forwarded as X-Vault-Index on the
	//      first Vault request of the reconcile.
	//   2. The entry is consumed exactly once — the map is empty afterwards.
	//   3. A subsequent reconcile without a stored index sends no X-Vault-Index.
	// Pre-populate as routeEvent() would when a Vault event arrives.
	r.pendingVaultIndex.Store(objKey, "vault-idx-42")

	vClient.MockRecordingVaultClient.Requests = nil
	syncRegistry.Add(objKey)
	vClient.MockRecordingVaultClient.ReadResponses = map[string][]vault.Response{
		"database/static-creds/app": {f.freshResponse, f.freshResponse},
	}

	_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
	require.NoError(t, err)

	// The first Vault request of this reconcile must carry X-Vault-Index.
	require.NotEmpty(t, vClient.MockRecordingVaultClient.Requests)
	firstReq := vClient.MockRecordingVaultClient.Requests[0]
	require.NotNil(t, firstReq.Headers, "expected X-Vault-Index header on first request after event")
	assert.Equal(t, []string{"vault-idx-42"}, firstReq.Headers[vsoconsts.HeaderVaultIndex])

	// Entry must be consumed — map must be empty after LoadAndDelete.
	_, stillPresent := r.pendingVaultIndex.Load(objKey)
	assert.False(t, stillPresent, "pendingVaultIndex entry must be deleted after use")

	// Third reconcile without pre-population must NOT carry the header.
	vClient.MockRecordingVaultClient.Requests = nil
	syncRegistry.Add(objKey)
	vClient.MockRecordingVaultClient.ReadResponses = map[string][]vault.Response{
		"database/static-creds/app": {f.freshResponse, f.freshResponse},
	}

	_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
	require.NoError(t, err)

	require.NotEmpty(t, vClient.MockRecordingVaultClient.Requests)
	secondReq := vClient.MockRecordingVaultClient.Requests[0]
	if secondReq.Headers != nil {
		assert.Empty(t, secondReq.Headers[vsoconsts.HeaderVaultIndex],
			"X-Vault-Index must not be sent when no pending index is stored")
	}
}

// TestVaultDynamicSecretReconciler_Reconcile_vaultIndex verifies the full
// vault_index lifecycle at the Reconcile level for a leased (non-static-creds)
// VaultDynamicSecret:
//  1. A vault_index stored in pendingVaultIndex (as routeEvent() would do on an
//     instant-update event) is forwarded as X-Vault-Index on the Vault read.
//  2. LoadAndDelete consumes the entry exactly once — the map is empty after
//     the reconcile.
//  3. A subsequent reconcile without a stored index sends no X-Vault-Index.
func TestVaultDynamicSecretReconciler_Reconcile_vaultIndex(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	obj := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "app",
			Namespace:  "default",
			UID:        types.UID("vds-leased"),
			Generation: 1,
		},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount: "database",
			Path:  "creds/my-role",
			Destination: secretsv1beta1.Destination{
				Name:   "app",
				Create: true,
			},
		},
		Status: secretsv1beta1.VaultDynamicSecretStatus{
			// LastGeneration: 0 triggers initial sync on the first Reconcile.
			VaultClientMeta: secretsv1beta1.VaultClientMeta{
				CacheKey: "cache-key",
				ID:       "client-1",
			},
		},
	}

	secretClient := testutils.NewFakeClientBuilder().
		WithStatusSubresource(obj).
		WithObjects(obj).
		Build()

	vClient := &reconcileTestVaultClient{
		MockRecordingVaultClient: &vault.MockRecordingVaultClient{
			Id: "client-1",
		},
		cacheKey: "cache-key",
	}

	syncRegistry := NewSyncRegistry()
	objKey := client.ObjectKeyFromObject(obj)

	r := &VaultDynamicSecretReconciler{
		Client:                      secretClient,
		SecretsClient:               secretClient,
		ClientFactory:               &reconcileTestClientFactory{client: vClient},
		Recorder:                    record.NewFakeRecorder(10),
		SyncRegistry:                syncRegistry,
		BackOffRegistry:             NewBackOffRegistry(),
		referenceCache:              NewResourceReferenceCache(),
		GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
	}

	// ── Reconcile 1: vault_index stored → X-Vault-Index forwarded ──────────
	// Simulate what routeEvent() does when a Vault event arrives.
	r.pendingVaultIndex.Store(objKey, "vault-idx-leased")

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
	require.NoError(t, err)

	// The Vault read must have received the X-Vault-Index header.
	require.NotEmpty(t, vClient.MockRecordingVaultClient.Requests,
		"expected at least one Vault request")
	firstReq := vClient.MockRecordingVaultClient.Requests[0]
	require.NotNil(t, firstReq.Headers, "expected X-Vault-Index header on Vault read")
	assert.Equal(t, []string{"vault-idx-leased"}, firstReq.Headers[vsoconsts.HeaderVaultIndex])

	// Entry must be consumed — LoadAndDelete cleared it.
	_, stillPresent := r.pendingVaultIndex.Load(objKey)
	assert.False(t, stillPresent, "pendingVaultIndex entry must be deleted after use")

	// ── Reconcile 2: no stored index → no X-Vault-Index header ─────────────
	vClient.MockRecordingVaultClient.Requests = nil
	syncRegistry.Add(objKey)

	_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
	require.NoError(t, err)

	require.NotEmpty(t, vClient.MockRecordingVaultClient.Requests)
	secondReq := vClient.MockRecordingVaultClient.Requests[0]
	if secondReq.Headers != nil {
		assert.Empty(t, secondReq.Headers[vsoconsts.HeaderVaultIndex],
			"X-Vault-Index must not be sent when no pending index is stored")
	}
}

// Regression test for the rollout-restart-on-every-reconcile bug.
//
// Scenario: allowStaticCreds=false but Vault returns static-creds metadata
// (last_vault_rotation + rotation_period=600). syncSecret detects this from
// the response, calls checkStaticCredsHMAC (HMAC matches → updated=false),
// and writes StaticCredsMetaData into status. When doRolloutRestart is evaluated,
// isStaticCreds=true → static-creds branch → doRolloutRestart = updated = false.
//
// The Deployment must NOT have the restart annotation patched onto it.
func TestVaultDynamicSecretReconciler_Reconcile_noRolloutRestartOnUnchangedCreds(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newStaticCredsFixture(t)

	// The VDS object: allowStaticCreds=false, already synced (LastGeneration matches
	// Generation=3), stable VaultClientMeta so no cache-key / client-ID change
	// triggers doSync.
	obj := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "app",
			Namespace:  "default",
			UID:        types.UID("vds-app"),
			Generation: 3,
		},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount:            "database",
			Path:             "static-creds/app",
			AllowStaticCreds: false,
			Destination: secretsv1beta1.Destination{
				Name:   "app",
				Create: true,
			},
			RolloutRestartTargets: []secretsv1beta1.RolloutRestartTarget{
				{Kind: "Deployment", Name: "app"},
			},
		},
		Status: secretsv1beta1.VaultDynamicSecretStatus{
			// LastGeneration == Generation: no resource-update sync reason.
			LastGeneration: 3,
			SecretMAC:      f.secretMAC,
			VaultClientMeta: secretsv1beta1.VaultClientMeta{
				CacheKey: "cache-key",
				ID:       "client-1",
			},
			// StaticCredsMetaData starts as zero here, but syncSecret's
			// checkStaticCredsHMAC will populate it from the Vault response
			// (which carries last_vault_rotation + rotation_period). After
			// reconcile, isStaticCreds() returns true and
			// doRolloutRestart = updated (false — HMAC matched).
		},
	}

	// The destination K8s secret already holds the same credentials as the
	// fixture's pre-computed HMAC, so syncSecret will see an HMAC match and
	// return updated=false.
	destSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "app",
			Namespace: "default",
		},
		Data: f.secretData,
	}

	// The Deployment that is targeted by RolloutRestartTargets. We register it
	// in the fake client so that HandleRolloutRestarts can Get() it. After
	// reconcile we assert that its restart annotation is still absent.
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "app",
			Namespace: "default",
		},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "app"},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{"app": "app"},
				},
			},
		},
	}

	secretClient := testutils.NewFakeClientBuilder().
		WithStatusSubresource(obj).
		WithObjects(obj, destSecret, f.hmacKeySecret, deployment).
		Build()

	// Vault returns the same credentials as the fixture — HMAC will match.
	vClient := &reconcileTestVaultClient{
		MockRecordingVaultClient: &vault.MockRecordingVaultClient{
			Id: "client-1",
			ReadResponses: map[string][]vault.Response{
				"database/static-creds/app": {f.freshResponse},
			},
		},
		// cacheKey matches Status.VaultClientMeta.CacheKey → no VaultClientConfigChanged.
		cacheKey: "cache-key",
	}

	r := &VaultDynamicSecretReconciler{
		Client:                      secretClient,
		SecretsClient:               secretClient,
		ClientFactory:               &reconcileTestClientFactory{client: vClient},
		HMACValidator:               f.validator,
		Recorder:                    record.NewFakeRecorder(10),
		SyncRegistry:                NewSyncRegistry(),
		BackOffRegistry:             NewBackOffRegistry(),
		referenceCache:              NewResourceReferenceCache(),
		GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
	}

	objKey := client.ObjectKeyFromObject(obj)
	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
	require.NoError(t, err)

	// The Deployment must not have been patched with a restart annotation.
	updatedDeployment := &appsv1.Deployment{}
	require.NoError(t, secretClient.Get(ctx, client.ObjectKeyFromObject(deployment), updatedDeployment))
	assert.Empty(t,
		updatedDeployment.Spec.Template.ObjectMeta.Annotations[helpers.AnnotationRestartedAt],
		"rollout restart must not be triggered when credentials are unchanged on a periodic reconcile",
	)

	// The VDS status must still carry the same HMAC — no spurious secret write.
	updatedVDS := &secretsv1beta1.VaultDynamicSecret{}
	require.NoError(t, secretClient.Get(ctx, objKey, updatedVDS))
	assert.Equal(t, f.secretMAC, updatedVDS.Status.SecretMAC,
		"SecretMAC must be unchanged when credentials did not rotate",
	)
}

// TestVaultDynamicSecretReconciler_isStaticCreds tests that we can appropriately
// identify if a vault credential is "static" by checking the LastVaultRotation,
// RotationPeriod, and RotationSchedule fields
func TestVaultDynamicSecretReconciler_isStaticCreds(t *testing.T) {
	tests := []struct {
		name     string
		metaData *v1beta1.VaultStaticCredsMetaData
		want     bool
	}{
		{
			name: "static-cred-with-rotation-period",
			metaData: &v1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: 1695430611,
				RotationPeriod:    300,
			},
			want: true,
		},
		{
			name: "not-static-cred-with-rotation-period",
			metaData: &v1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: 0,
				RotationPeriod:    0,
			},
			want: false,
		},
		{
			name: "static-cred-with-rotation-schedule",
			metaData: &v1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: 1695430611,
				RotationSchedule:  "1 0 * * *",
			},
			want: true,
		},
		{
			name: "not-static-cred-with-rotation-schedule",
			metaData: &v1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: 0,
				RotationSchedule:  "",
			},
			want: false,
		},
		{
			name: "static-cred-before-first-rotation",
			metaData: &v1beta1.VaultStaticCredsMetaData{
				RotationPeriod: 300,
				TTL:            200,
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &VaultDynamicSecretReconciler{}
			got := r.isStaticCreds(tt.metaData)
			assert.Equalf(t, tt.want, got, "isStaticCreds(%v)", tt.metaData)
		})
	}
}

func TestVaultDynamicSecretReconciler_isStaticCredsResponse(t *testing.T) {
	tests := []struct {
		name string
		data map[string]any
		want bool
	}{
		{
			name: "rotated-with-rotation-period",
			data: map[string]any{
				"last_vault_rotation": "2026-04-21T12:00:00Z",
				"rotation_period":     600,
				"ttl":                 540,
			},
			want: true,
		},
		{
			name: "before-first-rotation-with-rotation-period",
			data: map[string]any{
				"rotation_period": 600,
				"ttl":             540,
			},
			want: true,
		},
		{
			name: "before-first-rotation-with-rotation-schedule",
			data: map[string]any{
				"rotation_schedule": "0 0 * * *",
				"ttl":               540,
			},
			want: true,
		},
		{
			name: "before-first-rotation-at-rotation-boundary",
			data: map[string]any{
				"rotation_period": 600,
				"ttl":             0,
			},
			want: true,
		},
		{
			name: "static-role-configuration-without-ttl",
			data: map[string]any{
				"rotation_period": 600,
				"username":        "db-user",
			},
			want: false,
		},
		{
			name: "dynamic-credentials",
			data: map[string]any{
				"username": "db-user",
				"password": "db-pass",
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &VaultDynamicSecretReconciler{}
			meta, err := vaultStaticCredsMetaDataFromData(tt.data)
			require.NoError(t, err)
			assert.Equal(t, tt.want, r.isStaticCredsResponse(tt.data, meta))
		})
	}
}

// Regression test for static roles created with skip_import_rotation: Vault
// omits last_vault_rotation until the first rotation. Forced syncs (e.g. after
// VaultAuth token expiry) must not trigger a rollout restart when the
// credentials are unchanged, while the first real rotation must.
func TestVaultDynamicSecretReconciler_Reconcile_staticCredsBeforeFirstRotation(t *testing.T) {
	t.Parallel()

	for _, allowStaticCreds := range []bool{true, false} {
		t.Run(fmt.Sprintf("allowStaticCreds=%t", allowStaticCreds), func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			f := newStaticCredsFixture(t)
			unrotated := &vaultResponse{
				secret: &api.Secret{},
				data: map[string]any{
					"rotation_period": 7776000,
					"ttl":             7775000,
					"username":        "db-user",
					"password":        "db-pass",
				},
				k8s: f.secretData,
			}

			obj := &secretsv1beta1.VaultDynamicSecret{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "app",
					Namespace:  "default",
					UID:        types.UID("vds-app"),
					Generation: 2,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount:            "database",
					Path:             "static-creds/app",
					AllowStaticCreds: allowStaticCreds,
					Destination: secretsv1beta1.Destination{
						Name:   "app",
						Create: true,
					},
					RolloutRestartTargets: []secretsv1beta1.RolloutRestartTarget{
						{Kind: "Deployment", Name: "app"},
					},
				},
			}
			deployment := &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "app",
					Namespace: "default",
				},
			}

			secretClient := testutils.NewFakeClientBuilder().
				WithStatusSubresource(obj).
				WithObjects(obj, f.hmacKeySecret, deployment).
				Build()
			mockClient := &vault.MockRecordingVaultClient{Id: "client-1"}
			vClient := &reconcileTestVaultClient{
				MockRecordingVaultClient: mockClient,
				cacheKey:                 "cache-key",
			}
			syncRegistry := NewSyncRegistry()
			recorder := record.NewFakeRecorder(100)
			r := &VaultDynamicSecretReconciler{
				Client:                      secretClient,
				SecretsClient:               secretClient,
				ClientFactory:               &reconcileTestClientFactory{client: vClient},
				HMACValidator:               f.validator,
				Recorder:                    recorder,
				SyncRegistry:                syncRegistry,
				BackOffRegistry:             NewBackOffRegistry(),
				referenceCache:              NewResourceReferenceCache(),
				GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
			}
			objKey := client.ObjectKeyFromObject(obj)

			reconcileWith := func(resp vault.Response, forceSync bool) (reconcile.Result, int) {
				t.Helper()
				if forceSync {
					syncRegistry.Add(objKey)
				}
				mockClient.ReadResponses = map[string][]vault.Response{
					"database/static-creds/app": {resp, resp},
				}
				result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
				require.NoError(t, err)

				var restarts int
				for len(recorder.Events) > 0 {
					if event := <-recorder.Events; strings.Contains(event, vsoconsts.ReasonRolloutRestartTriggered) {
						restarts++
					}
				}
				return result, restarts
			}

			// Initial sync.
			_, _ = reconcileWith(unrotated, false)

			for i := 0; i < 2; i++ {
				result, restarts := reconcileWith(unrotated, true)
				assert.Zero(t, restarts, "forced sync %d must not restart unchanged credentials", i)
				if allowStaticCreds {
					assert.Greater(t, result.RequeueAfter, 7775000*time.Second,
						"next sync must be scheduled after the static credentials' TTL")
				}
			}

			updated := &secretsv1beta1.VaultDynamicSecret{}
			require.NoError(t, secretClient.Get(ctx, objKey, updated))
			assert.Equal(t, f.secretMAC, updated.Status.SecretMAC)
			assert.Equal(t, int64(7776000), updated.Status.StaticCredsMetaData.RotationPeriod)
			assert.Zero(t, updated.Status.StaticCredsMetaData.LastVaultRotation)

			rotated := &vaultResponse{
				secret: &api.Secret{},
				data: map[string]any{
					"last_vault_rotation": "2026-04-21T12:00:00Z",
					"rotation_period":     7776000,
					"ttl":                 7776000,
					"username":            "db-user",
					"password":            "new-db-pass",
				},
				k8s: map[string][]byte{
					"username": []byte("db-user"),
					"password": []byte("new-db-pass"),
				},
			}
			_, restarts := reconcileWith(rotated, true)
			assert.Equal(t, 1, restarts, "first rotation must restart the target once")

			dest := &corev1.Secret{}
			require.NoError(t, secretClient.Get(ctx, objKey, dest))
			assert.Equal(t, rotated.k8s, dest.Data)
		})
	}
}

// A response that carries only static role configuration (no ttl) must not be
// treated as static credentials, otherwise syncSecret would wait for a rotation
// that never happens.
func TestVaultDynamicSecretReconciler_syncSecret_staticRoleConfigurationIsNotStaticCreds(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newStaticCredsFixture(t)
	obj := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "app",
			Namespace: "default",
		},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount:            "database",
			Path:             "static-roles/app",
			AllowStaticCreds: true,
			Destination: secretsv1beta1.Destination{
				Name:   "app",
				Create: true,
			},
		},
	}
	secretClient := testutils.NewFakeClientBuilder().
		WithObjects(obj, f.hmacKeySecret).
		Build()
	configData := map[string][]byte{
		"username":        []byte("db-user"),
		"rotation_period": []byte("600"),
	}
	vClient := &vault.MockRecordingVaultClient{
		ReadResponses: map[string][]vault.Response{
			"database/static-roles/app": {
				&vaultResponse{
					secret: &api.Secret{},
					data: map[string]any{
						"rotation_period": 600,
						"username":        "db-user",
					},
					k8s: configData,
				},
			},
		},
	}
	r := &VaultDynamicSecretReconciler{
		Client:        secretClient,
		SecretsClient: secretClient,
		HMACValidator: f.validator,
	}

	_, updated, err := r.syncSecret(ctx, vClient, obj, nil, nil)
	require.NoError(t, err)
	assert.True(t, updated)
	assert.Len(t, vClient.Requests, 1, "must not await a static-creds rotation")
	assert.Empty(t, obj.Status.SecretMAC)
	assert.Zero(t, obj.Status.StaticCredsMetaData)
}

// Static creds metadata left in the status by an earlier sync must be cleared
// once the Vault response no longer contains static credentials. Otherwise the
// stale metadata drives the rollout-restart decision and the post-sync horizon.
func TestVaultDynamicSecretReconciler_Reconcile_clearsStaleStaticCredsMetaData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		path       string
		staleMeta  secretsv1beta1.VaultStaticCredsMetaData
		vaultData  map[string]any
		secretData map[string][]byte
	}{
		{
			// Status persisted by VSO < v1.6.0, which recorded static creds metadata
			// for any response when allowStaticCreds was set.
			name: "static-role-configuration-synced-by-older-vso",
			path: "database/static-roles/app",
			staleMeta: secretsv1beta1.VaultStaticCredsMetaData{
				RotationPeriod: 600,
			},
			vaultData: map[string]any{
				"rotation_period": 600,
				"username":        "db-user",
			},
			secretData: map[string][]byte{
				"username":        []byte("db-user"),
				"rotation_period": []byte("600"),
			},
		},
		{
			// The VDS previously synced database static creds and now points to a
			// path whose response carries no rotation metadata.
			name: "path-changed-to-secret-without-rotation-metadata",
			path: "aws/static-creds/app",
			staleMeta: secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: nowFunc().Unix() - 60,
				RotationPeriod:    600,
				TTL:               540,
			},
			vaultData: map[string]any{
				"access_key": "AKIA",
				"secret_key": "secret",
			},
			secretData: map[string][]byte{
				"access_key": []byte("AKIA"),
				"secret_key": []byte("secret"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			f := newStaticCredsFixture(t)
			mount, path, _ := strings.Cut(tt.path, "/")
			obj := &secretsv1beta1.VaultDynamicSecret{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "app",
					Namespace:  "default",
					UID:        types.UID("vds-app"),
					Generation: 2,
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount:            mount,
					Path:             path,
					AllowStaticCreds: true,
					Destination: secretsv1beta1.Destination{
						Name:   "app",
						Create: true,
					},
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					LastGeneration:      1,
					StaticCredsMetaData: tt.staleMeta,
				},
			}

			secretClient := testutils.NewFakeClientBuilder().
				WithStatusSubresource(obj).
				WithObjects(obj, f.hmacKeySecret).
				Build()
			mockClient := &vault.MockRecordingVaultClient{
				Id: "client-1",
				ReadResponses: map[string][]vault.Response{
					tt.path: {
						&vaultResponse{
							secret: &api.Secret{},
							data:   tt.vaultData,
							k8s:    tt.secretData,
						},
					},
				},
			}
			r := &VaultDynamicSecretReconciler{
				Client:        secretClient,
				SecretsClient: secretClient,
				ClientFactory: &reconcileTestClientFactory{client: &reconcileTestVaultClient{
					MockRecordingVaultClient: mockClient,
					cacheKey:                 "cache-key",
				}},
				HMACValidator:               f.validator,
				Recorder:                    record.NewFakeRecorder(100),
				SyncRegistry:                NewSyncRegistry(),
				BackOffRegistry:             NewBackOffRegistry(),
				referenceCache:              NewResourceReferenceCache(),
				GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
			}
			objKey := client.ObjectKeyFromObject(obj)

			result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: objKey})
			require.NoError(t, err)
			assert.Zero(t, result.RequeueAfter,
				"stale static creds metadata must not schedule the next sync")

			updated := &secretsv1beta1.VaultDynamicSecret{}
			require.NoError(t, secretClient.Get(ctx, objKey, updated))
			assert.Zero(t, updated.Status.StaticCredsMetaData)
		})
	}
}

func Test_computeRotationTime(t *testing.T) {
	// time without nanos, for ease of comparison
	then := time.Unix(nowFunc().Unix(), 0)
	tests := []struct {
		name string
		vds  *secretsv1beta1.VaultDynamicSecret
		want time.Time
	}{
		{
			name: "fifty-percent",
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 300,
					},
					LastRenewalTime: then.Unix(),
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 50,
				},
			},
			want: then.Add(150 * time.Second),
		},
		{
			name: "sixty-percent",
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 300,
					},
					LastRenewalTime: then.Unix(),
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
				},
			},
			want: then.Add(180 * time.Second),
		},
		{
			name: "zero-percent",
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 300,
					},
					LastRenewalTime: then.Unix(),
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 0,
				},
			},
			want: then,
		},
		{
			name: "exceed-renewal-percentage-cap",
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 300,
					},
					LastRenewalTime: then.Unix(),
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: renewalPercentCap + 1,
				},
			},
			want: then.Add(time.Duration(float64(time.Second*300) * (float64(renewalPercentCap) / 100))),
		},
		{
			name: "sixty-percent-refreshAfter",
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					LastRenewalTime: then.Unix(),
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
					RefreshAfter:   "300s",
				},
			},
			want: then.Add(180 * time.Second),
		},
		{
			name: "sixty-percent-override-refreshAfter",
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 300,
					},
					LastRenewalTime: then.Unix(),
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
					RefreshAfter:   "600s",
				},
			},
			want: then.Add(180 * time.Second),
		},
		{
			name: "invalid-refreshAfter-value",
			vds: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					LastRenewalTime: then.Unix(),
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
					RefreshAfter:   "x",
				},
			},
			want: then,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			actual := computeRotationTime(tt.vds)
			assert.Equalf(t, tt.want, actual, "computeRotationTime(%v)", tt.vds)
		})
	}
}

func Test_computeRelativeHorizonWithJitter(t *testing.T) {
	staticNow := time.Unix(nowFunc().Unix(), 0)
	defaultNowFunc := func() time.Time { return staticNow }

	tests := []struct {
		name           string
		o              *secretsv1beta1.VaultDynamicSecret
		minHorizon     time.Duration
		wantMinHorizon time.Duration
		wantMaxHorizon time.Duration
		wantInWindow   bool
	}{
		{
			// between Vault rotations, will enqueue with a new time horizon
			name: "static-creds-in-rotation-window-after-sync",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					AllowStaticCreds: true,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: defaultNowFunc().Unix(),
						TTL:               30,
					},
				},
			},
			wantMinHorizon: 30 * time.Second,
			wantMaxHorizon: 30*time.Second + staticCredsJitterHorizon,
			wantInWindow:   true,
		},
		{
			// between Vault rotations, will enqueue with a new time horizon
			name: "static-creds-in-rotation-window-by-1s",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					AllowStaticCreds: true,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						TTL:               30,
						LastVaultRotation: defaultNowFunc().Unix() - 29,
					},
				},
			},
			minHorizon:     1 * time.Second,
			wantMinHorizon: 1 * time.Second,
			wantMaxHorizon: time.Duration(1.2 * float64(time.Second)),
			wantInWindow:   true,
		},
		{
			// not in Vault rotation window, will rotate.
			name: "static-creds-not-in-rotation-window",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					AllowStaticCreds: true,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						TTL:               30,
						LastVaultRotation: defaultNowFunc().Unix() - 30,
					},
				},
			},
			minHorizon:     1 * time.Second,
			wantMinHorizon: 1 * time.Second,
			wantMaxHorizon: time.Duration(1.2 * float64(time.Second)),
			wantInWindow:   false,
		},
		{
			name: "lease-not-in-window-now",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 90,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					LastRenewalTime: defaultNowFunc().Unix(),
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 100,
					},
				},
			},
			minHorizon:     1 * time.Second,
			wantMinHorizon: time.Duration(85.5 * float64(time.Second)),
			wantMaxHorizon: 90 * time.Second,
			wantInWindow:   false,
		},
		{
			name: "lease-in-window",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 89,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					LastRenewalTime: defaultNowFunc().Unix() - 90,
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 100,
					},
				},
			},
			minHorizon:     1 * time.Second,
			wantMinHorizon: time.Duration(.8 * float64(time.Second)),
			wantMaxHorizon: 1 * time.Second,
			wantInWindow:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			isStatic := tt.o.Status.StaticCredsMetaData.TTL > 0

			nowFuncOrig := nowFunc
			t.Cleanup(func() {
				nowFunc = nowFuncOrig
			})
			nowFunc = defaultNowFunc
			gotHorizon, gotInWindow := computeRelativeHorizonWithJitter(tt.o, tt.minHorizon)
			assert.Equalf(t, tt.wantInWindow, gotInWindow, "computeRelativeHorizonWithJitter(%v, %v)", tt.o, tt.minHorizon)
			if isStatic {
				assert.LessOrEqualf(t, tt.wantMinHorizon, gotHorizon,
					"computeRelativeHorizonWithJitter(%v, %v)", tt.o, tt.minHorizon)
				assert.GreaterOrEqualf(t, tt.wantMaxHorizon, gotHorizon,
					"computeRelativeHorizonWithJitter(%v, %v)", tt.o, tt.minHorizon)
			} else {
				assert.LessOrEqualf(t, gotHorizon, tt.wantMaxHorizon,
					"computeRelativeHorizonWithJitter(%v, %v)", tt.o, tt.minHorizon)
				assert.GreaterOrEqualf(t, gotHorizon, tt.wantMinHorizon,
					"computeRelativeHorizonWithJitter(%v, %v)", tt.o, tt.minHorizon)
			}
		})
	}
}

func TestVaultDynamicSecretReconciler_computePostSyncHorizon(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name           string
		o              *secretsv1beta1.VaultDynamicSecret
		wantMinHorizon time.Duration
		wantMaxHorizon time.Duration
	}{
		{
			name: "static-creds",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					AllowStaticCreds: true,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: nowFunc().Unix() - 30,
						RotationPeriod:    60,
						TTL:               30,
					},
				},
			},
			wantMinHorizon: time.Duration(30 * float64(time.Second)),
			// max jitter 150000000
			wantMaxHorizon: time.Duration(30.65 * float64(time.Second)),
		},
		{
			name: "static-creds-ttl-0",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					AllowStaticCreds: true,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: nowFunc().Unix() - 30,
						RotationPeriod:    60,
						TTL:               0,
					},
				},
			},
			wantMinHorizon: time.Duration(1 * float64(time.Second)),
			// max jitter 150000000
			wantMaxHorizon: time.Duration(1.15 * float64(time.Second)),
		},
		{
			name: "allowed-but-not-static-creds-response",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					AllowStaticCreds: true,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{},
			},
			wantMinHorizon: 0,
			wantMaxHorizon: 0,
		},
		{
			name: "leased",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 100,
					},
				},
			},
			wantMaxHorizon: time.Second * 70,
			wantMinHorizon: time.Second * 60,
		},
		{
			name: "leased-with-refreshAfter",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
					RefreshAfter:   "200s",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{
						LeaseDuration: 100,
					},
				},
			},
			wantMaxHorizon: time.Second * 70,
			wantMinHorizon: time.Second * 60,
		},
		{
			name: "not-leased-with-refreshAfter",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
					RefreshAfter:   "100s",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{},
				},
			},
			wantMaxHorizon: time.Second * 70,
			wantMinHorizon: time.Second * 60,
		},
		{
			name: "invalid-refreshAfter",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					RenewalPercent: 60,
					RefreshAfter:   "x",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					SecretLease: secretsv1beta1.VaultSecretLease{},
				},
			},
			wantMaxHorizon: 0,
			wantMinHorizon: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &VaultDynamicSecretReconciler{}
			got := r.computePostSyncHorizon(ctx, tt.o)
			assert.GreaterOrEqualf(t, got, tt.wantMinHorizon, "computePostSyncHorizon(%v, %v)", ctx, tt.o)
			assert.LessOrEqualf(t, got, tt.wantMaxHorizon, "computePostSyncHorizon(%v, %v)", ctx, tt.o)
		})
	}
}

type stubVaultClient struct {
	vault.Client
	cacheKey           vault.ClientCacheKey
	credentialProvider provider.CredentialProviderBase
}

func (c *stubVaultClient) GetCacheKey() (vault.ClientCacheKey, error) {
	return c.cacheKey, nil
}

func (c *stubVaultClient) GetCredentialProvider() provider.CredentialProviderBase {
	return c.credentialProvider
}

type stubCredentialProvider struct {
	provider.CredentialProviderBase
	namespace string
}

func (p *stubCredentialProvider) GetNamespace() string {
	return p.namespace
}

func TestVaultDynamicSecretReconciler_vaultClientCallback(t *testing.T) {
	key1 := fmt.Sprintf("%s-%s", consts.ProviderMethodKubernetes, "2a8108711ae49ac0faa724")
	key2 := fmt.Sprintf("%s-%s", consts.ProviderMethodKubernetes, "2a8108711ae49ac0faa725")

	// instances in the same namespace that should be included by the callback.
	instances := []*secretsv1beta1.VaultDynamicSecret{
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "baz",
			},
			Status: secretsv1beta1.VaultDynamicSecretStatus{
				VaultClientMeta: secretsv1beta1.VaultClientMeta{
					CacheKey: key1,
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "baz-ns",
			},
			Status: secretsv1beta1.VaultDynamicSecretStatus{
				VaultClientMeta: secretsv1beta1.VaultClientMeta{
					CacheKey: fmt.Sprintf("%s-ns1/ns2", key1),
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "canary-invalid-key",
			},
			Status: secretsv1beta1.VaultDynamicSecretStatus{
				VaultClientMeta: secretsv1beta1.VaultClientMeta{
					CacheKey: fmt.Sprintf("%s-ns1/ns2", key1[:len(key1)-1]),
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "canary-other-key-and-vault-ns",
			},
			Status: secretsv1beta1.VaultDynamicSecretStatus{
				VaultClientMeta: secretsv1beta1.VaultClientMeta{
					CacheKey: fmt.Sprintf("%s-ns1/ns2", key2),
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "canary-other-key",
			},
			Status: secretsv1beta1.VaultDynamicSecretStatus{
				VaultClientMeta: secretsv1beta1.VaultClientMeta{
					CacheKey: key2,
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "other",
				Name:      "canary-other-k8s-ns",
			},
			Status: secretsv1beta1.VaultDynamicSecretStatus{
				VaultClientMeta: secretsv1beta1.VaultClientMeta{
					CacheKey: key2,
				},
			},
		},
	}

	tests := []struct {
		name      string
		c         vault.Client
		client    client.Client
		create    int
		want      []any
		instances []*secretsv1beta1.VaultDynamicSecret
	}{
		{
			name:      "matching-instances",
			instances: instances,
			c: &stubVaultClient{
				cacheKey:           vault.ClientCacheKey(key1),
				credentialProvider: &stubCredentialProvider{namespace: "default"},
			},
			want: []any{
				reconcile.Request{
					NamespacedName: types.NamespacedName{
						Name:      "baz",
						Namespace: "default",
					},
				},
				reconcile.Request{
					NamespacedName: types.NamespacedName{
						Name:      "baz-ns",
						Namespace: "default",
					},
				},
			},
		},
		{
			name: "none",
			c: &stubVaultClient{
				cacheKey:           "kubernetes-12345",
				credentialProvider: &stubCredentialProvider{namespace: "default"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			syncRegistry := NewSyncRegistry()
			r := &VaultDynamicSecretReconciler{
				Client:       testutils.NewFakeClient(),
				SyncRegistry: syncRegistry,
				// Buffer large enough to hold all events for this test case
				// without requiring the consumer goroutine to be ready first.
				// In production, controller-runtime's source.Channel reads
				// continuously; in tests the goroutine start may race the send.
				SourceCh: make(chan event.GenericEvent, len(tt.instances)+1),
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(func() {
				cancel()
				close(r.SourceCh)
			})

			for _, o := range tt.instances {
				require.NoError(t, r.Create(ctx, o))
			}

			handler := &enqueueDelayingSyncEventHandler{
				enqueueDurationForJitter: time.Second * 2,
			}
			cs := source.Channel(r.SourceCh, handler)

			q := &DelegatingQueue{
				TypedRateLimitingInterface: workqueue.NewTypedRateLimitingQueue[reconcile.Request](nil),
			}

			go func() {
				err := cs.Start(ctx, q)
				require.NoError(t, err, "cs.Start")
			}()

			r.vaultClientCallback(ctx, tt.c)
			assert.Eventuallyf(t, func() bool {
				return len(q.AddedAfter) == len(tt.want)
			}, handler.enqueueDurationForJitter, time.Millisecond*500,
				"expected %d syncs, got %d", len(tt.want), len(q.AddedAfter))

			assert.ElementsMatchf(t, tt.want, q.AddedAfter,
				"vaultClientCallback(%v, %v)", ctx, tt.client)

			for _, d := range q.AddedAfterDuration {
				assert.Greater(t, d, time.Duration(0), "expected positive duration")
				assert.LessOrEqual(t, d, handler.enqueueDurationForJitter,
					"expected duration to be less than %s",
					handler.enqueueDurationForJitter)
			}
		})
	}
}

func Test_vaultStaticCredsMetaDataFromData(t *testing.T) {
	tests := []struct {
		name    string
		data    map[string]any
		want    *secretsv1beta1.VaultStaticCredsMetaData
		wantErr assert.ErrorAssertionFunc
	}{
		{
			name: "with-rotation-schedule",
			data: map[string]any{
				"last_vault_rotation": "2024-05-01T23:18:01.330875393Z",
				"rotation_schedule":   "1 0 * * *",
				"ttl":                 30,
			},
			want: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: 1714605481,
				RotationSchedule:  "1 0 * * *",
				TTL:               30,
			},
			wantErr: assert.NoError,
		},
		{
			name: "with-rotation-period",
			data: map[string]any{
				"last_vault_rotation": "2024-05-01T23:18:01.330875393Z",
				"rotation_period":     600,
				"ttl":                 30,
			},
			want: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: 1714605481,
				RotationPeriod:    600,
				TTL:               30,
			},
			wantErr: assert.NoError,
		},
		{
			name: "invalid-last_vault_rotation",
			data: map[string]any{
				"last_vault_rotation": "2-024-05-01T23:18:01.330875393Z",
				"rotation_schedule":   "1 0 * * *",
				"ttl":                 30,
			},
			want: nil,
			wantErr: func(t assert.TestingT, err error, i ...interface{}) bool {
				return assert.ErrorContains(t, err, "invalid last_vault_rotation", i...)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := vaultStaticCredsMetaDataFromData(tt.data)
			if !tt.wantErr(t, err, fmt.Sprintf("vaultStaticCredsMetaDataFromData(%v)", tt.data)) {
				return
			}
			assert.Equalf(t, tt.want, got, "vaultStaticCredsMetaDataFromData(%v)", tt.data)
		})
	}
}

type vaultResponse struct {
	secret *api.Secret
	data   map[string]any
	k8s    map[string][]byte
}

func (s *vaultResponse) WrapInfo() *api.SecretWrapInfo {
	// TODO implement me
	panic("implement me")
}

func (s *vaultResponse) Secret() *api.Secret {
	return s.secret
}

func (s *vaultResponse) Data() map[string]any {
	return s.data
}

func (s *vaultResponse) SecretK8sData(_ *helpers.SecretTransformationOption) (map[string][]byte, error) {
	return s.k8s, nil
}

func TestVaultDynamicSecretReconciler_awaitRotation(t *testing.T) {
	tslVal0 := "2024-05-02T19:48:01.328261545Z"
	ts0, err := time.Parse(time.RFC3339Nano, tslVal0)
	require.NoError(t, err)

	tsVal1 := "2024-05-02T19:49:01.325799425Z"
	ts1, err := time.Parse(time.RFC3339Nano, tsVal1)
	require.NoError(t, err)

	ctx := context.Background()
	tests := []struct {
		name                    string
		o                       *secretsv1beta1.VaultDynamicSecret
		c                       *vault.MockRecordingVaultClient
		initialResponse         vault.Response
		wantStaticCredsMetaData *secretsv1beta1.VaultStaticCredsMetaData
		wantResponse            vault.Response
		wantRequestCount        int
		wantErr                 assert.ErrorAssertionFunc
	}{
		{
			name: "invalid-static-creds-meta-data",
			c:    &vault.MockRecordingVaultClient{},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": "2-024-05-02T19:48:01.328261545Z",
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_schedule":   "*/1 * * * *",
					"rotation_window":     3600,
					"ttl":                 59,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			wantErr: func(t assert.TestingT, err error, i ...interface{}) bool {
				return assert.ErrorContains(t, err, "invalid last_vault_rotation", i...)
			},
		},
		{
			name: "not-static-creds",
			c:    &vault.MockRecordingVaultClient{},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"username": "foo",
					"password": "bar",
				},
			},
			wantErr: assert.NoError,
			wantResponse: &vaultResponse{
				data: map[string]any{
					"username": "foo",
					"password": "bar",
				},
			},
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{},
			wantRequestCount:        0,
		},
		{
			name: "empty-last-rotation-schedule",
			c:    &vault.MockRecordingVaultClient{},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_schedule":   "*/1 * * * *",
					"rotation_window":     3600,
					"ttl":                 59,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			wantErr: assert.NoError,
			o: &secretsv1beta1.VaultDynamicSecret{
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						TTL:               55,
					},
				},
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_schedule":   "*/1 * * * *",
					"rotation_window":     3600,
					"ttl":                 59,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts0.Unix(),
				RotationSchedule:  "*/1 * * * *",
				TTL:               59,
			},
			wantRequestCount: 0,
		},
		{
			name: "static-creds-periodic-rotation-rotated",
			c:    &vault.MockRecordingVaultClient{},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tsVal1,
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_period":     3600,
					"ttl":                 59,
					"username":            "dev-postgres-static-user-xxx",
				},
			},
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "mount",
					Path:  "static-creds/periodic",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						TTL:               59,
					},
				},
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tsVal1,
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_period":     3600,
					"ttl":                 59,
					"username":            "dev-postgres-static-user-xxx",
				},
			},
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts1.Unix(),
				RotationPeriod:    3600,
				TTL:               59,
			},
			wantRequestCount: 0,
			wantErr:          assert.NoError,
		},
		{
			name: "static-creds-periodic-rotation-near-rotation",
			c: &vault.MockRecordingVaultClient{
				CheckPaths: true,
				ReadResponses: map[string][]vault.Response{
					"mount/static-creds/periodic": {
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tsVal1,
								"password":            "Y3pro72-fl1ndHTFOg9h",
								"rotation_period":     3600,
								"ttl":                 59,
								"username":            "dev-postgres-static-user-xxx",
							},
						},
					},
				},
			},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_period":     3600,
					"ttl":                 2,
					"username":            "dev-postgres-static-user-xxx",
				},
			},
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "mount",
					Path:  "static-creds/periodic",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						TTL:               59,
					},
				},
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tsVal1,
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_period":     3600,
					"ttl":                 59,
					"username":            "dev-postgres-static-user-xxx",
				},
			},
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts1.Unix(),
				RotationPeriod:    3600,
				TTL:               59,
			},
			wantRequestCount: 1,
			wantErr:          assert.NoError,
		},
		{
			name: "static-creds-scheduled-initial-ttl-zero",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "mount",
					Path:  "static-creds/scheduled",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						RotationSchedule:  "*/1 * * * *",
						TTL:               55,
					},
				},
			},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "Y3pro72-fl1ndHTFOg9h",
					"rotation_schedule":   "*/1 * * * *",
					"rotation_window":     3600,
					"ttl":                 0,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			wantErr: assert.NoError,
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts1.Unix(),
				RotationSchedule:  "*/1 * * * *",
				TTL:               58,
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tsVal1,
					"password":            "qSGA-u8f1-H6WYkII4Yn",
					"rotation_schedule":   "*/1 * * * *",
					"rotation_window":     3600,
					"ttl":                 58,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			c: &vault.MockRecordingVaultClient{
				ReadResponses: map[string][]vault.Response{
					"mount/static-creds/scheduled": {
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tslVal0,
								"password":            "Y3pro72-fl1ndHTFOg9h",
								"rotation_schedule":   "*/1 * * * *",
								"rotation_window":     3600,
								"ttl":                 59,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tsVal1,
								"password":            "qSGA-u8f1-H6WYkII4Yn",
								"rotation_schedule":   "*/1 * * * *",
								"rotation_window":     3600,
								"ttl":                 58,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
					},
				},
			},
			wantRequestCount: 2,
		},
		{
			// Regression: even schedule where the next TTL equals the last sync TTL.
			// The >= check fires (60 >= 60), so retries should happen.
			name: "static-creds-scheduled-ttl-equal-last-sync-ttl",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "mount",
					Path:  "static-creds/scheduled",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						RotationSchedule:  "*/1 * * * *",
						TTL:               60,
					},
				},
			},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "oldpassword",
					"rotation_schedule":   "*/1 * * * *",
					"ttl":                 60,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			c: &vault.MockRecordingVaultClient{
				CheckPaths: true,
				ReadResponses: map[string][]vault.Response{
					"mount/static-creds/scheduled": {
						// Poll 1: still same LastVaultRotation, TTL == lastSyncTTL → retry
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tslVal0,
								"password":            "oldpassword",
								"rotation_schedule":   "*/1 * * * *",
								"ttl":                 60,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
						// Poll 2: rotated
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tsVal1,
								"password":            "newpassword",
								"rotation_schedule":   "*/1 * * * *",
								"ttl":                 58,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
					},
				},
			},
			wantErr: assert.NoError,
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts1.Unix(),
				RotationSchedule:  "*/1 * * * *",
				TTL:               58,
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tsVal1,
					"password":            "newpassword",
					"rotation_schedule":   "*/1 * * * *",
					"ttl":                 58,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			wantRequestCount: 2,
		},
		{
			// Regression: classic TTL rollover bug where the next TTL is greater than
			// the last sync TTL. The >= check fires (600 >= 240), so retries happen.
			name: "static-creds-scheduled-ttl-greater-than-last-sync-ttl",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "mount",
					Path:  "static-creds/scheduled",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						RotationSchedule:  "*/4 * * * *",
						TTL:               240,
					},
				},
			},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "oldpassword",
					"rotation_schedule":   "*/4 * * * *",
					"ttl":                 240,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			c: &vault.MockRecordingVaultClient{
				CheckPaths: true,
				ReadResponses: map[string][]vault.Response{
					"mount/static-creds/scheduled": {
						// Poll 1: TTL rolled over to larger value (rollover bug) → retry
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tslVal0,
								"password":            "oldpassword",
								"rotation_schedule":   "*/4 * * * *",
								"ttl":                 600,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
						// Poll 2: rotated
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tsVal1,
								"password":            "newpassword",
								"rotation_schedule":   "*/4 * * * *",
								"ttl":                 58,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
					},
				},
			},
			wantErr: assert.NoError,
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts1.Unix(),
				RotationSchedule:  "*/4 * * * *",
				TTL:               58,
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tsVal1,
					"password":            "newpassword",
					"rotation_schedule":   "*/4 * * * *",
					"ttl":                 58,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			wantRequestCount: 2,
		},
		{
			// Bug: uneven rotation schedule (e.g. "30 3,16 * * *") where the next
			// interval is shorter than the last sync TTL. Vault resets the TTL for
			// the shorter interval (39600 < 46800) before updating LastVaultRotation
			// due to DB lag. The old ">= lastSyncTTL" check misses this case —
			// the loop exits immediately with stale credentials instead of retrying.
			name: "static-creds-scheduled-ttl-less-than-last-sync-ttl-uneven-schedule",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "mount",
					Path:  "static-creds/scheduled",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						RotationSchedule:  "30 3,16 * * *",
						// 13h — last synced after the 3:30 rotation, next rotation at 16:30
						TTL: 46800,
					},
				},
			},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "oldpassword",
					"rotation_schedule":   "30 3,16 * * *",
					// Vault reset TTL to 11h (shorter slot: 16:30→3:30) but
					// LastVaultRotation not yet updated due to DB lag.
					"ttl":      39600,
					"username": "dev-postgres-static-user-scheduled",
				},
			},
			c: &vault.MockRecordingVaultClient{
				CheckPaths: true,
				ReadResponses: map[string][]vault.Response{
					"mount/static-creds/scheduled": {
						// Poll 1: still stale — LastVaultRotation unchanged, TTL < lastSyncTTL.
						// The old code exits here without retrying (the bug).
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tslVal0,
								"password":            "oldpassword",
								"rotation_schedule":   "30 3,16 * * *",
								"ttl":                 39600,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
						// Poll 2: DB lag cleared, rotation complete.
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tsVal1,
								"password":            "newpassword",
								"rotation_schedule":   "30 3,16 * * *",
								"ttl":                 39598,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
					},
				},
			},
			wantErr: assert.NoError,
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts1.Unix(),
				RotationSchedule:  "30 3,16 * * *",
				TTL:               39598,
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tsVal1,
					"password":            "newpassword",
					"rotation_schedule":   "30 3,16 * * *",
					"ttl":                 39598,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			wantRequestCount: 2,
		},
		{
			// Remediation: K8s destination secret deleted mid-cycle on an uneven
			// schedule. TTL has naturally decreased since last sync — no Vault
			// rotation occurred. The function must NOT retry; it should return
			// the current (valid) credentials so the controller can re-create
			// the K8s secret.
			name: "static-creds-scheduled-remediation-mid-cycle-uneven",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "mount",
					Path:  "static-creds/scheduled",
				},
				Status: secretsv1beta1.VaultDynamicSecretStatus{
					LastRenewalTime: nowFunc().Unix() - 3600, // synced 1h ago
					StaticCredsMetaData: secretsv1beta1.VaultStaticCredsMetaData{
						LastVaultRotation: ts0.Unix(),
						RotationSchedule:  "30 3,16 * * *",
						// 13h — TTL at the time of last sync
						TTL: 46800,
					},
				},
			},
			initialResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "samepassword",
					"rotation_schedule":   "30 3,16 * * *",
					// TTL naturally decreased by ~1h (46800 - 3600 = 43200)
					"ttl":      43200,
					"username": "dev-postgres-static-user-scheduled",
				},
			},
			c: &vault.MockRecordingVaultClient{
				CheckPaths: true,
				ReadResponses: map[string][]vault.Response{
					"mount/static-creds/scheduled": {
						// Single poll: same LastVaultRotation, TTL naturally decreased.
						// expectedTTL = 46800 - 3600 = 43200 (not near zero),
						// so neither TTL reset check fires → no retry.
						&vaultResponse{
							data: map[string]any{
								"last_vault_rotation": tslVal0,
								"password":            "samepassword",
								"rotation_schedule":   "30 3,16 * * *",
								"ttl":                 43200,
								"username":            "dev-postgres-static-user-scheduled",
							},
						},
					},
				},
			},
			wantErr: assert.NoError,
			wantStaticCredsMetaData: &secretsv1beta1.VaultStaticCredsMetaData{
				LastVaultRotation: ts0.Unix(),
				RotationSchedule:  "30 3,16 * * *",
				TTL:               43200,
			},
			wantResponse: &vaultResponse{
				data: map[string]any{
					"last_vault_rotation": tslVal0,
					"password":            "samepassword",
					"rotation_schedule":   "30 3,16 * * *",
					"ttl":                 43200,
					"username":            "dev-postgres-static-user-scheduled",
				},
			},
			// One doVault call in the loop, no retry — returns immediately.
			wantRequestCount: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &VaultDynamicSecretReconciler{}
			got, got1, err := r.awaitVaultSecretRotation(ctx, tt.o, tt.c, tt.initialResponse, nil)
			if !tt.wantErr(t, err, fmt.Sprintf("awaitVaultSecretRotation(%v, %v, %v, %v)", ctx, tt.o, tt.c, tt.initialResponse)) {
				return
			}
			assert.Equalf(t, tt.wantStaticCredsMetaData, got, "awaitVaultSecretRotation(%v, %v, %v, %v)", ctx, tt.o, tt.c, tt.initialResponse)
			assert.Equalf(t, tt.wantResponse, got1, "awaitVaultSecretRotation(%v, %v, %v, %v)", ctx, tt.o, tt.c, tt.initialResponse)
			assert.Equalf(t, tt.wantRequestCount, len(tt.c.Requests), "awaitVaultSecretRotation(%v, %v, %v, %v)", ctx, tt.o, tt.c, tt.initialResponse)
		})
	}
}

func Test_extractRoleName(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{
			name: "static-creds path",
			path: "static-creds/my-role",
			want: "my-role",
		},
		{
			name: "creds path",
			path: "creds/my-role",
			want: "my-role",
		},
		{
			name: "simple role name",
			path: "my-role",
			want: "my-role",
		},
		{
			name: "nested path",
			path: "some/deep/path/my-role",
			want: "my-role",
		},
		{
			name: "empty path",
			path: "",
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractRoleName(tt.path)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_buildVaultEventKey(t *testing.T) {
	tests := []struct {
		name string
		o    *secretsv1beta1.VaultDynamicSecret
		want string
	}{
		{
			name: "database static-creds",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "database",
					Path:  "static-creds/my-role",
				},
			},
			want: "database/my-role",
		},
		{
			name: "database dynamic creds",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "database",
					Path:  "creds/my-role",
				},
			},
			want: "database/my-role",
		},
		{
			name: "custom mount",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "my-db",
					Path:  "static-creds/prod-role",
				},
			},
			want: "my-db/prod-role",
		},
		{
			name: "ldap mount",
			o: &secretsv1beta1.VaultDynamicSecret{
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount: "ldap",
					Path:  "static-creds/ldap-role",
				},
			},
			want: "ldap/ldap-role",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildVaultEventKey(tt.o)
			assert.Equal(t, tt.want, got)
		})
	}
}

type watchUnsubscribeClient struct {
	vault.Client
	seen []vault.EventType
}

func (m *watchUnsubscribeClient) UnsubscribeFromEvents(
	_ context.Context,
	eventType vault.EventType,
	_ vault.SubscriptionKey,
	_ string,
) error {
	m.seen = append(m.seen, eventType)
	return nil
}

func Test_unWatchEvents_UsesStoredEventType(t *testing.T) {
	r := &VaultDynamicSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
	}

	o := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app"},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Namespace: "",
			Mount:     "database",
			Path:      "static-creds/my-role",
		},
	}

	key := client.ObjectKeyFromObject(o)
	r.eventWatcherRegistry.Register(key, &eventWatcherMeta{
		LastLeaseID:   "database/creds/my-role/abc123",
		LastEventType: vault.EventTypeLDAP,
	})

	m := &watchUnsubscribeClient{}
	r.unWatchEvents(o, m, context.Background())

	require.Len(t, m.seen, 2)
	assert.Equal(t, vault.EventTypeLDAP, m.seen[0])
	assert.Equal(t, vault.EventTypeLease, m.seen[1])
}

// mockEnsureClient is a minimal vault.Client stub used by ensureEventWatcher
// tests. It lets each test case control GetMountType and records Subscribe calls.
type mockEnsureClient struct {
	vault.Client
	mountTypeResult string
	mountTypeErr    error
	subscribed      []vault.EventType
	seen            []vault.EventType // from UnsubscribeFromEvents
	// webSocketHealthy is returned by IsWebSocketHealthy.
	webSocketHealthy bool
	// onSubscribe is an optional hook called on every SubscribeToEvents call,
	// allowing tests to capture Subscriber fields such as OnStop.
	onSubscribe func(vault.EventType, *vault.Subscriber)
}

func (m *mockEnsureClient) GetMountType(_ context.Context, _ string) (string, error) {
	return m.mountTypeResult, m.mountTypeErr
}

func (m *mockEnsureClient) SubscribeToEvents(_ context.Context, et vault.EventType, sub *vault.Subscriber) error {
	m.subscribed = append(m.subscribed, et)
	if m.onSubscribe != nil {
		m.onSubscribe(et, sub)
	}
	return nil
}

func (m *mockEnsureClient) UnsubscribeFromEvents(_ context.Context, et vault.EventType, _ vault.SubscriptionKey, _ string) error {
	m.seen = append(m.seen, et)
	return nil
}

func (m *mockEnsureClient) ID() string { return "test-client" }

func (m *mockEnsureClient) IsWebSocketHealthy(_ vault.EventType) bool {
	return m.webSocketHealthy
}

// Test_ensureEventWatcher_GetMountTypeError_ReusesPriorEventType verifies
// that when GetMountType fails but a prior LastEventType is stored, that prior
// type is reused — keeping the subscription on the correct event stream instead
// of defaulting to database.
func Test_ensureEventWatcher_GetMountTypeError_ReusesPriorEventType(t *testing.T) {
	ch := make(chan event.GenericEvent, 10)
	r := &VaultDynamicSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
		SourceCh:             ch,
		Recorder:             record.NewFakeRecorder(10),
	}

	o := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app", Generation: 2},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount: "prod-ldap",
			Path:  "static-creds/my-role",
		},
	}
	key := client.ObjectKeyFromObject(o)

	// Registry has a prior subscription using ldap but with a stale generation.
	r.eventWatcherRegistry.Register(key, &eventWatcherMeta{
		LastClientID:   "test-client",
		LastGeneration: 1,
		LastEventType:  vault.EventTypeLDAP,
	})

	m := &mockEnsureClient{mountTypeErr: fmt.Errorf("permission denied")}
	err := r.ensureEventWatcher(context.Background(), o, m)

	require.NoError(t, err, "should succeed by reusing prior event type")
	require.Contains(t, m.subscribed, vault.EventTypeLDAP,
		"must subscribe with prior ldap type, not database")
	assert.NotContains(t, m.subscribed, vault.EventTypeDatabase,
		"must not fall back to database when prior type is known")

	meta, ok := r.eventWatcherRegistry.Get(key)
	require.True(t, ok)
	assert.Equal(t, vault.EventTypeLDAP, meta.LastEventType)
}

// Test_ensureEventWatcher_GetMountTypeError_NoPriorType verifies that when
// GetMountType fails and no prior event type exists, ensureEventWatcher returns
// an error and does NOT subscribe to any engine-event stream (only lease events).
func Test_ensureEventWatcher_GetMountTypeError_NoPriorType(t *testing.T) {
	ch := make(chan event.GenericEvent, 10)
	fakeRec := record.NewFakeRecorder(10)
	r := &VaultDynamicSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
		SourceCh:             ch,
		Recorder:             fakeRec,
	}

	o := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app", Generation: 1},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount:            "custom-engine",
			Path:             "creds/my-role",
			AllowStaticCreds: false,
		},
		Status: secretsv1beta1.VaultDynamicSecretStatus{
			SecretLease: secretsv1beta1.VaultSecretLease{ID: "custom-engine/creds/my-role/abc"},
		},
	}

	m := &mockEnsureClient{mountTypeErr: fmt.Errorf("403 permission denied")}
	err := r.ensureEventWatcher(context.Background(), o, m)

	require.Error(t, err, "should return error so next reconcile retries")
	assert.NotContains(t, m.subscribed, vault.EventTypeDatabase,
		"must not subscribe to database when mount type is unknown")
	assert.Contains(t, m.subscribed, vault.EventTypeLease,
		"should still subscribe to lease events even when mount type is unknown")

	// A warning event must have been emitted.
	select {
	case evt := <-fakeRec.Events:
		assert.Contains(t, evt, "EventWatcherError")
		assert.Contains(t, evt, "sys/mounts/*")
	default:
		t.Fatal("expected a warning event to be recorded")
	}
}

// Test_ensureEventWatcher_PreservesCorrectTypeOnMountTypeError verifies that
// when GetMountType fails transiently and a prior type is known, the old watcher
// is torn down with the correct type and a new one is created with the same type.
func Test_ensureEventWatcher_PreservesCorrectTypeOnMountTypeError(t *testing.T) {
	ch := make(chan event.GenericEvent, 10)
	r := &VaultDynamicSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
		SourceCh:             ch,
		Recorder:             record.NewFakeRecorder(10),
	}

	o := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app", Generation: 3},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount: "prod-ldap",
			Path:  "static-creds/my-role",
		},
	}
	key := client.ObjectKeyFromObject(o)

	// Existing watcher has same client but stale generation → must be replaced.
	r.eventWatcherRegistry.Register(key, &eventWatcherMeta{
		LastClientID:   "test-client",
		LastGeneration: 2,
		LastLeaseID:    "",
		LastEventType:  vault.EventTypeLDAP,
	})

	m := &mockEnsureClient{mountTypeErr: fmt.Errorf("503 unavailable")}
	err := r.ensureEventWatcher(context.Background(), o, m)

	require.NoError(t, err)
	// Old watcher must be torn down with the correct type (ldap), not database.
	assert.Contains(t, m.seen, vault.EventTypeLDAP,
		"old watcher must be torn down with the correct type")
	// Re-subscription must also use ldap.
	assert.Contains(t, m.subscribed, vault.EventTypeLDAP)
	assert.NotContains(t, m.subscribed, vault.EventTypeDatabase)
}

// Test_unWatchEventsWithLeaseID_EmptyEventType_SkipsEngineUnsubscribe verifies
// that passing an empty eventType does not attempt an engine-event unsubscribe
// (which would target the wrong WebSocket).
func Test_unWatchEventsWithLeaseID_EmptyEventType_SkipsEngineUnsubscribe(t *testing.T) {
	r := &VaultDynamicSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
	}

	o := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app"},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount: "database",
			Path:  "static-creds/my-role",
		},
	}
	key := client.ObjectKeyFromObject(o)
	r.eventWatcherRegistry.Register(key, &eventWatcherMeta{})

	m := &watchUnsubscribeClient{}
	// Call with empty eventType — only the lease unsubscribe should fire.
	r.unWatchEventsWithLeaseID(o, m, "database/creds/my-role/abc123", "", context.Background())

	require.Len(t, m.seen, 1, "only the lease unsubscribe should be called")
	assert.Equal(t, vault.EventTypeLease, m.seen[0])
}

// TestVaultDynamicSecretReconciler_syncSecret_vaultIndex verifies that when an
// X-Vault-Index header is passed to syncSecret it is forwarded to the initial
// Vault request (GET or PUT), ensuring stale-read protection on instant updates.
func TestVaultDynamicSecretReconciler_syncSecret_vaultIndex(t *testing.T) {
	vaultIndexHeader := http.Header{vsoconsts.HeaderVaultIndex: []string{"42"}}

	tests := []struct {
		name            string
		method          string
		params          map[string]string
		headers         http.Header
		wantHeaderInReq bool
	}{
		{
			name:            "GET request receives X-Vault-Index header",
			method:          http.MethodGet,
			params:          nil,
			headers:         vaultIndexHeader,
			wantHeaderInReq: true,
		},
		{
			name:            "PUT request receives X-Vault-Index header",
			method:          http.MethodPut,
			params:          map[string]string{"role": "my-role"},
			headers:         vaultIndexHeader,
			wantHeaderInReq: true,
		},
		{
			name:            "nil headers — no X-Vault-Index forwarded",
			method:          http.MethodGet,
			params:          nil,
			headers:         nil,
			wantHeaderInReq: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var params map[string]string
			if tt.params != nil {
				params = tt.params
			}

			vClient := &vault.MockRecordingVaultClient{}
			o := &secretsv1beta1.VaultDynamicSecret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "my-vds",
					Namespace: "default",
				},
				Spec: secretsv1beta1.VaultDynamicSecretSpec{
					Mount:             "database",
					Path:              "creds/my-role",
					RequestHTTPMethod: tt.method,
					Params:            params,
					Destination: secretsv1beta1.Destination{
						Name:   "dest-secret",
						Create: true,
					},
				},
			}

			r := &VaultDynamicSecretReconciler{
				Client: fake.NewClientBuilder().Build(),
			}
			_, _, err := r.syncSecret(context.Background(), vClient, o, nil, tt.headers)
			require.NoError(t, err)
			require.Len(t, vClient.Requests, 1)

			req := vClient.Requests[0]
			if tt.wantHeaderInReq {
				require.NotNil(t, req.Headers, "expected X-Vault-Index header on request")
				assert.Equal(t, []string{"42"}, req.Headers[vsoconsts.HeaderVaultIndex])
			} else {
				if req.Headers != nil {
					assert.Empty(t, req.Headers[vsoconsts.HeaderVaultIndex])
				}
			}
		})
	}
}

// Test_ensureEventWatcher_OrphanedEntry_NilWebSocket verifies that when the
// registry has a matching entry but IsWebSocketHealthy returns false (e.g. after
// an operator restart), ensureEventWatcher detects the orphaned entry, clears it,
// and re-subscribes rather than returning nil.
func Test_ensureEventWatcher_OrphanedEntry_NilWebSocket(t *testing.T) {
	ch := make(chan event.GenericEvent, 10)
	r := &VaultDynamicSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
		SourceCh:             ch,
		Recorder:             record.NewFakeRecorder(10),
	}

	o := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "db-secret", Generation: 1},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount: "database",
			Path:  "creds/my-role",
		},
	}
	key := client.ObjectKeyFromObject(o)

	// Pre-populate registry with fully-matching metadata so the staleness check
	// would normally return nil — the only thing that should trigger re-subscribe
	// is the nil WebSocket.
	r.eventWatcherRegistry.Register(key, &eventWatcherMeta{
		LastClientID:   "test-client",
		LastGeneration: 1,
		LastLeaseID:    "",
		LastEventType:  vault.EventTypeDatabase,
	})

	// IsWebSocketHealthy returns false — simulates operator restart with no live WebSocket.
	m := &mockEnsureClient{
		mountTypeResult:  "database",
		webSocketHealthy: false,
	}

	err := r.ensureEventWatcher(context.Background(), o, m)

	require.NoError(t, err)
	assert.Contains(t, m.subscribed, vault.EventTypeDatabase,
		"must re-subscribe when WebSocket is nil (orphaned entry)")

	// Registry must be refreshed with new metadata after re-subscription.
	meta, ok := r.eventWatcherRegistry.Get(key)
	require.True(t, ok, "registry must have an entry after re-subscription")
	assert.Equal(t, vault.EventTypeDatabase, meta.LastEventType)
}

// Test_VDS_ensureEventWatcher_OnStop_CleansRegistry verifies that the OnStop
// callback set on the VDS engine-events Subscriber deletes the registry entry
// when invoked, so the next reconcile falls through to re-subscribe instead of
// returning early because it sees a stale registry entry with matching metadata.
func Test_VDS_ensureEventWatcher_OnStop_CleansRegistry(t *testing.T) {
	ch := make(chan event.GenericEvent, 10)
	r := &VaultDynamicSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
		SourceCh:             ch,
		Recorder:             record.NewFakeRecorder(10),
	}

	o := &secretsv1beta1.VaultDynamicSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "db-secret", Generation: 1},
		Spec: secretsv1beta1.VaultDynamicSecretSpec{
			Mount: "database",
			Path:  "creds/my-role",
		},
	}
	key := client.ObjectKeyFromObject(o)

	// captureOnStop intercepts the first OnStop set on any SubscribeToEvents call.
	var capturedOnStop func()
	m := &mockEnsureClient{
		mountTypeResult: "database",
		onSubscribe: func(_ vault.EventType, sub *vault.Subscriber) {
			if capturedOnStop == nil && sub.OnStop != nil {
				capturedOnStop = sub.OnStop
			}
		},
	}

	err := r.ensureEventWatcher(context.Background(), o, m)
	require.NoError(t, err)

	// Registry must have an entry after subscription.
	_, ok := r.eventWatcherRegistry.Get(key)
	require.True(t, ok, "registry must have entry after ensureEventWatcher")

	// Simulate WebSocket death by invoking the captured OnStop callback.
	require.NotNil(t, capturedOnStop, "OnStop must be set on the engine-events subscriber")
	capturedOnStop()

	// Registry entry must be gone — next reconcile will re-subscribe.
	_, ok = r.eventWatcherRegistry.Get(key)
	assert.False(t, ok, "registry entry must be deleted after OnStop fires")
}

// TestVaultDynamicSecretReconciler_vaultClientCallback_BlocksOnFullSourceCh
// verifies that vaultClientCallback delivers events to ALL matching CRs even
// when SourceCh has a smaller buffer than the number of matching instances.
func TestVaultDynamicSecretReconciler_vaultClientCallback_BlocksOnFullSourceCh(t *testing.T) {
	t.Parallel()

	// Key must match the cacheKeyRe pattern: [provider]-[22 hex chars].
	cacheKey := vault.ClientCacheKey(fmt.Sprintf("%s-%s", consts.ProviderMethodKubernetes, "aabbccddee1122334455aa"))

	// Create 6 matching VaultDynamicSecret instances — more than any reasonable
	// small buffer — all sharing the same client cache key.
	const instanceCount = 6
	instances := make([]*secretsv1beta1.VaultDynamicSecret, instanceCount)
	for i := range instances {
		instances[i] = &secretsv1beta1.VaultDynamicSecret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      fmt.Sprintf("vds-%d", i),
			},
			Status: secretsv1beta1.VaultDynamicSecretStatus{
				VaultClientMeta: secretsv1beta1.VaultClientMeta{
					CacheKey: string(cacheKey),
				},
			},
		}
	}

	// SourceCh is intentionally smaller than instanceCount to force the blocking
	// send path. A buffer of 1 means only the first send completes immediately;
	// all subsequent sends must block until the consumer reads.
	sourceCh := make(chan event.GenericEvent, 1)
	r := &VaultDynamicSecretReconciler{
		Client:       testutils.NewFakeClient(),
		SyncRegistry: NewSyncRegistry(),
		SourceCh:     sourceCh,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, o := range instances {
		require.NoError(t, r.Create(ctx, o))
	}

	c := &stubVaultClient{
		cacheKey:           cacheKey,
		credentialProvider: &stubCredentialProvider{namespace: "default"},
	}

	// Run vaultClientCallback in its own goroutine (mirrors production: it is
	// always spawned by callClientCallbacks, never called on the hot path).
	callbackDone := make(chan struct{})
	go func() {
		defer close(callbackDone)
		r.vaultClientCallback(ctx, c)
	}()

	require.Eventually(t, func() bool {
		return len(sourceCh) == cap(sourceCh)
	}, time.Second, time.Millisecond, "callback must fill SourceCh before blocking")
	select {
	case <-callbackDone:
		t.Fatal("callback returned while SourceCh was full; events may have been dropped")
	default:
	}

	// Consume all instanceCount events from the channel. Each read unblocks the
	// next blocking send in the callback goroutine.
	received := 0
	for received < instanceCount {
		select {
		case <-sourceCh:
			received++
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out after receiving %d/%d events; blocking send did not unblock", received, instanceCount)
		}
	}

	// Callback goroutine must finish now that all sends have completed.
	select {
	case <-callbackDone:
	case <-time.After(2 * time.Second):
		t.Fatal("vaultClientCallback goroutine did not finish after all events were consumed")
	}

	assert.Equal(t, instanceCount, received,
		"all %d matching CRs must be reconciled even with a small SourceCh buffer", instanceCount)
}
