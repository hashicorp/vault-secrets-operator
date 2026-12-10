// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: BUSL-1.1

package controllers

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	secretsv1beta1 "github.com/hashicorp/vault-secrets-operator/api/v1beta1"
	"github.com/hashicorp/vault-secrets-operator/helpers"
	"github.com/hashicorp/vault-secrets-operator/internal/testutils"
	"github.com/hashicorp/vault-secrets-operator/vault"
)

func Test_computePKIRenewalWindow(t *testing.T) {
	ctx := context.Background()
	// make tests more predictable by using a shared static timestamp and dropping
	// nanoseconds.
	staticNow := time.Unix(time.Now().Unix(), 0)
	defaultNowFunc := func() time.Time { return staticNow }

	type assertFunc func(assert.TestingT, time.Duration, ...interface{}) bool

	newInWindowAssertFunc := func(expected, boundary time.Duration) assertFunc {
		return func(t assert.TestingT, actual time.Duration, msg ...interface{}) bool {
			if assert.LessOrEqual(t, expected, actual, msg...) {
				return assert.LessOrEqual(t, actual, boundary)
			}
			return false
		}
	}
	newNotInWindowAssertFunc := func(expected, boundary time.Duration, withOffset bool) assertFunc {
		return func(t assert.TestingT, actual time.Duration, msg ...interface{}) bool {
			if withOffset {
				// if an offset is specified we expect the horizon+jitter to be between expected
				// and boundary.
				if assert.GreaterOrEqual(t, actual, expected, msg...) {
					return assert.LessOrEqual(t, actual, boundary)
				}
			} else {
				// if an offset is not specified we expect the horizon+jitter to be less than
				// expected and greater than the boundary.
				if assert.LessOrEqual(t, actual, expected, msg...) {
					return assert.GreaterOrEqual(t, actual, boundary)
				}
			}
			return false
		}
	}

	tests := []struct {
		name            string
		o               *secretsv1beta1.VaultPKISecret
		expirationDelta int64
		jitterPercent   float64
		wantInWindow    bool
		assertFunc      assertFunc
		minHorizon      time.Duration
	}{
		{
			name: "in-window-with-offset-overlap",
			o: &secretsv1beta1.VaultPKISecret{
				Spec: secretsv1beta1.VaultPKISecretSpec{
					ExpiryOffset: "30s",
				},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: 30,
			assertFunc:      newInWindowAssertFunc(time.Second*1, time.Duration(1.05*float64(time.Second))),
			wantInWindow:    true,
		},
		{
			name: "in-window-without-offset-at-expiry",
			o: &secretsv1beta1.VaultPKISecret{
				Spec:   secretsv1beta1.VaultPKISecretSpec{},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: 0,
			jitterPercent:   0.05,
			assertFunc:      newInWindowAssertFunc(time.Second*1, time.Duration(1.05*float64(time.Second))),
			wantInWindow:    true,
		},
		{
			name: "in-window-without-offset-beyond-expiry",
			o: &secretsv1beta1.VaultPKISecret{
				Spec:   secretsv1beta1.VaultPKISecretSpec{},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: -1,
			jitterPercent:   0.05,
			assertFunc:      newInWindowAssertFunc(time.Second*1, time.Duration(1.05*float64(time.Second))),
			wantInWindow:    true,
		},
		{
			name: "in-window-with-invalid-offset",
			o: &secretsv1beta1.VaultPKISecret{
				Spec: secretsv1beta1.VaultPKISecretSpec{
					ExpiryOffset: "30 s",
				},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: -1,
			jitterPercent:   0.05,
			assertFunc:      newInWindowAssertFunc(time.Second*1, time.Duration(1.05*float64(time.Second))),
			wantInWindow:    true,
		},
		{
			name: "not-in-window-computed-horizon-less-than-1s",
			o: &secretsv1beta1.VaultPKISecret{
				Spec:   secretsv1beta1.VaultPKISecretSpec{},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: 1,
			jitterPercent:   0.05,
			assertFunc:      newInWindowAssertFunc(time.Second*1, time.Duration(1.2*float64(time.Second))),
			wantInWindow:    true,
			minHorizon:      time.Millisecond * 1100,
		},
		{
			name: "not-in-window-with-offset",
			o: &secretsv1beta1.VaultPKISecret{
				Spec: secretsv1beta1.VaultPKISecretSpec{
					ExpiryOffset: "10s",
				},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: 60,
			jitterPercent:   0.05,
			assertFunc:      newNotInWindowAssertFunc(time.Second*50, time.Second*60, true),
			wantInWindow:    false,
		},
		{
			name: "not-in-window-without-offset",
			o: &secretsv1beta1.VaultPKISecret{
				Spec:   secretsv1beta1.VaultPKISecretSpec{},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: 60,
			jitterPercent:   0.05,
			assertFunc:      newNotInWindowAssertFunc(time.Second*60, time.Second*57, false),
			wantInWindow:    false,
		},
		{
			name: "not-in-window-with-invalid-offset",
			o: &secretsv1beta1.VaultPKISecret{
				Spec: secretsv1beta1.VaultPKISecretSpec{
					ExpiryOffset: "10 s",
				},
				Status: secretsv1beta1.VaultPKISecretStatus{},
			},
			expirationDelta: 60,
			jitterPercent:   0.05,
			assertFunc:      newNotInWindowAssertFunc(time.Second*60, time.Second*57, false),
			wantInWindow:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nowFuncOrig := nowFunc
			minHorizonOrig := minHorizon
			if tt.minHorizon > 0 {
				minHorizon = tt.minHorizon
			}
			t.Cleanup(func() {
				nowFunc = nowFuncOrig
				minHorizon = minHorizonOrig
			})

			nowFunc = defaultNowFunc
			now := nowFunc()
			tt.o.Status.Expiration = now.Unix() + tt.expirationDelta
			gotHorizon, gotInWindow := computePKIRenewalWindow(ctx, tt.o, tt.jitterPercent)
			tt.assertFunc(t, gotHorizon, "computePKIRenewalWindow(%v, %v, %v)", ctx, tt.o, tt.jitterPercent)
			assert.Equalf(t, tt.wantInWindow, gotInWindow, "computePKIRenewalWindow(%v, %v, %v)", ctx, tt.o, tt.jitterPercent)
		})
	}
}

func Test_convertToK8sTLSSecretData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data map[string][]byte
		want map[string][]byte
	}{
		{
			name: "empty",
			data: map[string][]byte{},
			want: map[string][]byte{},
		},
		{
			name: "without-ca",
			data: map[string][]byte{
				"private_key": []byte("v_private_key"),
				"certificate": []byte("v_certificate"),
			},
			want: map[string][]byte{
				"private_key": []byte("v_private_key"),
				"certificate": []byte("v_certificate"),
				"tls.key":     []byte("v_private_key"),
				"tls.crt":     []byte("v_certificate"),
			},
		},
		{
			name: "with-ca-chain",
			data: map[string][]byte{
				"private_key": []byte("v_private_key"),
				"certificate": []byte("v_certificate"),
				"ca_chain":    []byte("v_ca_chain"),
			},
			want: map[string][]byte{
				"private_key": []byte("v_private_key"),
				"certificate": []byte("v_certificate"),
				"ca_chain":    []byte("v_ca_chain"),
				"tls.key":     []byte("v_private_key"),
				"tls.crt":     []byte("v_certificate\nv_ca_chain"),
			},
		},
		{
			name: "with-issuing-ca",
			data: map[string][]byte{
				"private_key": []byte("v_private_key"), "certificate": []byte("v_certificate"),
				"issuing_ca": []byte("v_issuing_ca"),
			},
			want: map[string][]byte{
				"private_key": []byte("v_private_key"),
				"certificate": []byte("v_certificate"),
				"issuing_ca":  []byte("v_issuing_ca"),
				"tls.key":     []byte("v_private_key"),
				"tls.crt":     []byte("v_certificate\nv_issuing_ca"),
				"ca.crt":      []byte("v_issuing_ca"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equalf(t, tt.want, convertToK8sTLSSecretData(tt.data), "convertToK8sTLSSecretData(%v)", tt.data)
		})
	}
}

func Test_getPath(t *testing.T) {
	t.Parallel()

	r := &VaultPKISecretReconciler{}

	tests := []struct {
		name string
		spec secretsv1beta1.VaultPKISecretSpec
		want string
	}{
		{
			name: "without-issuer-ref",
			spec: secretsv1beta1.VaultPKISecretSpec{
				Mount: "pki",
				Role:  "default",
			},
			want: "pki/issue/default",
		},
		{
			name: "with-issuer-ref",
			spec: secretsv1beta1.VaultPKISecretSpec{
				Mount:     "pki",
				IssuerRef: "MyCA",
				Role:      "default",
			},
			want: "pki/issuer/MyCA/issue/default",
		},
		{
			name: "with-issuer-ref-custom-mount",
			spec: secretsv1beta1.VaultPKISecretSpec{
				Mount:     "pki-int",
				IssuerRef: "MyCA",
				Role:      "my-role",
			},
			want: "pki-int/issuer/MyCA/issue/my-role",
		},
		{
			name: "without-issuer-ref-custom-mount",
			spec: secretsv1beta1.VaultPKISecretSpec{
				Mount: "pki-int",
				Role:  "my-role",
			},
			want: "pki-int/issue/my-role",
		},
		{
			// IssuerRef supports the literal string "default" to refer to the
			// mount's currently configured default issuer.
			name: "with-issuer-ref-literal-default",
			spec: secretsv1beta1.VaultPKISecretSpec{
				Mount:     "pki",
				IssuerRef: "default",
				Role:      "my-role",
			},
			want: "pki/issuer/default/issue/my-role",
		},
		{
			// IssuerRef also accepts a Vault-generated UUID directly.
			name: "with-issuer-ref-uuid",
			spec: secretsv1beta1.VaultPKISecretSpec{
				Mount:     "pki",
				IssuerRef: "2eb1671b-33d7-6f0b-6545-5c7702807d74",
				Role:      "default",
			},
			want: "pki/issuer/2eb1671b-33d7-6f0b-6545-5c7702807d74/issue/default",
		},
		{
			// An explicit empty IssuerRef must behave identically to omitting it.
			name: "with-empty-issuer-ref",
			spec: secretsv1beta1.VaultPKISecretSpec{
				Mount:     "pki",
				IssuerRef: "",
				Role:      "default",
			},
			want: "pki/issue/default",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, r.getPath(tt.spec))
		})
	}
}

// TestVaultPKISecretReconciler_Reconcile_vaultErrorRequeuesIndefinitely is a
// regression test porting the VaultStaticSecret fix (#1323) to
// VaultPKISecretReconciler: a nil error alongside RequeueAfter is a one-shot
// delayed retry, and VSO stops reconciling the resource for good if Vault
// hasn't recovered by the time that timer fires. Both Vault error paths must
// return the non-nil error so controller-runtime's rate-limiter keeps retrying.
func TestVaultPKISecretReconciler_Reconcile_vaultErrorRequeuesIndefinitely(t *testing.T) {
	ctx := context.Background()
	vaultErr := fmt.Errorf("local node not active but active cluster node not found")

	newObj := func() *secretsv1beta1.VaultPKISecret {
		return &secretsv1beta1.VaultPKISecret{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default", Generation: 1},
			Spec: secretsv1beta1.VaultPKISecretSpec{
				Mount: "pki",
				Role:  "app",
				Destination: secretsv1beta1.Destination{
					Name:   "dest-secret",
					Create: true,
				},
			},
		}
	}

	t.Run("ClientFactory.Get error requeues indefinitely", func(t *testing.T) {
		obj := newObj()
		secretClient := testutils.NewFakeClientBuilder().WithStatusSubresource(obj).WithObjects(obj).Build()
		r := &VaultPKISecretReconciler{
			Client:                      secretClient,
			SecretsClient:               secretClient,
			ClientFactory:               &reconcileTestClientFactory{err: vaultErr},
			Recorder:                    record.NewFakeRecorder(10),
			SyncRegistry:                NewSyncRegistry(),
			BackOffRegistry:             NewBackOffRegistry(),
			referenceCache:              NewResourceReferenceCache(),
			GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
		}

		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		require.ErrorIs(t, err, vaultErr)
		assert.Greater(t, result.RequeueAfter, time.Duration(0))
	})

	t.Run("Vault write error requeues indefinitely", func(t *testing.T) {
		obj := newObj()
		secretClient := testutils.NewFakeClientBuilder().WithStatusSubresource(obj).WithObjects(obj).Build()

		vClient := &reconcileTestVaultClient{
			MockRecordingVaultClient: &vault.MockRecordingVaultClient{CheckPaths: true}, // no path configured -> Write fails
			cacheKey:                 "k8s-test",
		}
		r := &VaultPKISecretReconciler{
			Client:                      secretClient,
			SecretsClient:               secretClient,
			ClientFactory:               &reconcileTestClientFactory{client: vClient},
			Recorder:                    record.NewFakeRecorder(10),
			SyncRegistry:                NewSyncRegistry(),
			BackOffRegistry:             NewBackOffRegistry(),
			referenceCache:              NewResourceReferenceCache(),
			GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
		}

		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		require.Error(t, err)
		assert.Greater(t, result.RequeueAfter, time.Duration(0))
	})
}
