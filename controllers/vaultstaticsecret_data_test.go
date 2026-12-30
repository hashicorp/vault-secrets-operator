// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package controllers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	secretsv1beta1 "github.com/hashicorp/vault-secrets-operator/api/v1beta1"
	"github.com/hashicorp/vault-secrets-operator/consts"
	"github.com/hashicorp/vault-secrets-operator/helpers"
	"github.com/hashicorp/vault-secrets-operator/internal/testutils"
	"github.com/hashicorp/vault-secrets-operator/vault"
)

// fakeKVClient serves KV secrets and folder listings from memory.
type fakeKVClient struct {
	vault.Client
	kvType string
	// secrets by path relative to the "kv" mount, nil data denotes a deleted secret.
	secrets map[string]map[string]any
	// errs to return by full request path
	errs     map[string]error
	requests []vault.ReadRequest
}

func (c *fakeKVClient) ID() string                                 { return "fake" }
func (c *fakeKVClient) Taint()                                     {}
func (c *fakeKVClient) GetCacheKey() (vault.ClientCacheKey, error) { return "fake", nil }

func (c *fakeKVClient) Read(_ context.Context, req vault.ReadRequest) (vault.Response, error) {
	c.requests = append(c.requests, req)
	if err := c.errs[req.Path()]; err != nil {
		return nil, err
	}

	if req.Values().Get("list") == "true" {
		folder := strings.TrimPrefix(req.Path(), "kv")
		if c.kvType == consts.KVSecretTypeV2 {
			folder = strings.TrimPrefix(req.Path(), "kv/metadata")
		}
		folder = strings.TrimPrefix(folder+"/", "/")
		seen := map[string]bool{}
		var keys []any
		for p := range c.secrets {
			rest, ok := strings.CutPrefix(p, folder)
			if !ok {
				continue
			}
			if name, _, isFolder := strings.Cut(rest, "/"); isFolder {
				rest = name + "/"
			}
			if !seen[rest] {
				seen[rest] = true
				keys = append(keys, rest)
			}
		}
		if len(keys) == 0 {
			return nil, fmt.Errorf("empty response from Vault, path=%q", req.Path())
		}
		return vault.NewDefaultResponse(&api.Secret{Data: map[string]any{"keys": keys}}), nil
	}

	if c.kvType == consts.KVSecretTypeV2 {
		data, ok := c.secrets[strings.TrimPrefix(req.Path(), "kv/data/")]
		if !ok {
			return nil, fmt.Errorf("empty response from Vault, path=%q", req.Path())
		}
		d := map[string]any{"data": nil, "metadata": map[string]any{"version": 1}}
		if data != nil {
			d["data"] = data
		}
		return vault.NewKVV2Response(&api.Secret{Data: d}), nil
	}

	data, ok := c.secrets[strings.TrimPrefix(req.Path(), "kv/")]
	if !ok {
		return nil, fmt.Errorf("empty response from Vault, path=%q", req.Path())
	}
	return vault.NewKVV1Response(&api.Secret{Data: data}), nil
}

func manySecrets(n int) map[string]map[string]any {
	s := make(map[string]map[string]any, n)
	for i := range n {
		s[fmt.Sprintf("app/s%d", i)] = map[string]any{fmt.Sprintf("k%d", i): "v"}
	}
	return s
}

func Test_readVaultStaticSecretData(t *testing.T) {
	t.Parallel()

	tree := map[string]map[string]any{
		"app/db":           {"password": "db-pw", "user": "u"},
		"app/redis":        {"password": "redis-pw"},
		"app/deep/er/leaf": {"leaf": "l"},
		"app/deep/mid":     {"mid": "m"},
		"apple/other":      {"nope": "x"},
		"single":           {"token": "t"},
	}
	forbidden := &api.ResponseError{StatusCode: http.StatusForbidden}

	tests := []struct {
		name          string
		types         []string
		spec          secretsv1beta1.VaultStaticSecretSpec
		path          string
		secrets       map[string]map[string]any
		errs          map[string]error
		want          map[string]any
		wantPaths     []string
		wantErr       string
		wantConfigErr bool
		wantForbidden bool
	}{
		{
			name:      "path",
			path:      "single",
			want:      map[string]any{"token": "t"},
			wantPaths: []string{"single"},
		},
		{
			name:          "nothing-set",
			wantErr:       "one of path, paths, or pathPrefix must be set",
			wantConfigErr: true,
		},
		{
			name:      "paths",
			spec:      secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"single", "/app/db/", "single"}},
			want:      map[string]any{"token": "t", "password": "db-pw", "user": "u"},
			wantPaths: []string{"app/db", "single"},
		},
		{
			name:          "paths-conflict",
			spec:          secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"app/db", "app/redis"}},
			wantErr:       `"password" in [app/db, app/redis]`,
			wantConfigErr: true,
		},
		{
			name: "paths-prefix",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				Paths: []string{"app/db", "app/redis"}, KeyConflict: keyConflictPrefix,
			},
			want: map[string]any{
				"app_db_password": "db-pw", "app_db_user": "u", "app_redis_password": "redis-pw",
			},
			wantPaths: []string{"app/db", "app/redis"},
		},
		{
			name: "paths-overwrite",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				Paths: []string{"app/db", "app/redis"}, KeyConflict: keyConflictOverwrite,
			},
			want:      map[string]any{"password": "redis-pw", "user": "u"},
			wantPaths: []string{"app/db", "app/redis"},
		},
		{
			name: "paths-overwrite-last-duplicate-wins",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				Paths: []string{"app/db", "app/redis", "app/db"}, KeyConflict: keyConflictOverwrite,
			},
			want:      map[string]any{"password": "db-pw", "user": "u"},
			wantPaths: []string{"app/redis", "app/db"},
		},
		{
			name: "pathPrefix-overwrite",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				PathPrefix: "app", KeyConflict: keyConflictOverwrite,
			},
			wantErr:       "only supported with paths",
			wantConfigErr: true,
		},
		{
			name: "prefix-still-ambiguous",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				Paths: []string{"a/b", "a"}, KeyConflict: keyConflictPrefix,
			},
			secrets:       map[string]map[string]any{"a/b": {"c": "1"}, "a": {"b_c": "2"}},
			wantErr:       `"a_b_c" in [a/b, a]`,
			wantConfigErr: true,
		},
		{
			name:    "paths-missing",
			spec:    secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"single", "nope"}},
			wantErr: `failed to read path "nope"`,
		},
		{
			name:          "paths-deleted",
			types:         []string{consts.KVSecretTypeV2},
			spec:          secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"a", "b"}},
			secrets:       map[string]map[string]any{"a": {"k": "v"}, "b": nil},
			wantErr:       `no data found at path "b"`,
			wantConfigErr: true,
		},
		{
			name: "pathPrefix-one-level",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				PathPrefix: "app", KeyConflict: keyConflictPrefix,
			},
			want: map[string]any{
				"db_password": "db-pw", "db_user": "u", "redis_password": "redis-pw",
			},
			wantPaths: []string{"app/db", "app/redis"},
		},
		{
			name: "pathPrefix-recursive",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				PathPrefix: "/app/", Recursive: true, KeyConflict: keyConflictPrefix,
			},
			want: map[string]any{
				"db_password": "db-pw", "db_user": "u", "redis_password": "redis-pw",
				"deep_er_leaf_leaf": "l", "deep_mid_mid": "m",
			},
			wantPaths: []string{"app/db", "app/deep/er/leaf", "app/deep/mid", "app/redis"},
		},
		{
			name:      "pathPrefix-mount-root",
			spec:      secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "/"},
			want:      map[string]any{"token": "t"},
			wantPaths: []string{"single"},
		},
		{
			name:      "pathPrefix-skips-deleted",
			types:     []string{consts.KVSecretTypeV2},
			spec:      secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "app"},
			secrets:   map[string]map[string]any{"app/a": {"k": "v"}, "app/b": nil},
			want:      map[string]any{"k": "v"},
			wantPaths: []string{"app/a"},
		},
		{
			name:          "pathPrefix-all-deleted",
			types:         []string{consts.KVSecretTypeV2},
			spec:          secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "app"},
			secrets:       map[string]map[string]any{"app/b": nil},
			wantErr:       "no secrets found",
			wantConfigErr: true,
		},
		{
			name:          "pathPrefix-only-folders",
			spec:          secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "app"},
			secrets:       map[string]map[string]any{"app/x/y": {"k": "v"}},
			wantErr:       "no secrets found",
			wantConfigErr: true,
		},
		{
			name:    "pathPrefix-empty",
			spec:    secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "typo"},
			wantErr: `failed to list folder "typo"`,
		},
		{
			name:          "pathPrefix-forbidden-secret",
			spec:          secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "app", KeyConflict: keyConflictPrefix},
			errs:          map[string]error{"kv/data/app/redis": forbidden, "kv/app/redis": forbidden},
			wantErr:       `failed to read path "app/redis"`,
			wantForbidden: true,
		},
		{
			name:    "pathPrefix-at-secret-limit",
			spec:    secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "app"},
			secrets: manySecrets(maxStaticSecretPaths),
		},
		{
			name:          "pathPrefix-over-secret-limit",
			spec:          secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "app"},
			secrets:       manySecrets(maxStaticSecretPaths + 1),
			wantErr:       "maximum of 200 secrets",
			wantConfigErr: true,
		},
		{
			name: "pathPrefix-at-depth-limit",
			spec: secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "f", Recursive: true},
			secrets: map[string]map[string]any{
				strings.Repeat("f/", maxStaticSecretDepth) + "s": {"k": "v"},
			},
			want:      map[string]any{"k": "v"},
			wantPaths: []string{strings.Repeat("f/", maxStaticSecretDepth) + "s"},
		},
		{
			name: "pathPrefix-over-depth-limit",
			spec: secretsv1beta1.VaultStaticSecretSpec{PathPrefix: "f", Recursive: true},
			secrets: map[string]map[string]any{
				strings.Repeat("f/", maxStaticSecretDepth+1) + "s": {"k": "v"},
			},
			wantErr:       "maximum of 10 folder levels",
			wantConfigErr: true,
		},
	}

	for _, tt := range tests {
		types := tt.types
		if len(types) == 0 {
			types = []string{consts.KVSecretTypeV1, consts.KVSecretTypeV2}
		}
		for _, kvType := range types {
			t.Run(tt.name+"/"+kvType, func(t *testing.T) {
				t.Parallel()
				secrets := tt.secrets
				if secrets == nil {
					secrets = tree
				}
				c := &fakeKVClient{kvType: kvType, secrets: secrets, errs: tt.errs}
				spec := tt.spec
				spec.Mount = "kv"
				spec.Type = kvType
				spec.Path = tt.path
				headers := http.Header{consts.HeaderVaultIndex: []string{"idx"}}

				got, err := readVaultStaticSecretData(context.Background(), c, spec, headers)
				for _, req := range c.requests {
					assert.Equal(t, headers, req.Headers(), "all requests must include the headers")
				}
				if tt.wantErr != "" {
					require.ErrorContains(t, err, tt.wantErr)
					assert.Nil(t, got)
					var configErr *staticSecretConfigError
					assert.Equal(t, tt.wantConfigErr, errors.As(err, &configErr))
					assert.Equal(t, tt.wantForbidden, vault.IsForbiddenError(err))
					return
				}

				require.NoError(t, err)
				if tt.want == nil {
					assert.Len(t, got.data, len(secrets))
					return
				}
				assert.Equal(t, tt.want, got.data)
				assert.Equal(t, tt.wantPaths, got.paths)
				switch {
				case kvType == consts.KVSecretTypeV1:
					assert.Equal(t, tt.want, got.raw)
				case tt.path != "":
					assert.Contains(t, got.raw, "metadata", "raw must be the unmodified response")
				default:
					assert.Equal(t, map[string]any{"data": tt.want}, got.raw)
				}
			})
		}
	}
}

// TestVaultStaticSecretReconciler_Reconcile_multiPath verifies that the
// destination Secret follows the changes made in Vault, and that it is left
// untouched whenever the sync fails.
func TestVaultStaticSecretReconciler_Reconcile_multiPath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	hmac := true
	obj := &secretsv1beta1.VaultStaticSecret{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default", Generation: 1, UID: "uid"},
		Spec: secretsv1beta1.VaultStaticSecretSpec{
			VaultStaticSecretCommon: secretsv1beta1.VaultStaticSecretCommon{
				Mount: "kv", Type: consts.KVSecretTypeV2,
			},
			PathPrefix:     "app/",
			RefreshAfter:   "30s",
			HMACSecretData: &hmac,
			Destination: secretsv1beta1.Destination{
				Name: "dest", Create: true,
				Transformation: secretsv1beta1.Transformation{ExcludeRaw: true},
			},
		},
	}
	c := testutils.NewFakeClientBuilder().WithStatusSubresource(obj).WithObjects(obj).Build()
	hmacKey := client.ObjectKey{Name: "hmac-key", Namespace: "default"}
	_, err := helpers.CreateHMACKeySecret(ctx, c, hmacKey)
	require.NoError(t, err)

	kv := &fakeKVClient{
		kvType: consts.KVSecretTypeV2,
		secrets: map[string]map[string]any{
			"app/db": {"db": "1"}, "app/redis": {"redis": "2"},
		},
		errs: map[string]error{},
	}
	r := &VaultStaticSecretReconciler{
		Client: c, SecretsClient: c,
		ClientFactory:               &reconcileTestClientFactory{client: kv},
		SecretDataBuilder:           helpers.NewSecretsDataBuilder(),
		HMACValidator:               helpers.NewHMACValidator(hmacKey),
		Recorder:                    record.NewFakeRecorder(50),
		BackOffRegistry:             NewBackOffRegistry(),
		referenceCache:              NewResourceReferenceCache(),
		GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
		eventWatcherRegistry:        newEventWatcherRegistry(),
	}

	sync := func(wantErr bool, wantStatus metav1.ConditionStatus) (map[string][]byte, string) {
		t.Helper()
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		assert.Equal(t, wantErr, err != nil, "err=%v", err)
		assert.NotZero(t, result.RequeueAfter)

		var o secretsv1beta1.VaultStaticSecret
		require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(obj), &o))
		cond := findVSSCondition(o.Status.Conditions, consts.TypeSecretSynced)
		require.NotNil(t, cond)
		assert.Equal(t, wantStatus, cond.Status, cond.Message)

		var s corev1.Secret
		require.NoError(t, c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "dest"}, &s))
		return s.Data, s.ResourceVersion
	}

	both := map[string][]byte{"db": []byte("1"), "redis": []byte("2")}
	data, version := sync(false, metav1.ConditionTrue)
	assert.Equal(t, both, data)

	// listing order must not matter, so nothing should be written.
	for range 5 {
		_, v := sync(false, metav1.ConditionTrue)
		assert.Equal(t, version, v)
	}

	// a new secret is discovered
	kv.secrets["app/new"] = map[string]any{"new": "3"}
	data, version = sync(false, metav1.ConditionTrue)
	assert.Equal(t, []byte("3"), data["new"])
	assert.Len(t, data, 3)

	// partial failure
	kv.errs["kv/data/app/redis"] = errors.New("boom")
	_, v := sync(true, metav1.ConditionFalse)
	assert.Equal(t, version, v)
	delete(kv.errs, "kv/data/app/redis")

	// key conflict
	kv.secrets["app/new"] = map[string]any{"db": "3"}
	_, v = sync(false, metav1.ConditionFalse)
	assert.Equal(t, version, v)

	// a removed secret is dropped
	delete(kv.secrets, "app/new")
	data, _ = sync(false, metav1.ConditionTrue)
	assert.Equal(t, both, data)
}

// subRecorder tracks the active event subscriptions.
type subRecorder struct {
	mockVSSClient
	active map[string]bool
	failOn string
}

func (m *subRecorder) SubscribeToEvents(_ context.Context, _ vault.EventType, s *vault.Subscriber) error {
	if s.VaultPath == m.failOn {
		return errors.New("subscribe failed")
	}
	m.active[s.VaultPath] = true
	return nil
}

func (m *subRecorder) UnsubscribeFromEvents(_ context.Context, _ vault.EventType, k vault.SubscriptionKey, _ string) error {
	delete(m.active, k.VaultPath)
	return nil
}

func Test_VSS_ensureEventWatcher_multiPath(t *testing.T) {
	t.Parallel()
	r := &VaultStaticSecretReconciler{
		eventWatcherRegistry: newEventWatcherRegistry(),
		SourceCh:             make(chan event.GenericEvent, 1),
		Recorder:             record.NewFakeRecorder(20),
	}
	o := &secretsv1beta1.VaultStaticSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app", Generation: 1},
	}
	m := &subRecorder{active: map[string]bool{}}
	m.webSocketHealthy = true
	ctx := context.Background()

	require.NoError(t, r.ensureEventWatcher(ctx, o, m, []string{"kv/data/a", "kv/data/b"}))
	assert.Equal(t, map[string]bool{"kv/data/a": true, "kv/data/b": true}, m.active)

	// the paths have changed, while the resource has not.
	require.NoError(t, r.ensureEventWatcher(ctx, o, m, []string{"kv/data/b", "kv/data/c"}))
	assert.Equal(t, map[string]bool{"kv/data/b": true, "kv/data/c": true}, m.active)

	// partially subscribed, the next attempt must clean up.
	m.failOn = "kv/data/e"
	require.Error(t, r.ensureEventWatcher(ctx, o, m, []string{"kv/data/d", "kv/data/e"}))
	m.failOn = ""
	require.NoError(t, r.ensureEventWatcher(ctx, o, m, []string{"kv/data/f"}))
	assert.Equal(t, map[string]bool{"kv/data/f": true}, m.active)

	r.unWatchEvents(o, m, ctx)
	assert.Empty(t, m.active)
}

// TestVaultStaticSecretReconciler_Reconcile_multiPathTemplates verifies that
// templates are rendered from the merged data of all Vault secrets.
func TestVaultStaticSecretReconciler_Reconcile_multiPathTemplates(t *testing.T) {
	t.Parallel()

	secrets := map[string]map[string]any{
		"app/db":    {"password": "db-pw", "user": "u"},
		"app/redis": {"password": "redis-pw"},
		"app/x-y":   {"a-b": "h"},
		"token":     {"token": "t"},
	}
	tests := []struct {
		name     string
		spec     secretsv1beta1.VaultStaticSecretSpec
		excludes []string
		template string
		// ref renders the template from a SecretTransformation.
		ref  bool
		want map[string][]byte
	}{
		{
			name:     "paths",
			spec:     secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"app/db", "token"}},
			template: "{{ .Secrets.user }}:{{ .Secrets.password }}:{{ .Secrets.token }}",
			want:     map[string][]byte{"out": []byte("u:db-pw:t")},
		},
		{
			name:     "transformation-ref",
			spec:     secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"app/db", "token"}},
			template: "{{ .Secrets.user }}:{{ .Secrets.token }}",
			ref:      true,
			want:     map[string][]byte{"out": []byte("u:t")},
		},
		{
			name: "overwrite",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				Paths: []string{"app/db", "app/redis"}, KeyConflict: keyConflictOverwrite,
			},
			template: "{{ .Secrets.user }}:{{ .Secrets.password }}",
			want:     map[string][]byte{"out": []byte("u:redis-pw")},
		},
		{
			name: "prefix",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				Paths: []string{"app/db", "app/redis"}, KeyConflict: keyConflictPrefix,
			},
			template: "{{ .Secrets.app_db_password }}:{{ .Secrets.app_redis_password }}",
			want:     map[string][]byte{"out": []byte("db-pw:redis-pw")},
		},
		{
			name: "pathPrefix-range",
			spec: secretsv1beta1.VaultStaticSecretSpec{
				PathPrefix: "app", KeyConflict: keyConflictPrefix,
			},
			template: `{{ range $k, $v := .Secrets }}{{ $k }}={{ $v }};{{ end }}{{ get .Secrets "x-y_a-b" }}`,
			want: map[string][]byte{
				"out": []byte("db_password=db-pw;db_user=u;redis_password=redis-pw;x-y_a-b=h;h"),
			},
		},
		{
			name:     "with-raw-fields",
			spec:     secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"app/db", "token"}},
			excludes: []string{"^user$"},
			template: "{{ .Secrets.user }}",
			want: map[string][]byte{
				"out": []byte("u"), "password": []byte("db-pw"), "token": []byte("t"),
			},
		},
		{
			name:     "metadata-is-empty",
			spec:     secretsv1beta1.VaultStaticSecretSpec{Paths: []string{"app/db", "token"}},
			template: "{{ .Metadata | toJson }}",
			want:     map[string][]byte{"out": []byte("{}")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			excludes := tt.excludes
			if excludes == nil {
				excludes = []string{".*"}
			}
			templates := map[string]secretsv1beta1.Template{"out": {Text: tt.template}}
			transformation := secretsv1beta1.Transformation{
				ExcludeRaw: true, Excludes: excludes, Templates: templates,
			}
			st := &secretsv1beta1.SecretTransformation{
				ObjectMeta: metav1.ObjectMeta{Name: "ref", Namespace: "default", Generation: 1},
				Spec:       secretsv1beta1.SecretTransformationSpec{Templates: templates, Excludes: excludes},
				Status:     secretsv1beta1.SecretTransformationStatus{Valid: ptr.To(true)},
			}
			if tt.ref {
				transformation = secretsv1beta1.Transformation{
					ExcludeRaw:         true,
					TransformationRefs: []secretsv1beta1.TransformationRef{{Name: "ref"}},
				}
			}

			obj := &secretsv1beta1.VaultStaticSecret{
				ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default", Generation: 1, UID: "uid"},
				Spec:       tt.spec,
			}
			obj.Spec.Mount = "kv"
			obj.Spec.Type = consts.KVSecretTypeV2
			obj.Spec.RefreshAfter = "30s"
			obj.Spec.Destination = secretsv1beta1.Destination{
				Name: "dest", Create: true, Transformation: transformation,
			}

			c := testutils.NewFakeClientBuilder().WithStatusSubresource(obj).WithObjects(obj, st).Build()
			r := &VaultStaticSecretReconciler{
				Client: c, SecretsClient: c,
				ClientFactory: &reconcileTestClientFactory{
					client: &fakeKVClient{kvType: consts.KVSecretTypeV2, secrets: secrets},
				},
				SecretDataBuilder:           helpers.NewSecretsDataBuilder(),
				Recorder:                    record.NewFakeRecorder(10),
				BackOffRegistry:             NewBackOffRegistry(),
				referenceCache:              NewResourceReferenceCache(),
				GlobalTransformationOptions: &helpers.GlobalTransformationOptions{},
				eventWatcherRegistry:        newEventWatcherRegistry(),
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			require.NoError(t, err)

			var s corev1.Secret
			require.NoError(t, c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "dest"}, &s))
			assert.Equal(t, tt.want, s.Data)
		})
	}
}
