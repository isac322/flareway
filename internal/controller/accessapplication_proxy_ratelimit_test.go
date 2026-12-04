/*
Copyright 2026 Byeonghoon Yoo.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/go-logr/logr"
	"golang.org/x/time/rate"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/test/cfstub"
)

// rateLimitProxyRemote wraps zonedAccessCloudflare so tests can inject
// ErrRateLimitWait (including real rate.Limiter refusals and custom errors)
// on CreateAccessApplication or UpdateAccessApplication without changing
// existing test helpers.
type rateLimitProxyRemote struct {
	*zonedAccessCloudflare
	onList   func(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error, bool)
	onCreate func(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool)
	onUpdate func(ctx context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error, bool)
}

func (r *rateLimitProxyRemote) ListAccessApplications(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	if r.onList != nil {
		if res, err, handled := r.onList(ctx, scope); handled {
			return res, err
		}
	}
	return r.zonedAccessCloudflare.ListAccessApplications(ctx, scope)
}

func (r *rateLimitProxyRemote) CreateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	if r.onCreate != nil {
		if res, err, handled := r.onCreate(ctx, scope, input); handled {
			return res, err
		}
	}
	return r.zonedAccessCloudflare.CreateAccessApplication(ctx, scope, input)
}

func (r *rateLimitProxyRemote) UpdateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	if r.onUpdate != nil {
		if res, err, handled := r.onUpdate(ctx, scope, id, input); handled {
			return res, err
		}
	}
	return r.zonedAccessCloudflare.UpdateAccessApplication(ctx, scope, id, input)
}

func assertProxySecretNotFound(t *testing.T, fixture *proxyFixture) {
	t.Helper()
	var secret corev1.Secret
	err := fixture.kube.Get(context.Background(), types.NamespacedName{
		Namespace: fixture.application.Namespace,
		Name:      proxyEndpointCheckpointName(fixture.application.UID),
	}, &secret)
	if !apierrors.IsNotFound(err) {
		t.Fatalf("checkpoint Secret error = %v, want NotFound (secret=%#v)", err, secret.Data)
	}
}

func copySecretData(src map[string][]byte) map[string][]byte {
	dst := make(map[string][]byte, len(src))
	for k, v := range src {
		dst[k] = bytes.Clone(v)
	}
	return dst
}

func assertSecretDataEqual(t *testing.T, got, want map[string][]byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("Secret.Data keys = %d, want %d", len(got), len(want))
	}
	for k, wantVal := range want {
		gotVal, ok := got[k]
		if !ok || !bytes.Equal(gotVal, wantVal) {
			t.Fatalf("Secret.Data[%q] mismatch: got %q, want %q", k, gotVal, wantVal)
		}
	}
}

func TestProxyEndpointCreateRateLimitWaitRollbacks(t *testing.T) {
	t.Run("path A fresh create deletes pending Secret and allows domain edit", func(t *testing.T) {
		for _, cancelCtx := range []bool{false, true} {
			name := "live_ctx"
			if cancelCtx {
				name = "canceled_ctx"
			}
			t.Run(name, func(t *testing.T) {
				stub := cfstub.New(t)
				limiter := rate.NewLimiter(rate.Every(5*time.Minute), 1)
				cf := flarecloudflare.New("token", testProxyAccountID, logr.Discard(),
					flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithLimiter(limiter))

				fixture := newProxyFixture(t)
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()

				var reconcileCtx context.Context
				if cancelCtx {
					baseKube := fixture.kube.(client.WithWatch)
					fixture.reconciler.Client = interceptor.NewClient(baseKube, interceptor.Funcs{
						Delete: func(delCtx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
							if err := delCtx.Err(); err != nil {
								return err
							}
							return c.Delete(delCtx, obj, opts...)
						},
					})
					// Wrap with a remote that cancels ctx right before ErrRateLimitWait
					// to verify rollback uses context.WithoutCancel.
					remote := &rateLimitProxyRemote{
						zonedAccessCloudflare: fixture.remote,
						onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
							cancel()
							return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("create Access application: %w: %w", flarecloudflare.ErrRateLimitWait, context.Canceled), true
						},
					}
					_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
					if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
						t.Fatalf("err = %v, want ErrRateLimitWait", err)
					}
					reconcileCtx = context.Background()
				} else {
					_, err := fixture.reconciler.reconcileRemoteApplication(ctx, cf, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
					if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
						t.Fatalf("err = %v, want ErrRateLimitWait", err)
					}
					for _, c := range stub.Journal() {
						if c.Method == http.MethodPost {
							t.Fatalf("unexpected POST call on ErrRateLimitWait: %#v", stub.Journal())
						}
					}
					reconcileCtx = context.Background()
				}

				assertProxySecretNotFound(t, fixture)

				fixture.input.Domain = "edited.example.test"
				healthyCF := flarecloudflare.New("token", testProxyAccountID, logr.Discard(),
					flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithLimiter(rate.NewLimiter(rate.Inf, 0)))
				observed, err := fixture.reconciler.reconcileRemoteApplication(reconcileCtx, healthyCF, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
				if err != nil {
					t.Fatalf("subsequent reconcile after domain edit failed: %v", err)
				}
				if observed.Domain != "edited.example.test" {
					t.Fatalf("observed.Domain = %q, want edited.example.test", observed.Domain)
				}
			})
		}
	})

	t.Run("path B status-only lost app deletes new Secret rather than forging bound checkpoint", func(t *testing.T) {
		ctx := context.Background()
		fixture := newProxyFixture(t)
		fixture.setStatus(lostProxyEndpointID, "")
		remote := &rateLimitProxyRemote{
			zonedAccessCloudflare: fixture.remote,
			onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
				return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
			},
		}

		_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
		if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
			t.Fatalf("err = %v, want ErrRateLimitWait", err)
		}
		assertProxySecretNotFound(t, fixture)

		remote.onCreate = nil
		fixture.input.Domain = "edited-b.example.test"
		observed := fixture.converge(ctx, t)
		fixture.requireBound(t, observed, "")
	})

	t.Run("path C bound replacement restores exact beforeSecret.Data without ownership key", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			legacy bool
			status string
		}{
			{name: "signed bound checkpoint with stale empty status", status: ""},
			{name: "signed bound checkpoint with stale prior status", status: "older-app"},
			{name: "legacy unsigned checkpoint upgraded on pass", legacy: true, status: lostProxyEndpointID},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				fixture := newProxyFixture(t)
				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
				fixture.input.Domain = "before.example.test"
				if tc.legacy {
					fixture.writeUnsignedCheckpoint(t, accessApplicationProxyCheckpoint{
						ApplicationID: lostProxyEndpointID,
						Type:          fixture.input.Type,
						Domain:        fixture.input.Domain,
					})
					fixture.setStatus(tc.status, proxyZoneA)
				} else {
					if tc.status != "" {
						fixture.setStatus(tc.status, proxyZoneA)
					}
					fixture.signCheckpoint(t, lostProxyEndpointID, proxyZoneA)
				}
				var beforeData map[string][]byte
				if !tc.legacy {
					beforeData = fixture.checkpointData(t)
				}

				remote := &rateLimitProxyRemote{
					zonedAccessCloudflare: fixture.remote,
					onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
						fixture.keyUnavailable.Store(true)
						return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
					},
				}

				fixture.input.Domain = "replacement.example.test"
				_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
				if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
					t.Fatalf("err = %v, want ErrRateLimitWait", err)
				}
				fixture.keyUnavailable.Store(false)

				cp := fixture.checkpoint(t)
				if cp == nil || !cp.authenticated || cp.ApplicationID != lostProxyEndpointID || cp.ZoneID != proxyZoneA {
					t.Fatalf("restored checkpoint = %#v, want authenticated %q in %q", cp, lostProxyEndpointID, proxyZoneA)
				}
				if !tc.legacy {
					assertSecretDataEqual(t, fixture.checkpointData(t), beforeData)
				}

				remote.onCreate = nil
				fixture.input.Domain = "final-edited.example.test"
				observed := fixture.converge(ctx, t)
				fixture.requireBound(t, observed, proxyZoneA)
			})
		}
	})

	t.Run("path D zone switch on pending intent restores prior signed intent verbatim without needing key", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			previousID string
			keyOutage  bool
		}{
			{name: "PreviousID empty, key present", previousID: "", keyOutage: false},
			{name: "PreviousID empty, key unavailable", previousID: "", keyOutage: true},
			{name: "PreviousID non-empty, key present", previousID: lostProxyEndpointID, keyOutage: false},
			{name: "PreviousID non-empty, key unavailable", previousID: lostProxyEndpointID, keyOutage: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				fixture := newProxyFixture(t)
				if tc.previousID != "" {
					fixture.setStatus(tc.previousID, proxyZoneA)
				}
				attemptName := proxyEndpointAttemptName(fixture.input.Name, "aaaa1111bbbb2222")
				intent := proxyEndpointCheckpointFromInput("", fixture.accountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, fixture.input)
				intent.AttemptName = attemptName
				if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, intent); err != nil {
					t.Fatal(err)
				}
				beforeData := copySecretData(fixture.checkpointData(t))

				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
				newDomainInput := fixture.input
				newDomainInput.Domain = "zone-b.example.test"
				zoneBCreates := 0
				remote := &rateLimitProxyRemote{
					zonedAccessCloudflare: fixture.remote,
					onCreate: func(_ context.Context, scope flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
						if scope.ZoneID == proxyZoneB {
							zoneBCreates++
						}
						if tc.keyOutage {
							fixture.keyUnavailable.Store(true)
						}
						return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
					},
				}
				_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, newDomainInput, "unused")
				if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
					t.Fatalf("err = %v, want ErrRateLimitWait", err)
				}
				if strings.Contains(err.Error(), "restore ProxyEndpoint") || strings.Contains(err.Error(), "ownership key unavailable") {
					t.Fatalf("expected clean verbatim restore even with keyOutage=%v, got: %v", tc.keyOutage, err)
				}
				fixture.keyUnavailable.Store(false)

				// Exact signed Secret bytes (including zone-A AttemptName and PreviousID) are restored verbatim.
				assertSecretDataEqual(t, fixture.checkpointData(t), beforeData)
				cp := fixture.checkpoint(t)
				if cp == nil || !cp.authenticated || cp.ApplicationID != "" || cp.ZoneID != proxyZoneA || cp.AttemptName != attemptName || cp.PreviousID != tc.previousID {
					t.Fatalf("restored intent = %#v, want AttemptName=%q ZoneID=%q PreviousID=%q", cp, attemptName, proxyZoneA, tc.previousID)
				}

				// If the earlier zone-A create later becomes visible, next reconcile recovers it in zone-A and surfaces cross-zone conflict cleanly.
				zoneAAttempt := fixture.input
				zoneAAttempt.Name = attemptName
				createdA, err := fixture.remote.CreateAccessApplication(ctx, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, zoneAAttempt)
				if err != nil {
					t.Fatal(err)
				}
				remote.onCreate = nil
				_, err = fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, newDomainInput, "unused")
				if err == nil || !strings.Contains(err.Error(), "ownership conflict") {
					t.Fatalf("expected zone conflict for recovered zone-A app %q, got err=%v", createdA.Application.ID, err)
				}
				if zoneBCreates != 1 {
					t.Fatalf("zoneB create callback calls = %d, want 1", zoneBCreates)
				}
				if cpAfter := fixture.checkpoint(t); cpAfter == nil || !cpAfter.authenticated || cpAfter.ApplicationID != createdA.Application.ID || cpAfter.ZoneID != proxyZoneA {
					t.Fatalf("expected zone-A app %q bound in checkpoint, got %#v", createdA.Application.ID, cpAfter)
				}
			})
		}
	})

	t.Run("path E recoverProxyEndpointCreateIntent preserves existing intent on ErrRateLimitWait", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			previousID string
			scopeZone  string
		}{
			{name: "PreviousID empty", previousID: "", scopeZone: ""},
			{name: "PreviousID non-empty", previousID: lostProxyEndpointID, scopeZone: proxyZoneB},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				fixture := newProxyFixture(t)
				fixture.scope = flarecloudflare.AccessScope{ZoneID: tc.scopeZone}
				if tc.previousID != "" {
					fixture.setStatus(tc.previousID, "")
				}
				attemptName := proxyEndpointAttemptName(fixture.input.Name, "1111222233334444")
				intent := proxyEndpointCheckpointFromInput("", fixture.accountID, fixture.scope, fixture.input)
				intent.AttemptName = attemptName
				if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, intent); err != nil {
					t.Fatal(err)
				}
				beforeData := copySecretData(fixture.checkpointData(t))

				// Regression: earlier POST timed out locally and commits asynchronously right AFTER recovery LIST sees no match;
				// retry POST then hits ErrRateLimitWait (0 POSTs sent). Original intent must survive so next pass recovers it.
				var committedAsync atomic.Bool
				remote := &rateLimitProxyRemote{
					zonedAccessCloudflare: fixture.remote,
					onList: func(_ context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error, bool) {
						if committedAsync.Swap(true) {
							return nil, nil, false
						}
						// Simulate recovery LIST missing the app, then the earlier POST commits before next pass.
						empty, err := fixture.remote.ListAccessApplications(ctx, scope)
						if err != nil {
							return nil, err, true
						}
						earlierAttempt := fixture.input
						earlierAttempt.Name = attemptName
						if _, err := fixture.remote.CreateAccessApplication(ctx, scope, earlierAttempt); err != nil {
							return nil, err, true
						}
						return empty, nil, true
					},
					onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
						return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
					},
				}

				_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
				if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
					t.Fatalf("err = %v, want ErrRateLimitWait", err)
				}
				assertSecretDataEqual(t, fixture.checkpointData(t), beforeData)
				cp := fixture.checkpoint(t)
				if cp == nil || !cp.authenticated || cp.ApplicationID != "" || cp.AttemptName != attemptName || cp.PreviousID != tc.previousID {
					t.Fatalf("existing intent mutated after Path E ErrRateLimitWait: %#v", cp)
				}

				// Next reconcile (healthy limiter): must recover the delayed application by its original AttemptName with zero duplicate Creates.
				remote.onCreate = nil
				remote.onList = nil
				observed := fixture.converge(ctx, t)
				fixture.requireBound(t, observed, tc.scopeZone)
				if calls := fixture.remote.zones[tc.scopeZone].Calls(); countAccessCallsWithPrefix(calls, "Create:") != 1 {
					t.Fatalf("expected only 1 total Create (the delayed async one, 0 duplicate retry Creates), got calls %#v", calls)
				}
			})
		}
	})
}

func TestProxyEndpointCreateNonRateLimitErrorsPreserveIntent(t *testing.T) {
	for _, tc := range []struct {
		name     string
		returned error
	}{
		{name: "bare context.Canceled", returned: context.Canceled},
		{name: "bare context.DeadlineExceeded", returned: context.DeadlineExceeded},
		{name: "http 503", returned: &cloudflaresdk.Error{StatusCode: http.StatusServiceUnavailable}},
		{name: "http 429", returned: &cloudflaresdk.Error{StatusCode: http.StatusTooManyRequests}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			fixture := newProxyFixture(t)
			remote := &rateLimitProxyRemote{
				zonedAccessCloudflare: fixture.remote,
				onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
					return flarecloudflare.AccessApplicationCreateResult{}, tc.returned, true
				},
			}
			_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
			if err == nil {
				t.Fatal("expected create error")
			}
			cp := fixture.checkpoint(t)
			if cp == nil || !cp.authenticated || cp.ApplicationID != "" || cp.AttemptName == "" {
				t.Fatalf("expected pending intent preserved for %s, got %#v", tc.name, cp)
			}
		})
	}

	t.Run("post-create rename UpdateAccessApplication ErrRateLimitWait keeps completed checkpoint", func(t *testing.T) {
		ctx := context.Background()
		fixture := newProxyFixture(t)
		remote := &rateLimitProxyRemote{
			zonedAccessCloudflare: fixture.remote,
			onUpdate: func(_ context.Context, _ flarecloudflare.AccessScope, _ string, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error, bool) {
				return flarecloudflare.AccessApplication{}, fmt.Errorf("update Access application: %w: saturated", flarecloudflare.ErrRateLimitWait), true
			},
		}
		_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
		if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
			t.Fatalf("err = %v, want ErrRateLimitWait from rename", err)
		}
		cp := fixture.checkpoint(t)
		if cp == nil || !cp.authenticated || cp.ApplicationID == "" {
			t.Fatalf("expected completed checkpoint preserved after Create succeeded, got %#v", cp)
		}
		remote.onUpdate = nil
		observed := fixture.converge(ctx, t)
		fixture.requireBound(t, observed, "")
		if countAccessCallsWithPrefix(fixture.remote.Calls(), "Create:") != 1 {
			t.Fatalf("expected 1 total Create, got calls %#v", fixture.remote.Calls())
		}
	})
}

func TestProxyEndpointCleanupAfterRateLimitWaitRollback(t *testing.T) {
	t.Run("path A granted deletion removes finalizer without remote delete", func(t *testing.T) {
		ctx := context.Background()
		fixture := newProxyFixture(t)
		remote := &rateLimitProxyRemote{
			zonedAccessCloudflare: fixture.remote,
			onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
				return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
			},
		}
		if _, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused"); !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := fixture.deleteGranted(ctx); err != nil {
			t.Fatalf("deleteGranted after Path A rollback: %v", err)
		}
		if countAccessCallsWithPrefix(fixture.remote.Calls(), "Delete:") != 0 {
			t.Fatalf("unexpected remote Delete: %#v", fixture.remote.Calls())
		}
		assertProxySecretNotFound(t, fixture)
	})

	t.Run("path C grant-exempt deletion and revocation succeed after rollback", func(t *testing.T) {
		ctx := context.Background()
		fixture := newProxyFixture(t)
		fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
		fixture.setStatus(lostProxyEndpointID, proxyZoneA)
		fixture.signCheckpoint(t, lostProxyEndpointID, proxyZoneA)

		remote := &rateLimitProxyRemote{
			zonedAccessCloudflare: fixture.remote,
			onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
				return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
			},
		}
		if _, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused"); !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
			t.Fatalf("unexpected error: %v", err)
		}

		if err := fixture.reconciler.revokeProxyEndpointCheckpointTokens(ctx, remote, fixture.accountID, fixture.application); err != nil {
			t.Fatalf("revokeProxyEndpointCheckpointTokens after Path C rollback: %v", err)
		}
		now := metav1.Now()
		fixture.application.DeletionTimestamp = &now
		if err := fixture.reconciler.deleteManagedProxyEndpointApplicationWithFallback(ctx, remote, fixture.accountID, fixture.scope, fixture.application, false); err != nil {
			t.Fatalf("grant-exempt delete after Path C rollback failed: %v", err)
		}
	})

	t.Run("rollback 503 preserves valid pending intent for next pass recovery", func(t *testing.T) {
		ctx := context.Background()
		fixture := newProxyFixture(t)
		var failRollbackDelete atomic.Bool
		// Wrap client so Delete on checkpoint Secret returns 503 once.
		baseKube := fixture.kube.(client.WithWatch)
		fixture.kube = interceptor.NewClient(baseKube, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if failRollbackDelete.Load() && strings.HasPrefix(obj.GetName(), "access-proxy-identity-") {
					return apierrors.NewServiceUnavailable("injected rollback delete outage")
				}
				return c.Delete(ctx, obj, opts...)
			},
		})
		fixture.reconciler.Client = fixture.kube

		remote := &rateLimitProxyRemote{
			zonedAccessCloudflare: fixture.remote,
			onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
				failRollbackDelete.Store(true)
				return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
			},
		}
		_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
		if !errors.Is(err, flarecloudflare.ErrRateLimitWait) || !apierrors.IsServiceUnavailable(err) {
			t.Fatalf("err = %v, want joined ErrRateLimitWait and ServiceUnavailable", err)
		}
		cp := fixture.checkpoint(t)
		if cp == nil || !cp.authenticated || cp.ApplicationID != "" || cp.AttemptName == "" {
			t.Fatalf("pending intent was corrupted after failed rollback delete: %#v", cp)
		}
		failRollbackDelete.Store(false)
		remote.onCreate = nil
		observed := fixture.converge(ctx, t)
		fixture.requireBound(t, observed, "")
	})
}

func TestProxyEndpointCreateRejectsTamperedOrChangedCheckpointBeforeReplace(t *testing.T) {
	t.Run("rejects forged or version-changed Secret on second read before CreateAccessApplication", func(t *testing.T) {
		for _, sameRV := range []bool{false, true} {
			name := "version_changed"
			if sameRV {
				name = "same_version_tampered_signature"
			}
			t.Run(name, func(t *testing.T) {
				ctx := context.Background()
				fixture := newProxyFixture(t)
				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneA}
				intent := proxyEndpointCheckpointFromInput("", fixture.accountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, fixture.input)
				intent.AttemptName = proxyEndpointAttemptName(fixture.input.Name, "9999aaaabbbbcccc")
				if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, intent); err != nil {
					t.Fatal(err)
				}

				forged := accessApplicationProxyCheckpoint{
					ApplicationID: "",
					PreviousID:    "victim-app-id",
					AccountID:     fixture.accountID,
					ZoneID:        proxyZoneA,
					Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
					Domain:        "victim.example.test",
				}
				forgedPayload, err := json.Marshal(forged)
				if err != nil {
					t.Fatal(err)
				}

				var secretGets atomic.Int32
				baseKube := fixture.kube.(client.WithWatch)
				fixture.reconciler.Client = interceptor.NewClient(baseKube, interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if err := c.Get(ctx, key, obj, opts...); err != nil {
							return err
						}
						if key.Namespace == fixture.application.Namespace && key.Name == proxyEndpointCheckpointName(fixture.application.UID) {
							if secretGets.Add(1) == 2 {
								if s, ok := obj.(*corev1.Secret); ok {
									if !sameRV {
										s.ResourceVersion = "999"
									}
									s.Data = map[string][]byte{
										accessApplicationProxyIdentityKey:  forgedPayload,
										accessApplicationProxySignatureKey: []byte("forged-signature"),
									}
								}
							}
						}
						return nil
					},
				})

				fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
				newInput := fixture.input
				newInput.Domain = "zone-b.example.test"
				createCalled := false
				remote := &rateLimitProxyRemote{
					zonedAccessCloudflare: fixture.remote,
					onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
						createCalled = true
						return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
					},
				}

				_, err = fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, newInput, "unused")
				if err == nil || !strings.Contains(err.Error(), "ownership conflict") {
					t.Fatalf("expected ownership conflict on tampered Read-2 Secret, got: %v", err)
				}
				if createCalled {
					t.Fatal("CreateAccessApplication must not be called when Read-2 checkpoint verification fails")
				}
				cp := fixture.checkpoint(t)
				if cp == nil || !cp.authenticated || cp.AttemptName != intent.AttemptName || cp.PreviousID == "victim-app-id" {
					t.Fatalf("original Secret altered unexpectedly: %#v", cp)
				}
			})
		}
	})

	t.Run("path A rejects Secret appearing concurrently between Read 1 and Read 2", func(t *testing.T) {
		ctx := context.Background()
		fixture := newProxyFixture(t)

		forged := accessApplicationProxyCheckpoint{
			ApplicationID: "",
			AccountID:     fixture.accountID,
			Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
			Domain:        fixture.input.Domain,
		}
		forgedPayload, err := json.Marshal(forged)
		if err != nil {
			t.Fatal(err)
		}

		var secretGets atomic.Int32
		baseKube := fixture.kube.(client.WithWatch)
		fixture.reconciler.Client = interceptor.NewClient(baseKube, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if key.Namespace == fixture.application.Namespace && key.Name == proxyEndpointCheckpointName(fixture.application.UID) {
					if secretGets.Add(1) == 2 {
						if s, ok := obj.(*corev1.Secret); ok {
							s.Name = key.Name
							s.Namespace = key.Namespace
							s.Type = corev1.SecretTypeOpaque
							s.Data = map[string][]byte{accessApplicationProxyIdentityKey: forgedPayload}
						}
						return nil
					}
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})

		createCalled := false
		remote := &rateLimitProxyRemote{
			zonedAccessCloudflare: fixture.remote,
			onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
				createCalled = true
				return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
			},
		}

		_, err = fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
		if err == nil || !strings.Contains(err.Error(), "ownership conflict") {
			t.Fatalf("expected ownership conflict when Secret appears before create, got: %v", err)
		}
		if createCalled {
			t.Fatal("CreateAccessApplication must not be called when concurrent Secret appeared before create")
		}
	})
}
