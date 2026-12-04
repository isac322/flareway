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
	onCreate func(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool)
	onUpdate func(ctx context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error, bool)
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
				limiter := rate.NewLimiter(rate.Every(time.Minute), 1)
				cf := flarecloudflare.New("token", testProxyAccountID, logr.Discard(),
					flarecloudflare.WithBaseURL(stub.URL), flarecloudflare.WithLimiter(limiter))

				fixture := newProxyFixture(t)
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				defer cancel()

				var reconcileCtx context.Context
				if cancelCtx {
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

	t.Run("path D zone switch on pending intent deletes if PreviousID empty and restores if non-empty", func(t *testing.T) {
		t.Run("PreviousID empty deletes Secret", func(t *testing.T) {
			ctx := context.Background()
			fixture := newProxyFixture(t)
			intent := proxyEndpointCheckpointFromInput("", fixture.accountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, fixture.input)
			intent.AttemptName = proxyEndpointAttemptName(fixture.input.Name, "aaaa1111bbbb2222")
			if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, intent); err != nil {
				t.Fatal(err)
			}

			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
			fixture.input.Domain = "zone-b.example.test"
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
			observed := fixture.converge(ctx, t)
			fixture.requireBound(t, observed, proxyZoneB)
		})

		t.Run("PreviousID non-empty restores bound checkpoint and fails closed without key", func(t *testing.T) {
			for _, keyOutage := range []bool{false, true} {
				sub := "key_present"
				if keyOutage {
					sub = "key_unavailable"
				}
				t.Run(sub, func(t *testing.T) {
					ctx := context.Background()
					fixture := newProxyFixture(t)
					fixture.setStatus(lostProxyEndpointID, proxyZoneA)
					intent := proxyEndpointCheckpointFromInput("", fixture.accountID, flarecloudflare.AccessScope{ZoneID: proxyZoneA}, fixture.input)
					intent.AttemptName = proxyEndpointAttemptName(fixture.input.Name, "cccc3333dddd4444")
					if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, intent); err != nil {
						t.Fatal(err)
					}

					fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
					fixture.input.Domain = "zone-b.example.test"
					remote := &rateLimitProxyRemote{
						zonedAccessCloudflare: fixture.remote,
						onCreate: func(_ context.Context, _ flarecloudflare.AccessScope, _ flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error, bool) {
							if keyOutage {
								fixture.keyUnavailable.Store(true)
							}
							return flarecloudflare.AccessApplicationCreateResult{}, fmt.Errorf("%w: saturated", flarecloudflare.ErrRateLimitWait), true
						},
					}
					_, err := fixture.reconciler.reconcileRemoteApplication(ctx, remote, fixture.accountID, fixture.scope, fixture.application, fixture.input, "unused")
					if !errors.Is(err, flarecloudflare.ErrRateLimitWait) {
						t.Fatalf("err = %v, want ErrRateLimitWait", err)
					}
					if keyOutage {
						if !strings.Contains(err.Error(), "ownership key unavailable") {
							t.Fatalf("expected ownership key unavailable in joined error, got: %v", err)
						}
						fixture.keyUnavailable.Store(false)
						return
					}
					cp := fixture.checkpoint(t)
					if cp == nil || !cp.authenticated || cp.ApplicationID != lostProxyEndpointID || cp.ZoneID != proxyZoneA {
						t.Fatalf("restored checkpoint = %#v, want authenticated %q in %q", cp, lostProxyEndpointID, proxyZoneA)
					}
				})
			}
		})
	})

	t.Run("path E recoverProxyEndpointCreateIntent deletes if PreviousID empty and restores if non-empty", func(t *testing.T) {
		t.Run("PreviousID empty deletes Secret", func(t *testing.T) {
			ctx := context.Background()
			fixture := newProxyFixture(t)
			intent := proxyEndpointCheckpointFromInput("", fixture.accountID, fixture.scope, fixture.input)
			intent.AttemptName = proxyEndpointAttemptName(fixture.input.Name, "1111222233334444")
			if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, intent); err != nil {
				t.Fatal(err)
			}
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
			fixture.input.Domain = "recovered-edited.example.test"
			observed := fixture.converge(ctx, t)
			fixture.requireBound(t, observed, "")
		})

		t.Run("PreviousID non-empty restores bound checkpoint", func(t *testing.T) {
			ctx := context.Background()
			fixture := newProxyFixture(t)
			fixture.scope = flarecloudflare.AccessScope{ZoneID: proxyZoneB}
			fixture.setStatus(lostProxyEndpointID, "")
			intent := proxyEndpointCheckpointFromInput("", fixture.accountID, fixture.scope, fixture.input)
			intent.AttemptName = proxyEndpointAttemptName(fixture.input.Name, "5555666677778888")
			if err := fixture.reconciler.persistProxyEndpointCheckpoint(ctx, fixture.application, intent); err != nil {
				t.Fatal(err)
			}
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
			cp := fixture.checkpoint(t)
			if cp == nil || !cp.authenticated || cp.ApplicationID != lostProxyEndpointID || cp.ZoneID != proxyZoneB {
				t.Fatalf("restored checkpoint = %#v, want authenticated %q in %q", cp, lostProxyEndpointID, proxyZoneB)
			}
		})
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
