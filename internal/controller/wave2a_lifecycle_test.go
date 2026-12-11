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
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/gatewayapi"
)

func newWave2ATestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, v1alpha1.AddToScheme, gatewayv1.Install} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func TestWave2A_CommittedAccessHandoffAndUpgradeBridge(t *testing.T) {
	t.Parallel()

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "edge", UID: types.UID("gw-uid-1")},
	}
	committedPayload, err := json.Marshal(gatewayapi.CommittedAccessHandoff{
		Generation:     1,
		AccountRefName: "acct",
		TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
				Group: gatewayv1.GroupName,
				Kind:  "Gateway",
				Name:  "edge",
			},
		}},
		PathScope:              &v1alpha1.AccessTargetPath{Value: "/secure"},
		OriginJWT:              v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
		OptionsPreflightBypass: new(false),
	})
	if err != nil {
		t.Fatal(err)
	}

	makeApp := func(uid, name string, appliedGen, gen int64, livePath string, liveMode v1alpha1.AccessOriginJWTMode) v1alpha1.AccessApplication {
		return v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name, UID: types.UID(uid), Generation: gen},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
						Group: gatewayv1.GroupName,
						Kind:  "Gateway",
						Name:  "other-gw",
					},
				}},
				PathScope: &v1alpha1.AccessTargetPath{Value: livePath},
				OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: liveMode},
				Application: v1alpha1.AccessApplicationSettings{
					Name:                   name,
					OptionsPreflightBypass: new(true),
				},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID:     "cf-app-" + name,
				AppliedGeneration: appliedGen,
				AppliedAccountID:  "acct-1",
				Conditions: []metav1.Condition{{
					Type:   "Ready",
					Status: metav1.ConditionTrue,
				}},
			},
		}
	}

	makeAUDSecret := func(app *v1alpha1.AccessApplication, secretName string, extra map[string][]byte) corev1.Secret {
		data := map[string][]byte{
			accessApplicationAUDReadyKey:                             []byte("true"),
			v1alpha1.AccessApplicationAUDSecretKey:                   []byte("aud-tag-" + app.Name),
			v1alpha1.AccessApplicationIDSecretKey:                    []byte("cf-app-" + app.Name),
			v1alpha1.AccessApplicationAccountIDSecretKey:             []byte("acct-1"),
			v1alpha1.AccessApplicationNamespacedNameSecretKey:        []byte(client.ObjectKeyFromObject(app).String()),
			v1alpha1.AccessApplicationUIDSecretKey:                   []byte(app.UID),
			v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey: []byte(client.ObjectKeyFromObject(gw).String()),
			v1alpha1.AccessApplicationGatewayUIDSecretKey:            []byte(gw.UID),
		}
		for k, v := range extra {
			data[k] = v
		}
		return corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "flareway-system",
				Name:      secretName,
				Labels: map[string]string{
					v1alpha1.AccessApplicationAUDSecretLabel:  applicationAUDIdentityLabel(app),
					v1alpha1.AccessApplicationGatewayAUDLabel: gatewayAUDIdentityLabel(gw),
				},
			},
			Data: data,
		}
	}

	t.Run("Decision 4A upgrade bridge passes live spec when AppliedGeneration is 0 and committed key is absent", func(t *testing.T) {
		legacyApp := makeApp("app-legacy-uid", "app-legacy", 0, 1, "/live", v1alpha1.AccessOriginJWTModeRequired)
		legacyApp.Spec.TargetRefs[0].Name = "edge"
		secret := makeAUDSecret(&legacyApp, "aud-legacy", nil)
		auds := verifiedAUDSecrets([]corev1.Secret{secret}, []v1alpha1.AccessApplication{legacyApp}, gw)
		handoff, ok := auds[client.ObjectKeyFromObject(&legacyApp)]
		if !ok || !handoff.Ready || handoff.Committed != nil {
			t.Fatalf("legacy handoff = %#v (ok=%t), want Ready=true Committed=nil", handoff, ok)
		}
		effective := effectiveAccessApplicationsForDataPlane([]v1alpha1.AccessApplication{legacyApp}, auds)
		if effective[0].Spec.TargetRefs[0].Name != "edge" || effective[0].Spec.PathScope == nil || effective[0].Spec.PathScope.Value != "/live" {
			t.Fatalf("upgrade bridge altered live spec unexpectedly: %+v", effective[0].Spec)
		}
	})

	t.Run("Converged CommittedAccessHandoff isolates invalid post-convergence generation edits", func(t *testing.T) {
		editedApp := makeApp("app-conv-uid", "app-conv", 1, 2, "/broken-edit", v1alpha1.AccessOriginJWTModeDisabled)
		editedApp.Spec.AccountRef.Name = "wrong-acct"
		secret := makeAUDSecret(&editedApp, "aud-conv", map[string][]byte{
			v1alpha1.AccessApplicationCommittedHandoffSecretKey: committedPayload,
		})
		auds := verifiedAUDSecrets([]corev1.Secret{secret}, []v1alpha1.AccessApplication{editedApp}, gw)
		effective := effectiveAccessApplicationsForDataPlane([]v1alpha1.AccessApplication{editedApp}, auds)
		got := effective[0]
		if got.Spec.AccountRef.Name != "acct" {
			t.Fatalf("AccountRef.Name = %q, want committed %q", got.Spec.AccountRef.Name, "acct")
		}
		if len(got.Spec.TargetRefs) != 1 || got.Spec.TargetRefs[0].Name != "edge" {
			t.Fatalf("TargetRefs = %+v, want committed edge Gateway", got.Spec.TargetRefs)
		}
		if got.Spec.PathScope == nil || got.Spec.PathScope.Value != "/secure" {
			t.Fatalf("PathScope = %+v, want /secure", got.Spec.PathScope)
		}
		if got.Spec.OriginJWT.Mode != v1alpha1.AccessOriginJWTModeRequired {
			t.Fatalf("OriginJWT = %+v, want Required", got.Spec.OriginJWT)
		}
		if got.Spec.Application.OptionsPreflightBypass == nil || *got.Spec.Application.OptionsPreflightBypass {
			t.Fatalf("OptionsPreflightBypass = %v, want committed false", got.Spec.Application.OptionsPreflightBypass)
		}
	})

	t.Run("Corrupted committed or candidate handoff JSON fails closed with Ready=false", func(t *testing.T) {
		app := makeApp("app-bad-uid", "app-bad", 1, 1, "/secure", v1alpha1.AccessOriginJWTModeRequired)
		secret := makeAUDSecret(&app, "aud-bad", map[string][]byte{
			v1alpha1.AccessApplicationCommittedHandoffSecretKey: []byte("{corrupt"),
		})
		auds := verifiedAUDSecrets([]corev1.Secret{secret}, []v1alpha1.AccessApplication{app}, gw)
		handoff := auds[client.ObjectKeyFromObject(&app)]
		if handoff.Ready {
			t.Fatal("expected corrupted committed handoff payload to fail closed with Ready=false")
		}
		secretCandBad := makeAUDSecret(&app, "aud-cand-bad", map[string][]byte{
			v1alpha1.AccessApplicationCommittedHandoffSecretKey: committedPayload,
			v1alpha1.AccessApplicationCandidateHandoffSecretKey: []byte("{corrupt"),
		})
		auds = verifiedAUDSecrets([]corev1.Secret{secretCandBad}, []v1alpha1.AccessApplication{app}, gw)
		if auds[client.ObjectKeyFromObject(&app)].Ready {
			t.Fatal("expected corrupted candidate handoff payload to fail closed with Ready=false")
		}
	})

	t.Run("Invalid edit while previous valid generation is still unacknowledged falls back to last acknowledged committed handoff", func(t *testing.T) {
		v2Path := "/v2-candidate"
		candidateV2Payload, marshalErr := json.Marshal(gatewayapi.CommittedAccessHandoff{
			Generation:     2,
			AccountRefName: "acct",
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
					Group: gatewayv1.GroupName,
					Kind:  "Gateway",
					Name:  "edge-v2",
				},
			}},
			PathScope:              &v1alpha1.AccessTargetPath{Value: v2Path},
			OriginJWT:              v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
			OptionsPreflightBypass: new(false),
		})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}

		// Valid unacknowledged gen 2: candidate==2 matches app.Generation==2, so Gateway receives gen 2.
		appGen2 := makeApp("app-r1-uid", "app-r1", 1, 2, v2Path, v1alpha1.AccessOriginJWTModeRequired)
		appGen2.Spec.AccountRef.Name = "acct"
		appGen2.Spec.TargetRefs[0].Name = "edge-v2"
		appGen2.Status.Conditions = []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 2}}
		secret := makeAUDSecret(&appGen2, "aud-r1", map[string][]byte{
			v1alpha1.AccessApplicationCommittedHandoffSecretKey: committedPayload,
			v1alpha1.AccessApplicationCandidateHandoffSecretKey: candidateV2Payload,
		})
		auds := verifiedAUDSecrets([]corev1.Secret{secret}, []v1alpha1.AccessApplication{appGen2}, gw)
		eff2 := effectiveAccessApplicationsForDataPlane([]v1alpha1.AccessApplication{appGen2}, auds)
		if eff2[0].Spec.PathScope == nil || eff2[0].Spec.PathScope.Value != v2Path || eff2[0].Spec.TargetRefs[0].Name != "edge-v2" {
			t.Fatalf("expected admitted candidate gen 2 to flow to Gateway, got %+v", eff2[0].Spec)
		}

		// Before gen 2 is acknowledged, invalid gen 3 arrives -> falls back to gen 1 committed, NOT unacknowledged gen 2.
		appGen3 := makeApp("app-r1-uid", "app-r1", 1, 3, "/invalid-gen3", v1alpha1.AccessOriginJWTModeDisabled)
		appGen3.Spec.AccountRef.Name = "wrong-acct"
		appGen3.Status.Conditions = []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse, ObservedGeneration: 3}}
		auds = verifiedAUDSecrets([]corev1.Secret{secret}, []v1alpha1.AccessApplication{appGen3}, gw)
		eff3 := effectiveAccessApplicationsForDataPlane([]v1alpha1.AccessApplication{appGen3}, auds)
		if eff3[0].Generation != 1 || eff3[0].Spec.PathScope == nil || eff3[0].Spec.PathScope.Value != "/secure" || eff3[0].Spec.TargetRefs[0].Name != "edge" {
			t.Fatalf("expected fallback to last acknowledged gen 1 committed handoff (including Generation=1), got gen=%d spec=%+v", eff3[0].Generation, eff3[0].Spec)
		}
	})

	t.Run("forwardingApplied requires AccessApplicationGeneration >= application.Generation before promoting committed handoff", func(t *testing.T) {
		scheme := newWave2ATestScheme(t)
		ctx := context.Background()
		const protectionDomain = "public-access-default-app-r2"
		tunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "tun-r2"},
			Status: v1alpha1.CloudflareTunnelStatus{
				ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 5, Applied: 5},
				Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
					Hostname:                    "app.example.test",
					ProtectionDomain:            protectionDomain,
					AccessApplication:           "default/app-r2",
					Guard:                       v1alpha1.HostnameGuardForwarding,
					AppliedVersion:              5,
					AccessApplicationGeneration: 1,
				}},
			},
		}
		edgeGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "edge", UID: types.UID("gw-uid-1")},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.CloudflareTunnel{}).WithObjects(tunnel, edgeGW).Build()
		r := &AccessApplicationReconciler{
			Client:            kube,
			APIReader:         kube,
			Scheme:            scheme,
			OperatorNamespace: "flareway-system",
		}
		appR2Meta := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app-r2", UID: types.UID("app-r2-uid")},
		}
		secret := makeAUDSecret(appR2Meta, accessAUDSecretName(appR2Meta, client.ObjectKeyFromObject(edgeGW)), map[string][]byte{
			v1alpha1.AccessApplicationCommittedHandoffSecretKey: committedPayload,
		})
		if err := kube.Create(ctx, &secret); err != nil {
			t.Fatal(err)
		}
		// Gen 2 toggles optionsPreflightBypass while preserving the exact ProtectionDomain & tunnel version.
		appGen2 := makeApp("app-r2-uid", "app-r2", 1, 2, "/secure", v1alpha1.AccessOriginJWTModeRequired)
		appGen2.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
				Group: gatewayv1.GroupName,
				Kind:  "Gateway",
				Name:  "edge",
			},
		}}
		comp := gatewayapi.AccessApplicationCompilation{
			DataPlanes: []gatewayapi.AccessDataPlane{{
				Tunnel:           "tun-r2",
				ProtectionDomain: protectionDomain,
			}},
		}

		// Tunnel still reports AccessApplicationGeneration=1 -> forwardingApplied must be false.
		prog, err := r.forwardingApplied(ctx, &appGen2, comp)
		if err != nil {
			t.Fatalf("forwardingApplied err = %v", err)
		}
		if prog {
			t.Fatal("expected forwardingApplied=false while tunnel still acknowledges generation 1")
		}
		if err := r.ensureAUDSecretsForAccount(ctx, &appGen2, flarecloudflare.AccessApplication{ID: "cf-app-r2", AUD: "aud-tag-r2"}, "acct-1", []types.NamespacedName{client.ObjectKeyFromObject(edgeGW)}, false); err != nil {
			t.Fatal(err)
		}
		var storedSecret corev1.Secret
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "flareway-system", Name: accessAUDSecretName(&appGen2, client.ObjectKeyFromObject(edgeGW))}, &storedSecret); err != nil {
			t.Fatal(err)
		}
		var committed, candidate gatewayapi.CommittedAccessHandoff
		if err := json.Unmarshal(storedSecret.Data[v1alpha1.AccessApplicationCommittedHandoffSecretKey], &committed); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(storedSecret.Data[v1alpha1.AccessApplicationCandidateHandoffSecretKey], &candidate); err != nil {
			t.Fatal(err)
		}
		if committed.Generation != 1 || candidate.Generation != 2 {
			t.Fatalf("expected committed gen 1 & candidate gen 2 while unacknowledged, got committed=%d candidate=%d", committed.Generation, candidate.Generation)
		}

		// Once Gateway reconciles gen 2 and tunnel records AccessApplicationGeneration=2, forwardingApplied promotes committed.
		tunnel.Status.Hostnames[0].AccessApplicationGeneration = 2
		if err := kube.Status().Update(ctx, tunnel); err != nil {
			t.Fatal(err)
		}
		prog, err = r.forwardingApplied(ctx, &appGen2, comp)
		if err != nil || !prog {
			t.Fatalf("expected forwardingApplied=true once tunnel reports AccessApplicationGeneration=2, got prog=%t err=%v", prog, err)
		}
		if err := r.ensureAUDSecretsForAccount(ctx, &appGen2, flarecloudflare.AccessApplication{ID: "cf-app-r2", AUD: "aud-tag-r2"}, "acct-1", []types.NamespacedName{client.ObjectKeyFromObject(edgeGW)}, true); err != nil {
			t.Fatal(err)
		}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(&storedSecret), &storedSecret); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(storedSecret.Data[v1alpha1.AccessApplicationCommittedHandoffSecretKey], &committed); err != nil {
			t.Fatal(err)
		}
		if committed.Generation != 2 || committed.OptionsPreflightBypass == nil || !*committed.OptionsPreflightBypass {
			t.Fatalf("expected promoted committed gen 2 with optionsPreflightBypass=true, got %+v", committed)
		}
	})
}

type wave2aBypassTestClient struct {
	AccessApplicationCloudflareClient
	apps map[string]flarecloudflare.AccessApplication
}

func (c *wave2aBypassTestClient) GetAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	app, ok := c.apps[id]
	if !ok {
		return flarecloudflare.AccessApplication{}, cloudflareAPIError(http.StatusNotFound)
	}
	return app, nil
}

func (c *wave2aBypassTestClient) UpdateAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	updated := flarecloudflare.AccessApplication{ID: id, Name: input.Name, Type: input.Type, Domain: input.Domain}
	c.apps[id] = updated
	return updated, nil
}

func TestWave2A_BypassObserve404(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app", Generation: 1},
		Spec: v1alpha1.AccessApplicationSpec{
			ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
			Bypass: v1alpha1.AccessBypassSpec{
				Children: []v1alpha1.AccessBypassChildSpec{{
					Hostname:    "app.example.test",
					Path:        "/healthz",
					ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "missing-child"},
				}},
			},
		},
		Status: v1alpha1.AccessApplicationStatus{
			ObservedGeneration: 1,
			Conditions: []metav1.Condition{{
				Type:               accessApplicationConditionAccepted,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: 1,
			}},
		},
	}

	remote := &wave2aBypassTestClient{apps: map[string]flarecloudflare.AccessApplication{}}
	r := &AccessApplicationReconciler{}
	bypasses := []gatewayapi.AccessBypass{{Hostname: "app.example.test", Path: "/healthz"}}

	_, _, err := r.reconcileBypassApplications(ctx, remote, flarecloudflare.AccessScope{}, app, bypasses, "owner-1", "cluster-1")
	if err == nil {
		t.Fatal("expected 404 error for missing ObserveOnly bypass child")
	}
	if cls := faults.ClassOf(err); cls != faults.ClassBoundDepDeleted {
		t.Fatalf("fault class on current-generation ObserveOnly bypass 404 = %v, want %v (err=%v)", cls, faults.ClassBoundDepDeleted, err)
	}
	if reason := faults.ReasonOf(err, ""); reason != "TargetNotFound" {
		t.Fatalf("fault reason = %q, want TargetNotFound", reason)
	}

	// Bumped generation not yet bound reports ClassInvalid instead of ClassBoundDepDeleted.
	app.Generation = 2
	_, _, err = r.reconcileBypassApplications(ctx, remote, flarecloudflare.AccessScope{}, app, bypasses, "owner-1", "cluster-1")
	if err == nil || faults.ClassOf(err) != faults.ClassInvalid {
		t.Fatalf("fault class on uncommitted generation ObserveOnly bypass 404 = %v, want ClassInvalid (err=%v)", faults.ClassOf(err), err)
	}
}

func TestWave2A_ProxyEndpointAdoptByIdAcrossRename(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := newWave2ATestScheme(t)

	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "pe", UID: types.UID("pe-uid"), Generation: 2},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:    corev1.LocalObjectReference{Name: "acct"},
			Type:          v1alpha1.AccessApplicationTypeProxyEndpoint,
			ProxyEndpoint: &v1alpha1.AccessProxyEndpointApplicationSpec{},
			Adoption: v1alpha1.AdoptionSpec{
				Mode:   v1alpha1.AdoptionModeAdoptByID,
				Expect: v1alpha1.AdoptionExpect{Name: "initial-name"},
			},
			ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "pe-cf-1"},
			Application: v1alpha1.AccessApplicationSettings{Name: "pe"},
		},
		Status: v1alpha1.AccessApplicationStatus{
			ApplicationID: "pe-cf-1",
		},
	}
	r := &AccessApplicationReconciler{
		Client: fakeclient.NewClientBuilder().WithScheme(scheme).Build(),
		Scheme: scheme,
	}
	checkpoint := accessApplicationProxyCheckpoint{
		ApplicationID: "pe-cf-1",
		AccountID:     "acct-1",
		Type:          flarecloudflare.AccessApplicationTypeProxyEndpoint,
		Domain:        "proxy.example.test",
	}
	// Checkpoint proof bypasses Adoption.Expect name mismatch when already adopted (I4A-2).
	if _, err := r.persistProxyEndpointCheckpointState(ctx, app, checkpoint); err != nil {
		t.Fatal(err)
	}
	remote := &wave2aBypassTestClient{
		apps: map[string]flarecloudflare.AccessApplication{
			"pe-cf-1": {
				ID:     "pe-cf-1",
				Name:   "renamed-in-cloudflare",
				Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
				Domain: "proxy.example.test",
			},
		},
	}
	got, err := r.reconcileProxyEndpointApplication(ctx, remote, "acct-1", flarecloudflare.AccessScope{}, app, flarecloudflare.AccessApplicationInput{
		Type:   flarecloudflare.AccessApplicationTypeProxyEndpoint,
		Name:   "pe",
		Domain: "proxy.example.test",
	})
	if err != nil {
		t.Fatalf("reconcileProxyEndpointApplication AdoptById across rename failed: %v", err)
	}
	if got.ID != "pe-cf-1" {
		t.Fatalf("reconcileProxyEndpointApplication returned ID=%q, want pe-cf-1", got.ID)
	}
}

func TestWave2A_ServiceTokenRotateJournalAndGrace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := newWave2ATestScheme(t)

	t.Run("active grace defers rotation until expiry then executes; 0s expires immediately", func(t *testing.T) {
		clock := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
		api := &serviceTokenFakeAPI{now: func() time.Time { return clock }}
		w := newServiceTokenWorld(t, api, clock)
		w.reconciler.Now = func() time.Time { return clock }
		w.reconciler.APIReader = w.kube

		var token v1alpha1.ServiceToken
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		token.Spec.Rotation = v1alpha1.ServiceTokenRotationSpec{
			Mode:          v1alpha1.ServiceTokenRotationManual,
			GraceDuration: "1h",
		}
		token.Generation++
		if err := w.kube.Update(ctx, &token); err != nil {
			t.Fatal(err)
		}
		// Converge initial token creation (finalizer is already pre-attached in newServiceTokenWorld).
		if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
			t.Fatal(err)
		}

		// First manual rotation succeeds and records previousCredentialExpiresAt = clock + 1h.
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		req1 := metav1.NewTime(clock.Add(5 * time.Minute))
		clock = req1.Time
		token.Spec.Rotation.RequestedAt = &req1
		token.Generation++
		if err := w.kube.Update(ctx, &token); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
			t.Fatal(err)
		}
		if api.rotates != 1 {
			t.Fatalf("rotates = %d, want 1", api.rotates)
		}

		// Second rotation within 1h grace window must defer with RotationDeferred.
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		req2 := metav1.NewTime(clock.Add(10 * time.Minute))
		clock = req2.Time
		token.Spec.Rotation.RequestedAt = &req2
		token.Generation++
		if err := w.kube.Update(ctx, &token); err != nil {
			t.Fatal(err)
		}
		rec := events.NewFakeRecorder(8)
		w.reconciler.Recorder = rec
		res, err := w.reconciler.Reconcile(ctx, w.request)
		if err != nil {
			t.Fatalf("defer reconcile err = %v", err)
		}
		if res.RequeueAfter <= 0 {
			t.Fatalf("expected positive RequeueAfter while grace active, got %v", res.RequeueAfter)
		}
		if api.rotates != 1 {
			t.Fatalf("rotates incremented during active grace: %d", api.rotates)
		}
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		ready := meta.FindStatusCondition(token.Status.Conditions, "Ready")
		if ready == nil || ready.Status != metav1.ConditionTrue || ready.Message == "" || ready.Message == "Service token synchronized" {
			t.Fatalf("Ready condition = %+v, want Ready=True deferred message", ready)
		}
		select {
		case ev := <-rec.Events:
			if ev == "" {
				t.Fatal("empty event")
			}
		default:
			t.Fatal("expected RotationDeferred event")
		}

		// Advance clock past grace expiry and set graceDuration=0s -> zero expiry passed.
		clock = req1.Add(2 * time.Hour)
		token.Spec.Rotation.GraceDuration = "0s"
		token.Generation++
		if err := w.kube.Update(ctx, &token); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
			t.Fatalf("post-grace rotate err = %v", err)
		}
		if api.rotates != 2 {
			t.Fatalf("rotates = %d, want 2 after grace expired", api.rotates)
		}
		if got := api.rotateExpiries[len(api.rotateExpiries)-1]; !got.IsZero() {
			t.Fatalf("graceDuration=0s passed previousExpiresAt = %v, want zero Time", got)
		}
	})

	t.Run("rotating journal halts double-rotate on 5xx and recovers on requestedAt bump or committed Secret", func(t *testing.T) {
		clock := time.Date(2026, time.June, 2, 12, 0, 0, 0, time.UTC)
		api := &serviceTokenFakeAPI{now: func() time.Time { return clock }}
		w := newServiceTokenWorld(t, api, clock)
		w.reconciler.Now = func() time.Time { return clock }
		w.reconciler.APIReader = w.kube

		for range 2 {
			if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
				t.Fatal(err)
			}
		}
		var token v1alpha1.ServiceToken
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		req1 := metav1.NewTime(clock.Add(time.Minute))
		clock = req1.Time
		token.Spec.Rotation = v1alpha1.ServiceTokenRotationSpec{
			Mode:          v1alpha1.ServiceTokenRotationManual,
			GraceDuration: "1h",
			RequestedAt:   &req1,
		}
		token.Generation++
		if err := w.kube.Update(ctx, &token); err != nil {
			t.Fatal(err)
		}
		api.rotateErr = errors.New("502 bad gateway")
		if _, err := w.reconciler.Reconcile(ctx, w.request); err == nil {
			t.Fatal("expected remote rotate error")
		}
		// Clear rotateErr; next reconcile MUST see the rotating journal and halt without calling RotateServiceToken.
		api.rotateErr = nil
		if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
			t.Fatalf("rotating journal hold err = %v", err)
		}
		if api.rotates != 0 {
			t.Fatalf("expected 0 committed rotates while blocked on RotationRecoveryRequired, got %d", api.rotates)
		}
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		ready := meta.FindStatusCondition(token.Status.Conditions, "Ready")
		if ready == nil || ready.Reason != "RotationRecoveryRequired" {
			t.Fatalf("Ready = %+v, want RotationRecoveryRequired", ready)
		}

		// Recovery path A: operator bumps requestedAt -> clears hold and executes single rotate.
		req2 := metav1.NewTime(clock.Add(time.Minute))
		clock = req2.Time
		token.Spec.Rotation.RequestedAt = &req2
		token.Generation++
		if err := w.kube.Update(ctx, &token); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
			t.Fatalf("recovery bump rotate err = %v", err)
		}
		if api.rotates != 1 {
			t.Fatalf("rotates after requestedAt bump = %d, want 1", api.rotates)
		}

		// Recovery path B: ambiguous 5xx when target Secret ALREADY has committed rotation-requested-at
		// recovers without a second RotateServiceToken call and reaps the rotating journal.
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		req3 := metav1.NewTime(clock.Add(2 * time.Hour))
		clock = req3.Time
		token.Spec.Rotation.RequestedAt = &req3
		token.Generation++
		if err := w.kube.Update(ctx, &token); err != nil {
			t.Fatal(err)
		}
		api.rotateErr = errors.New("502 ambiguous after Secret commit")
		if _, err := w.reconciler.Reconcile(ctx, w.request); err == nil {
			t.Fatal("expected remote rotate error before Secret commit simulation")
		}
		api.rotateErr = nil
		var credSecret corev1.Secret
		if err := w.kube.Get(ctx, types.NamespacedName{Namespace: token.Namespace, Name: token.Spec.SecretRef.Name}, &credSecret); err != nil {
			t.Fatal(err)
		}
		if credSecret.Annotations == nil {
			credSecret.Annotations = map[string]string{}
		}
		credSecret.Annotations[v1alpha1.ServiceTokenRotationRequestAnnotation] = req3.UTC().Format(time.RFC3339Nano)
		if err := w.kube.Update(ctx, &credSecret); err != nil {
			t.Fatal(err)
		}
		if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
			t.Fatalf("recovery path B reconcile err = %v", err)
		}
		if api.rotates != 1 {
			t.Fatalf("rotates after committed Secret recovery = %d, want 1 (no double rotate)", api.rotates)
		}
		if err := w.kube.Get(ctx, w.request.NamespacedName, &token); err != nil {
			t.Fatal(err)
		}
		ready = meta.FindStatusCondition(token.Status.Conditions, "Ready")
		if ready == nil || ready.Status != metav1.ConditionTrue {
			t.Fatalf("Ready after committed Secret recovery = %+v, want True", ready)
		}
	})

	t.Run("resumeDispatchedServiceToken passes zero time.Time{} expiry", func(t *testing.T) {
		clock := time.Date(2026, time.June, 3, 12, 0, 0, 0, time.UTC)
		api := &serviceTokenFakeAPI{now: func() time.Time { return clock }, commitThenFailCreateAt: 1}
		w := newServiceTokenWorld(t, api, clock)
		w.reconciler.APIReader = w.kube
		if _, err := w.reconciler.Reconcile(ctx, w.request); err == nil {
			t.Fatal("expected lost-response create error on initial create")
		}
		api.commitThenFailCreateAt = 0
		if _, err := w.reconciler.Reconcile(ctx, w.request); err != nil {
			t.Fatalf("resumeDispatchedServiceToken err = %v", err)
		}
		if len(api.rotateExpiries) != 1 || !api.rotateExpiries[0].IsZero() {
			t.Fatalf("create-recovery rotateExpiries = %v, want single zero time.Time{}", api.rotateExpiries)
		}
		_ = scheme
	})
}

func TestWave2A_StandaloneSecuritySCIMAndCustomPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("B2 RefNotPermitted SCIM cross-namespace returns terminal Accepted=False without CloudflareError", func(t *testing.T) {
		scheme := newWave2ATestScheme(t)
		now := time.Date(2026, time.June, 4, 12, 0, 0, 0, time.UTC)
		epoch := metav1.NewTime(now)
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "app-ns", Name: "tok", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "app-ns"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: epoch},
				},
			},
		}
		idp := &v1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app-ns", Name: "idp", Generation: 1},
			Spec:       v1alpha1.IdentityProviderSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
			Status: v1alpha1.IdentityProviderStatus{
				IDPID:      "idp-1",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch}},
			},
		}
		svcTok := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Namespace: "other-ns", Name: "scim-tok", Generation: 1},
			Spec:       v1alpha1.ServiceTokenSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, SecretRef: corev1.LocalObjectReference{Name: "scim-sec"}},
			Status: v1alpha1.ServiceTokenStatus{
				TokenID: "st-1", ClientID: "cid",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch}},
			},
		}
		scimSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "other-ns", Name: "scim-sec"},
			Data: map[string][]byte{
				v1alpha1.ServiceTokenClientIDKey:     []byte("cid"),
				v1alpha1.ServiceTokenClientSecretKey: []byte("sec"),
			},
		}
		app := &v1alpha1.AccessStandaloneApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app-ns", Name: "sa", Generation: 1, Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer}},
			Spec: v1alpha1.AccessStandaloneApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Type:       v1alpha1.AccessStandaloneApplicationTypeBookmark,
				Bookmark:   &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://sa.example.test"},
				Application: v1alpha1.AccessApplicationSettings{
					Name: "sa",
					SCIMConfig: &v1alpha1.AccessApplicationSCIMConfig{
						IDPRef:    v1alpha1.AccessIdentityProviderReference{Name: "idp"},
						RemoteURI: "https://scim.example.test",
						Authentication: &v1alpha1.AccessSCIMAuthentication{
							AccessServiceToken: &v1alpha1.AccessSCIMAccessServiceTokenAuthentication{
								ServiceTokenRef: v1alpha1.NamespacedLocalObjectReference{Namespace: "other-ns", Name: "scim-tok"},
							},
						},
					},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessStandaloneApplication{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "app-ns", Labels: map[string]string{"ns": "app-ns"}}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other-ns", Labels: map[string]string{"ns": "other-ns"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "app-ns", Name: "tok"}, Data: map[string][]byte{"token": []byte("t")}},
				acct, idp, svcTok, scimSec, app,
			).Build()
		r := &AccessStandaloneApplicationReconciler{
			Client:              kube,
			APIReader:           kube,
			Scheme:              scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &zonedStandaloneCloudflare{}, nil },
			Now:                 func() time.Time { return now },
		}
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "app-ns", Name: "sa"}})
		if err != nil {
			t.Fatalf("expected terminal nil error for B2 RefNotPermitted, got %v", err)
		}
		var got v1alpha1.AccessStandaloneApplication
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "app-ns", Name: "sa"}, &got); err != nil {
			t.Fatal(err)
		}
		accepted := meta.FindStatusCondition(got.Status.Conditions, "Accepted")
		if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "RefNotPermitted" {
			t.Fatalf("Accepted = %+v, want False/RefNotPermitted", accepted)
		}
	})

	t.Run("customPageRefs duplicate page type returns Conflict", func(t *testing.T) {
		scheme := newWave2ATestScheme(t)
		epoch := metav1.NewTime(time.Date(2026, time.June, 4, 12, 0, 0, 0, time.UTC))
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec:       v1alpha1.CloudflareAccountSpec{AccountID: "acct-1"},
			Status:     v1alpha1.CloudflareAccountStatus{Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"}},
		}
		p1 := &v1alpha1.AccessCustomPage{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "p1", Generation: 1},
			Spec:       v1alpha1.AccessCustomPageSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, Type: v1alpha1.AccessCustomPageTypeForbidden},
			Status: v1alpha1.AccessCustomPageStatus{
				CustomPageID: "pg-1", AppliedGeneration: 1, AppliedAccountID: "acct-1",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch}},
			},
		}
		p2 := p1.DeepCopy()
		p2.Name = "p2"
		p2.Status.CustomPageID = "pg-2"
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns"}}, acct, p1, p2).Build()
		r := &AccessStandaloneApplicationReconciler{Client: kube, APIReader: kube, Scheme: scheme, Now: func() time.Time { return epoch.Time }}
		_, _, err := r.resolveStandaloneCustomPages(ctx, "ns", acct, []v1alpha1.AccessCustomPageReference{
			{ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "p1"}},
			{ObjectRef: &v1alpha1.NamespacedLocalObjectReference{Name: "p2"}},
		})
		if err == nil || accessValidationReason(err) != "Conflict" {
			t.Fatalf("duplicate customPageRefs type err = %v (reason=%q), want Conflict", err, accessValidationReason(err))
		}
	})

	t.Run("SCIM Secret rotation pushes update when remote matches, but holds when remote drifted under DriftPolicyHold", func(t *testing.T) {
		scheme := newWave2ATestScheme(t)
		now := time.Date(2026, time.June, 4, 12, 0, 0, 0, time.UTC)
		epoch := metav1.NewTime(now)
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "ns", Name: "tok", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "ns"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: epoch},
				},
			},
		}
		idp := &v1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "idp", Generation: 1},
			Spec:       v1alpha1.IdentityProviderSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}},
			Status: v1alpha1.IdentityProviderStatus{
				IDPID:      "idp-1",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch}},
			},
		}
		svcTok := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "scim-tok", Generation: 1},
			Spec:       v1alpha1.ServiceTokenSpec{AccountRef: corev1.LocalObjectReference{Name: "acct"}, SecretRef: corev1.LocalObjectReference{Name: "scim-sec"}},
			Status: v1alpha1.ServiceTokenStatus{
				TokenID: "st-1", ClientID: "cid",
				Conditions: []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, ObservedGeneration: 1, LastTransitionTime: epoch}},
			},
		}
		scimSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "scim-sec"},
			Data: map[string][]byte{
				v1alpha1.ServiceTokenClientIDKey:     []byte("cid"),
				v1alpha1.ServiceTokenClientSecretKey: []byte("sec-v1"),
			},
		}
		app := &v1alpha1.AccessStandaloneApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "sa", Generation: 1, Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer}},
			Spec: v1alpha1.AccessStandaloneApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Type:       v1alpha1.AccessStandaloneApplicationTypeBookmark,
				Bookmark:   &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://sa.example.test"},
				Application: v1alpha1.AccessApplicationSettings{
					Name: "sa",
					SCIMConfig: &v1alpha1.AccessApplicationSCIMConfig{
						IDPRef:    v1alpha1.AccessIdentityProviderReference{Name: "idp"},
						RemoteURI: "https://scim.example.test",
						Authentication: &v1alpha1.AccessSCIMAuthentication{
							AccessServiceToken: &v1alpha1.AccessSCIMAccessServiceTokenAuthentication{
								ServiceTokenRef: v1alpha1.NamespacedLocalObjectReference{Name: "scim-tok"},
							},
						},
					},
				},
			},
		}
		cf := &wave2aStandaloneSCIMFake{}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessStandaloneApplication{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns", Labels: map[string]string{"ns": "ns"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "tok"}, Data: map[string][]byte{"token": []byte("t")}},
				acct, idp, svcTok, scimSec, app,
			).Build()
		r := &AccessStandaloneApplicationReconciler{
			Client:              kube,
			APIReader:           kube,
			Scheme:              scheme,
			DriftPolicy:         DriftPolicyHold,
			Recorder:            events.NewFakeRecorder(8),
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
			Now:                 func() time.Time { return now },
		}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: "sa"}}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("initial converge err = %v", err)
		}
		var converged v1alpha1.AccessStandaloneApplication
		if err := kube.Get(ctx, req.NamespacedName, &converged); err != nil {
			t.Fatal(err)
		}
		if converged.Status.AppliedSCIMCredentialDigest == "" {
			t.Fatal("expected Status.AppliedSCIMCredentialDigest after convergence")
		}

		// Rotate SCIM Secret while remote matches non-secret fields -> Update runs even under DriftPolicyHold.
		scimSec.Data[v1alpha1.ServiceTokenClientSecretKey] = []byte("sec-v2")
		if err := kube.Update(ctx, scimSec); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("SCIM secret rotation err = %v", err)
		}
		if cf.updates != 1 {
			t.Fatalf("expected 1 update on clean SCIM secret rotation, got %d", cf.updates)
		}

		// Rotate SCIM Secret again WHILE remote ALSO drifted out of band -> must hold in DriftHold!
		remoteApp := cf.zones[""][converged.Status.ApplicationID]
		remoteApp.Name = "out-of-band-rename"
		cf.zones[""][converged.Status.ApplicationID] = remoteApp
		scimSec.Data[v1alpha1.ServiceTokenClientSecretKey] = []byte("sec-v3")
		if err := kube.Update(ctx, scimSec); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("SCIM rotation + drift hold err = %v", err)
		}
		if cf.updates != 1 {
			t.Fatalf("DriftPolicyHold overwritten despite out-of-band remote drift during SCIM rotation: updates=%d", cf.updates)
		}
		if err := kube.Get(ctx, req.NamespacedName, &converged); err != nil {
			t.Fatal(err)
		}
		ready := meta.FindStatusCondition(converged.Status.Conditions, "Ready")
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
			t.Fatalf("Ready = %+v, want False/DriftHold", ready)
		}

		// Simulate pre-Wave2A upgraded object (AppliedHash set, AppliedSCIMCredentialDigest absent):
		// clean remote + SCIM Secret rotation still propagates the first rotation and backfills the digest.
		remoteApp.Name = "sa"
		cf.zones[""][converged.Status.ApplicationID] = remoteApp
		converged.Status.AppliedSCIMCredentialDigest = ""
		if err := kube.Status().Update(ctx, &converged); err != nil {
			t.Fatal(err)
		}
		scimSec.Data[v1alpha1.ServiceTokenClientSecretKey] = []byte("sec-v4")
		if err := kube.Update(ctx, scimSec); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("post-upgrade first SCIM rotation err = %v", err)
		}
		if cf.updates != 2 {
			t.Fatalf("expected 2 updates after post-upgrade first SCIM rotation, got %d", cf.updates)
		}
		if err := kube.Get(ctx, req.NamespacedName, &converged); err != nil {
			t.Fatal(err)
		}
		if converged.Status.AppliedSCIMCredentialDigest == "" {
			t.Fatal("expected Status.AppliedSCIMCredentialDigest to be backfilled after post-upgrade rotation")
		}
		prevDigest := converged.Status.AppliedSCIMCredentialDigest

		// Rotate SCIM Secret concurrently with an unrelated non-remote spec edit (deletionPolicy):
		// Generation != AppliedGeneration must still propagate the SCIM credential rotation.
		converged.Spec.DeletionPolicy = v1alpha1.DeletionPolicyDelete
		converged.Generation++
		if err := kube.Update(ctx, &converged); err != nil {
			t.Fatal(err)
		}
		scimSec.Data[v1alpha1.ServiceTokenClientSecretKey] = []byte("sec-v5")
		if err := kube.Update(ctx, scimSec); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("SCIM rotation + unrelated spec edit err = %v", err)
		}
		if cf.updates != 3 {
			t.Fatalf("expected 3 updates when SCIM Secret rotated alongside deletionPolicy edit, got %d", cf.updates)
		}
		if err := kube.Get(ctx, req.NamespacedName, &converged); err != nil {
			t.Fatal(err)
		}
		if got := converged.Status.AppliedSCIMCredentialDigest; got == "" || got == prevDigest {
			t.Fatalf("expected updated Status.AppliedSCIMCredentialDigest after rotation+spec edit, got %q (prev %q)", got, prevDigest)
		}
	})
}

type wave2aStandaloneSCIMFake struct {
	zonedStandaloneCloudflare
	updates int
}

func (f *wave2aStandaloneSCIMFake) UpdateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	f.updates++
	return f.zonedStandaloneCloudflare.UpdateAccessApplication(ctx, scope, id, input)
}

type wave2aCustomPageFakeAPI struct {
	flarecloudflare.AccessAPI
	pages   map[string]flarecloudflare.AccessCustomPage
	updates int
	update  func(id string, input flarecloudflare.AccessCustomPageInput) (flarecloudflare.AccessCustomPage, error)
}

func (f *wave2aCustomPageFakeAPI) GetAccessCustomPage(_ context.Context, id string) (flarecloudflare.AccessCustomPage, error) {
	page, ok := f.pages[id]
	if !ok {
		return flarecloudflare.AccessCustomPage{}, cloudflareAPIError(http.StatusNotFound)
	}
	return page, nil
}

func (f *wave2aCustomPageFakeAPI) UpdateAccessCustomPage(_ context.Context, id string, input flarecloudflare.AccessCustomPageInput) (flarecloudflare.AccessCustomPage, error) {
	f.updates++
	if f.update != nil {
		return f.update(id, input)
	}
	page := flarecloudflare.AccessCustomPage{ID: id, Name: input.Name, Type: input.Type, HTML: input.HTML}
	f.pages[id] = page
	return page, nil
}

func (f *wave2aCustomPageFakeAPI) DeleteAccessCustomPage(_ context.Context, id string) (string, error) {
	delete(f.pages, id)
	return id, nil
}

type wave2aGroupFakeAPI struct {
	flarecloudflare.AccessAPI
	getErr error
}

func (f *wave2aGroupFakeAPI) GetAccessGroup(_ context.Context, _ flarecloudflare.AccessScope, _ string) (flarecloudflare.AccessGroup, error) {
	return flarecloudflare.AccessGroup{}, f.getErr
}

func TestWave2A_LeafCRUDLifecycleMatrix(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("evaluateOutOfBandDrift allows initial and spec-edit generations, holds converged generation", func(t *testing.T) {
		rec := events.NewFakeRecorder(4)
		page := &v1alpha1.AccessCustomPage{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "p"}}
		readyGen1 := []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, ObservedGeneration: 1}}

		// Unconverged (AppliedGeneration == 0): never holds.
		if hold, _, _ := evaluateOutOfBandDrift(DriftPolicyHold, rec, nil, "AccessCustomPage", page, "Act", "remote x", 1, 0, "acct-1", "acct-1", readyGen1, "Ready"); hold {
			t.Fatal("expected AppliedGeneration==0 not to hold")
		}
		// K8s spec edit (Generation 2 != AppliedGeneration 1): proceeds to Update.
		if hold, _, _ := evaluateOutOfBandDrift(DriftPolicyHold, rec, nil, "AccessCustomPage", page, "Act", "remote x", 2, 1, "acct-1", "acct-1", readyGen1, "Ready"); hold {
			t.Fatal("expected Generation!=AppliedGeneration spec edit not to hold")
		}
		// Converged same generation (Generation 1 == AppliedGeneration 1): holds + emits Warning.
		hold, alreadyHeld, msg := evaluateOutOfBandDrift(DriftPolicyHold, rec, nil, "AccessCustomPage", page, "Act", "remote x", 1, 1, "acct-1", "acct-1", readyGen1, "Ready")
		if !hold || alreadyHeld || msg == "" {
			t.Fatalf("got hold=%t already=%t msg=%q, want hold=true already=false", hold, alreadyHeld, msg)
		}
		select {
		case ev := <-rec.Events:
			if ev == "" {
				t.Fatal("empty event recorded")
			}
		default:
			t.Fatal("expected Warning event on DriftHold")
		}
		// Subsequent reconcile while already held stays held idempotently.
		heldCond := []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "DriftHold", ObservedGeneration: 1}}
		hold, alreadyHeld, _ = evaluateOutOfBandDrift(DriftPolicyHold, rec, nil, "AccessCustomPage", page, "Act", "remote x", 1, 1, "acct-1", "acct-1", heldCond, "Ready")
		if !hold || !alreadyHeld {
			t.Fatalf("subsequent DriftHold = (%t, %t), want (true, true)", hold, alreadyHeld)
		}
	})

	t.Run("AdoptById checkpoints status before Update and DriftPolicyHold preserves spec edits vs out-of-band drift", func(t *testing.T) {
		scheme := newWave2ATestScheme(t)
		now := time.Date(2026, time.June, 5, 12, 0, 0, 0, time.UTC)
		epoch := metav1.NewTime(now)
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "ns", Name: "tok", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "ns"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: epoch},
				},
			},
		}
		page := &v1alpha1.AccessCustomPage{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "pg", UID: types.UID("pg-uid"), Generation: 1, Finalizers: []string{v1alpha1.AccessCustomPageFinalizer}},
			Spec: v1alpha1.AccessCustomPageSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "acct"},
				Name:        "pg",
				Type:        v1alpha1.AccessCustomPageTypeForbidden,
				HTML:        "<p>desired</p>",
				Adoption:    v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID},
				ExternalRef: &v1alpha1.AccessCustomPageExternalReference{CustomPageID: "cf-pg-1"},
			},
		}
		failOnce := true
		cf := &wave2aCustomPageFakeAPI{
			pages: map[string]flarecloudflare.AccessCustomPage{
				"cf-pg-1": {ID: "cf-pg-1", Name: "cluster/ns/pg", Type: v1alpha1.AccessCustomPageTypeForbidden, HTML: "<p>old</p>"},
			},
			update: func(id string, input flarecloudflare.AccessCustomPageInput) (flarecloudflare.AccessCustomPage, error) {
				if failOnce {
					failOnce = false
					return flarecloudflare.AccessCustomPage{}, errors.New("500 internal")
				}
				return flarecloudflare.AccessCustomPage{ID: id, Name: input.Name, Type: input.Type, HTML: input.HTML}, nil
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessCustomPage{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns", Labels: map[string]string{"ns": "ns"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "tok"}, Data: map[string][]byte{"token": []byte("t")}},
				acct, page,
			).Build()
		r := &AccessCustomPageReconciler{
			Client:              kube,
			Scheme:              scheme,
			Recorder:            events.NewFakeRecorder(8),
			DriftPolicy:         DriftPolicyHold,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return cf, nil },
			Now:                 func() time.Time { return now },
		}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: "pg"}}

		// Reconcile 1: AdoptById update fails, but CustomPageID/OwnershipVerified/AppliedAccountID must already be checkpointed!
		if _, err := r.Reconcile(ctx, req); err == nil {
			t.Fatal("expected simulated 500 error on AdoptById update")
		}
		var got v1alpha1.AccessCustomPage
		if err := kube.Get(ctx, req.NamespacedName, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.CustomPageID != "cf-pg-1" || !got.Status.OwnershipVerified || got.Status.AppliedAccountID != "acct-1" {
			t.Fatalf("AdoptById failed to checkpoint before update: %+v", got.Status)
		}

		// Reconcile 2: retry converges cleanly at gen 1.
		cf.pages["cf-pg-1"] = flarecloudflare.AccessCustomPage{ID: "cf-pg-1", Name: "cluster/ns/pg", Type: v1alpha1.AccessCustomPageTypeForbidden, HTML: "<p>old</p>"}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("converge reconcile err = %v", err)
		}
		// Out-of-band remote change at same gen 1 -> DriftPolicyHold holds!
		cf.pages["cf-pg-1"] = flarecloudflare.AccessCustomPage{ID: "cf-pg-1", Name: "cluster/ns/pg", Type: v1alpha1.AccessCustomPageTypeForbidden, HTML: "<p>out-of-band</p>"}
		updatesBefore := cf.updates
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("DriftHold reconcile err = %v", err)
		}
		if cf.updates != updatesBefore {
			t.Fatalf("DriftHold overwrote out-of-band drift: updates=%d want %d", cf.updates, updatesBefore)
		}
		if err := kube.Get(ctx, req.NamespacedName, &got); err != nil {
			t.Fatal(err)
		}
		if !metaConditionTrue(got.Status.Conditions, v1alpha1.AccessCustomPageConditionAccepted) {
			t.Fatalf("DriftHold must preserve Accepted=True, got %+v", got.Status.Conditions)
		}
		ready := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.AccessCustomPageConditionReady)
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
			t.Fatalf("Ready = %+v, want False/DriftHold", ready)
		}

		// Bumping Kubernetes spec (Generation=2) clears DriftHold and updates remote!
		got.Spec.HTML = "<p>v2</p>"
		got.Generation = 2
		if err := kube.Update(ctx, &got); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("spec edit reconcile err = %v", err)
		}
		if cf.updates != updatesBefore+1 {
			t.Fatalf("expected Update on Generation=2 spec edit under DriftPolicyHold, updates=%d want %d", cf.updates, updatesBefore+1)
		}
	})

	t.Run("DevicePosture nil ExternalRef non-panic and non-AdoptById rejection", func(t *testing.T) {
		scheme := newWave2ATestScheme(t)
		now := time.Date(2026, time.June, 5, 12, 0, 0, 0, time.UTC)
		epoch := metav1.NewTime(now)
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "ns", Name: "tok", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "ns"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: epoch},
				},
			},
		}
		dpi := &v1alpha1.DevicePostureIntegration{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "dpi", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureIntegrationFinalizer}},
			Spec: v1alpha1.DevicePostureIntegrationSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "acct"},
				Name:             "dpi",
				Type:             v1alpha1.DevicePostureIntegrationTypeKolide,
				Interval:         "1h",
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
			},
		}
		dpr := &v1alpha1.DevicePostureRule{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "dpr", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureRuleFinalizer}},
			Spec: v1alpha1.DevicePostureRuleSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "acct"},
				Name:             "dpr",
				Type:             v1alpha1.DevicePostureRuleTypeWARP,
				Match:            []v1alpha1.DevicePostureMatch{{Platform: v1alpha1.DevicePosturePlatformWindows}},
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.DevicePostureIntegration{}, &v1alpha1.DevicePostureRule{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns", Labels: map[string]string{"ns": "ns"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "tok"}, Data: map[string][]byte{"token": []byte("t")}},
				acct, dpi, dpr,
			).Build()
		rDPI := &DevicePostureIntegrationReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &wave2aGroupFakeAPI{}, nil }, Now: func() time.Time { return now }}
		rDPR := &DevicePostureRuleReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return &wave2aGroupFakeAPI{}, nil }, Now: func() time.Time { return now }}
		if _, err := rDPI.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: "dpi"}}); err != nil {
			t.Fatalf("DPI ObserveOnly nil ExternalRef err = %v", err)
		}
		if _, err := rDPR.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: "dpr"}}); err != nil {
			t.Fatalf("DPR ObserveOnly nil ExternalRef err = %v", err)
		}
	})

	t.Run("checkDeleteAccountMatch blocks deletion on account mismatch", func(t *testing.T) {
		if err := checkDeleteAccountMatch("AccessPolicy", "acct-1", "acct-2"); err == nil {
			t.Fatal("expected checkDeleteAccountMatch to block mismatched accounts")
		}
		if err := checkDeleteAccountMatch("AccessPolicy", "acct-1", "acct-1"); err != nil {
			t.Fatalf("expected matching accounts to pass, got %v", err)
		}
	})

	t.Run("AccessGroup ObserveOnly 404 does not persist nonexistent externalRef groupId", func(t *testing.T) {
		scheme := newWave2ATestScheme(t)
		now := time.Date(2026, time.June, 5, 12, 0, 0, 0, time.UTC)
		epoch := metav1.NewTime(now)
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "acct", Generation: 1},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID: "acct-1",
				Credentials: v1alpha1.CloudflareAccountCredentials{
					APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "ns", Name: "tok", Key: "token"},
				},
				Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"ns": "ns"}},
					PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				}},
			},
			Status: v1alpha1.CloudflareAccountStatus{
				Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: "acct-1"},
				Conditions: []metav1.Condition{
					{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", LastTransitionTime: epoch},
					{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", LastTransitionTime: epoch},
				},
			},
		}
		grp := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "grp", Generation: 1, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "acct"},
				Name:             "grp",
				Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
				ExternalRef:      &v1alpha1.AccessGroupExternalReference{GroupID: "missing-group"},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(&v1alpha1.AccessGroup{}).
			WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns", Labels: map[string]string{"ns": "ns"}}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "tok"}, Data: map[string][]byte{"token": []byte("t")}},
				acct, grp,
			).Build()
		r := &AccessGroupReconciler{
			Client:    kube,
			APIReader: kube,
			Scheme:    scheme,
			NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) {
				return &wave2aGroupFakeAPI{getErr: cloudflareAPIError(http.StatusNotFound)}, nil
			},
			Now: func() time.Time { return now },
		}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: "grp"}})
		if err != nil || res.RequeueAfter != externalRefNotFoundRequeue {
			t.Fatalf("ObserveOnly 404 got res=%+v err=%v, want RequeueAfter=%v nil", res, err, externalRefNotFoundRequeue)
		}
		var got v1alpha1.AccessGroup
		if err := kube.Get(ctx, types.NamespacedName{Namespace: "ns", Name: "grp"}, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status.GroupID != "" {
			t.Fatalf("ObserveOnly 404 persisted nonexistent groupId %q into status", got.Status.GroupID)
		}
	})
}
