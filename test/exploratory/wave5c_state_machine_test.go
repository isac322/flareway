//go:build exploratory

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

package exploratory

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"pgregory.net/rapid"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/controller"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/test/cfstub"
)

const (
	wave5cAccountID     = "b1c2d3e4f5061728394a5b6c7d8e9f0a"
	wave5cFamilyLabel   = "exploratory.flareway.bhyoo.com/family"
	wave5cDriftFamily   = "wave5c-drift"
	wave5cTokenFamily   = "wave5c-rotation"
)

func seedWave5CAccountFixture(t *testing.T, rt *rapid.T, h *explorationHarness, ns, acct, secretName, familyVal string) {
	ctx := context.Background()
	nsObj := new(corev1.Namespace)
	if err := h.client.Get(ctx, types.NamespacedName{Name: ns}, nsObj); apierrors.IsNotFound(err) {
		must(rt, h.client.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   ns,
				Labels: map[string]string{wave5cFamilyLabel: familyVal, "exploratory.flareway.bhyoo.com/tenant": ns},
			},
		}), "create namespace")
	} else {
		must(rt, err, "get namespace")
	}
	must(rt, h.client.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: secretName},
		Data:       map[string][]byte{"token": []byte("expl-token")},
	}), "create credential secret")
	must(rt, h.client.Create(ctx, &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: acct},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: wave5cAccountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: ns, Name: secretName, Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"exploratory.flareway.bhyoo.com/tenant": ns}},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
				AccessPolicyRefs:  v1alpha1.GrantPermissionAllowed,
			}},
		},
	}), "create account")
	must(rt, h.waitStable(ctx, accountExpectation(acct)), "account ready")
}

type driftMachine struct {
	tb       *testing.T
	h        *explorationHarness
	latch    *freshness.Latch
	sweepCh  chan event.GenericEvent
	seq      int
	ns       string
	acct     string
	polName  string
	desiredSession string
	drifted        bool
	holdMode       bool
}

// TestDriftAndFreshnessStateMachine explores out-of-band drift mutations,
// DriftPolicyHold vs DriftPolicyOverwrite convergence, freshness Latch
// invalidation, SessionDuration PUT clearing, and transient 503 recovery.
func TestDriftAndFreshnessStateMachine(t *testing.T) {
	latch := freshness.NewLatch()
	sweepCh := make(chan event.GenericEvent, 32)
	h := newExplorationHarnessWithOptions(t, explorationHarnessOptions{
		driftPolicy:         controller.DriftPolicyOverwrite,
		freshness:           freshness.DefaultPolicy(),
		invalidator:         latch,
		sweepEvents:         sweepCh,
		includeAccessPolicy: true,
	})
	var seq int
	rapid.Check(t, func(rt *rapid.T) {
		seq++
		ctx := context.Background()
		m := &driftMachine{
			tb:      t,
			h:       h,
			latch:   latch,
			sweepCh: sweepCh,
			seq:     seq,
			ns:      fmt.Sprintf("expl-w5c-drift-%d", seq),
			acct:    fmt.Sprintf("w5c-drift-acct-%d", seq),
			polName: fmt.Sprintf("w5c-pol-%d", seq),
		}
		// Purge previous iteration's AccessPolicies & Accounts cleanly before reset.
		var pols v1alpha1.AccessPolicyList
		must(rt, h.client.List(ctx, &pols), "list leftover policies")
		for i := range pols.Items {
			base := pols.Items[i].DeepCopy()
			pols.Items[i].Finalizers = nil
			_ = h.client.Patch(ctx, &pols.Items[i], client.MergeFrom(base))
			_ = h.client.Delete(ctx, &pols.Items[i])
		}
		var accts v1alpha1.CloudflareAccountList
		must(rt, h.client.List(ctx, &accts), "list leftover accounts")
		for i := range accts.Items {
			base := accts.Items[i].DeepCopy()
			accts.Items[i].Finalizers = nil
			_ = h.client.Patch(ctx, &accts.Items[i], client.MergeFrom(base))
			_ = h.client.Delete(ctx, &accts.Items[i])
		}
		_ = h.waitStable(ctx)

		h.resetIteration(t)
		latch.Invalidate("AccessPolicy", types.NamespacedName{Namespace: m.ns, Name: m.polName}, "reset")
		h.options.driftPolicy = controller.DriftPolicyOverwrite
		h.restartManager(t)
		h.stub.State.SetOrganization(wave5cAccountID, cfstub.Organization{ID: "org-d", Name: "Drift Org", AuthDomain: "drift.cloudflareaccess.com"})
		seedWave5CAccountFixture(t, rt, h, m.ns, m.acct, "cf-token", wave5cDriftFamily)

		m.desiredSession = "1h"
		must(rt, h.client.Create(ctx, &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: m.ns, Name: m.polName},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef:      corev1.LocalObjectReference{Name: m.acct},
				Name:            m.polName,
				Decision:        v1alpha1.AccessPolicyDecisionAllow,
				Include:         []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
				SessionDuration: "1h",
			},
		}), "create policy")
		m.waitPolicySettled(rt)
		rt.Repeat(rapid.StateMachineActions(m))
	})
}

func (m *driftMachine) policyExpectation() stabilityExpectation {
	return expectObject(types.NamespacedName{Namespace: m.ns, Name: m.polName}, &v1alpha1.AccessPolicy{}, func(obj client.Object) error {
		pol := obj.(*v1alpha1.AccessPolicy)
		if pol.Status.PolicyID == "" {
			return fmt.Errorf("policy %s has empty PolicyID", pol.Name)
		}
		ready := meta.FindStatusCondition(pol.Status.Conditions, "Ready")
		if ready == nil {
			return fmt.Errorf("policy %s missing Ready condition", pol.Name)
		}
		if m.holdMode && m.drifted {
			if ready.Status != metav1.ConditionFalse || ready.Reason != "DriftHold" {
				return fmt.Errorf("policy %s under Hold with drift: Ready=%s/%s, want False/DriftHold", pol.Name, ready.Status, ready.Reason)
			}
			return nil
		}
		if ready.Status != metav1.ConditionTrue {
			return fmt.Errorf("policy %s Ready=%s/%s (%s), want True", pol.Name, ready.Status, ready.Reason, ready.Message)
		}
		return nil
	})
}

func (m *driftMachine) waitPolicySettled(rt *rapid.T) {
	ctx := context.Background()
	must(rt, m.h.waitStable(ctx, m.policyExpectation()), "policy settled")
	var pol v1alpha1.AccessPolicy
	must(rt, m.h.apiReader.Get(ctx, types.NamespacedName{Namespace: m.ns, Name: m.polName}, &pol), "get settled policy")
	policies := m.h.stub.State.AccessPolicies(wave5cAccountID)
	var found *cfstub.AccessResource
	for i := range policies {
		if policies[i]["id"] == pol.Status.PolicyID {
			found = &policies[i]
			break
		}
	}
	if found == nil {
		rt.Fatalf("remote policy %q (id=%q) missing in cfstub", m.polName, pol.Status.PolicyID)
	}
	if m.holdMode && m.drifted {
		if (*found)["session_duration"] != "12h" {
			rt.Fatalf("DriftHold overwrote out-of-band remote session_duration: got %#v, want 12h", (*found)["session_duration"])
		}
		return
	}
	if m.desiredSession == "" {
		if sd, ok := (*found)["session_duration"]; ok && sd != "" && sd != nil {
			rt.Fatalf("expected cleared session_duration in cfstub, got %#v", sd)
		}
	} else if (*found)["session_duration"] != m.desiredSession {
		rt.Fatalf("remote session_duration = %#v, want %q", (*found)["session_duration"], m.desiredSession)
	}
}

func (m *driftMachine) SetSessionDuration(rt *rapid.T) {
	m.desiredSession = rapid.SampledFrom([]string{"1h", "4h", ""}).Draw(rt, "sessionDuration")
	ctx := context.Background()
	var pol v1alpha1.AccessPolicy
	must(rt, m.h.apiReader.Get(ctx, types.NamespacedName{Namespace: m.ns, Name: m.polName}, &pol), "get policy")
	beforeGen := pol.Generation
	pol.Spec.SessionDuration = m.desiredSession
	must(rt, m.h.client.Update(ctx, &pol), "update policy")
	// Only an actual spec change bumps Generation and releases DriftHold; a
	// no-op update leaves Generation unchanged so existing DriftHold remains held.
	if pol.Generation > beforeGen {
		m.drifted = false
	}
	m.latch.Invalidate("AccessPolicy", client.ObjectKeyFromObject(&pol), "spec-edit")
	m.waitPolicySettled(rt)
}

func (m *driftMachine) ToggleDriftPolicy(rt *rapid.T) {
	m.holdMode = !m.holdMode
	if m.holdMode {
		m.h.options.driftPolicy = controller.DriftPolicyHold
	} else {
		m.h.options.driftPolicy = controller.DriftPolicyOverwrite
	}
	m.h.restartManager(m.tb)
	if !m.holdMode {
		m.drifted = false
	}
	m.waitPolicySettled(rt)
}

func (m *driftMachine) MutateRemoteOutOfBand(rt *rapid.T) {
	if rapid.Bool().Draw(rt, "inject503") {
		m.h.stub.Fault(http.MethodPut, `^/accounts/[^/]+/access/policies/`, cfstub.Fault{Status: http.StatusServiceUnavailable, Times: 1})
	}
	var pol v1alpha1.AccessPolicy
	must(rt, m.h.apiReader.Get(context.Background(), types.NamespacedName{Namespace: m.ns, Name: m.polName}, &pol), "get policy for remote mutation")
	for _, p := range m.h.stub.State.AccessPolicies(wave5cAccountID) {
		if p["id"] == pol.Status.PolicyID {
			mutated := cfstub.AccessResource{}
			for k, v := range p {
				mutated[k] = v
			}
			mutated["session_duration"] = "12h"
			m.h.stub.State.AddAccessPolicy(wave5cAccountID, mutated)
			break
		}
	}
	key := types.NamespacedName{Namespace: m.ns, Name: m.polName}
	m.latch.Invalidate("AccessPolicy", key, "out-of-band-drift")
	if m.holdMode {
		m.drifted = true
	} else {
		m.drifted = false
	}
	m.sweepCh <- event.GenericEvent{Object: &pol}
	m.waitPolicySettled(rt)
}

func (m *driftMachine) Check(*rapid.T) {}

type rotationMachine struct {
	tb        *testing.T
	h         *explorationHarness
	clockMu   sync.Mutex
	clock     time.Time
	seq       int
	ns        string
	acct      string
	tokName   string
	secretRef string
	rotCount  int
	inGrace   bool
}

// TestServiceTokenRotationStateMachine explores ServiceToken manual grace
// rotation, leaked/disabled emergency rotation bypassing grace, and rotate-fault
// recovery preventing unintended double rotation.
func TestServiceTokenRotationStateMachine(t *testing.T) {
	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	var m *rotationMachine
	h := newExplorationHarnessWithOptions(t, explorationHarnessOptions{
		now: func() time.Time {
			if m == nil {
				return now
			}
			m.clockMu.Lock()
			defer m.clockMu.Unlock()
			return m.clock
		},
	})
	var seq int
	rapid.Check(t, func(rt *rapid.T) {
		seq++
		ctx := context.Background()
		m = &rotationMachine{
			tb:        t,
			h:         h,
			clock:     now,
			seq:       seq,
			ns:        fmt.Sprintf("expl-w5c-rot-%d", seq),
			acct:      fmt.Sprintf("w5c-rot-acct-%d", seq),
			tokName:   fmt.Sprintf("w5c-tok-%d", seq),
			secretRef: fmt.Sprintf("w5c-tok-sec-%d", seq),
		}
		var toks v1alpha1.ServiceTokenList
		must(rt, h.client.List(ctx, &toks), "list leftover tokens")
		for i := range toks.Items {
			base := toks.Items[i].DeepCopy()
			toks.Items[i].Finalizers = nil
			_ = h.client.Patch(ctx, &toks.Items[i], client.MergeFrom(base))
			_ = h.client.Delete(ctx, &toks.Items[i])
		}
		var accts v1alpha1.CloudflareAccountList
		must(rt, h.client.List(ctx, &accts), "list leftover accounts")
		for i := range accts.Items {
			base := accts.Items[i].DeepCopy()
			accts.Items[i].Finalizers = nil
			_ = h.client.Patch(ctx, &accts.Items[i], client.MergeFrom(base))
			_ = h.client.Delete(ctx, &accts.Items[i])
		}
		_ = h.waitStable(ctx)

		h.resetIteration(t)
		h.stub.State.SetOrganization(wave5cAccountID, cfstub.Organization{ID: "org-r", Name: "Rot Org", AuthDomain: "rot.cloudflareaccess.com"})
		seedWave5CAccountFixture(t, rt, h, m.ns, m.acct, "cf-token", wave5cTokenFamily)

		must(rt, h.client.Create(ctx, &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Namespace: m.ns, Name: m.tokName},
			Spec: v1alpha1.ServiceTokenSpec{
				AccountRef: corev1.LocalObjectReference{Name: m.acct},
				Name:       m.tokName,
				Enabled:    true,
				Duration:   "8760h",
				SecretRef:  corev1.LocalObjectReference{Name: m.secretRef},
				Rotation:   v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "1h"},
			},
		}), "create service token")
		must(rt, h.waitStable(ctx, m.tokenReadyExpectation()), "initial token ready")
		rt.Repeat(rapid.StateMachineActions(m))
	})
}

func (m *rotationMachine) tokenReadyExpectation() stabilityExpectation {
	return expectObject(types.NamespacedName{Namespace: m.ns, Name: m.tokName}, &v1alpha1.ServiceToken{}, func(obj client.Object) error {
		tok := obj.(*v1alpha1.ServiceToken)
		if tok.Status.TokenID == "" {
			return fmt.Errorf("token %s missing TokenID", tok.Name)
		}
		if !meta.IsStatusConditionTrue(tok.Status.Conditions, "Ready") {
			return fmt.Errorf("token %s Ready is not True: %+v", tok.Name, tok.Status.Conditions)
		}
		return nil
	})
}

func (m *rotationMachine) bumpRequestedAt(rt *rapid.T) {
	ctx := context.Background()
	m.clockMu.Lock()
	m.clock = m.clock.Add(5 * time.Minute)
	ts := metav1.NewTime(m.clock)
	m.clockMu.Unlock()

	var tok v1alpha1.ServiceToken
	must(rt, m.h.apiReader.Get(ctx, types.NamespacedName{Namespace: m.ns, Name: m.tokName}, &tok), "get token")
	tok.Spec.Rotation.RequestedAt = &ts
	must(rt, m.h.client.Update(ctx, &tok), "bump rotation.requestedAt")
}

func (m *rotationMachine) NormalGraceRotate(rt *rapid.T) {
	ctx := context.Background()
	beforeCalls := countPublicCalls(m.h.stub, http.MethodPost, `^/accounts/[^/]+/access/service_tokens/[^/]+/rotate$`)
	if m.inGrace {
		// Advance past 1h grace window to allow normal rotation cleanly.
		m.clockMu.Lock()
		m.clock = m.clock.Add(65 * time.Minute)
		m.clockMu.Unlock()
	}
	m.bumpRequestedAt(rt)
	must(rt, m.h.waitStable(ctx, m.tokenReadyExpectation()), "normal rotate settled")
	afterCalls := countPublicCalls(m.h.stub, http.MethodPost, `^/accounts/[^/]+/access/service_tokens/[^/]+/rotate$`)
	if afterCalls != beforeCalls+1 {
		rt.Fatalf("rotate calls = %d -> %d, want +1", beforeCalls, afterCalls)
	}
	m.rotCount++
	m.inGrace = true

	var tok v1alpha1.ServiceToken
	must(rt, m.h.apiReader.Get(ctx, types.NamespacedName{Namespace: m.ns, Name: m.tokName}, &tok), "get token after rotate")
	creds, ok := m.h.stub.State.ServiceTokenCredentials("accounts/"+wave5cAccountID, tok.Status.TokenID)
	if !ok || creds.PreviousClientSecretExpiresAt == "" {
		rt.Fatalf("expected non-empty PreviousClientSecretExpiresAt after grace rotate, got ok=%v creds=%+v", ok, creds)
	}
}

func (m *rotationMachine) EmergencyRotateWhenDisabled(rt *rapid.T) {
	ctx := context.Background()
	var tok v1alpha1.ServiceToken
	must(rt, m.h.apiReader.Get(ctx, types.NamespacedName{Namespace: m.ns, Name: m.tokName}, &tok), "get token")

	// Disable remote token out-of-band (simulating Cloudflare leak revocation) and rotate even within grace window.
	tokens := m.h.stub.State.AccessServiceTokens("accounts/" + wave5cAccountID)
	var rem cfstub.AccessServiceToken
	for _, item := range tokens {
		if item.ID == tok.Status.TokenID {
			rem = item
			break
		}
	}
	rem.Enabled = false
	m.h.stub.State.AddAccessServiceToken(wave5cAccountID, rem, "leaked-placeholder")

	beforeCalls := countPublicCalls(m.h.stub, http.MethodPost, `^/accounts/[^/]+/access/service_tokens/[^/]+/rotate$`)
	m.bumpRequestedAt(rt)
	must(rt, m.h.waitStable(ctx, m.tokenReadyExpectation()), "emergency rotate settled")
	afterCalls := countPublicCalls(m.h.stub, http.MethodPost, `^/accounts/[^/]+/access/service_tokens/[^/]+/rotate$`)
	if afterCalls != beforeCalls+1 {
		rt.Fatalf("emergency rotate calls = %d -> %d, want +1 immediately bypassing grace", beforeCalls, afterCalls)
	}
	m.rotCount++
	m.inGrace = false

	creds, ok := m.h.stub.State.ServiceTokenCredentials("accounts/"+wave5cAccountID, tok.Status.TokenID)
	if !ok || creds.PreviousClientSecretExpiresAt != "" {
		rt.Fatalf("expected PreviousClientSecretExpiresAt omitted on emergency rotation, got ok=%v creds=%+v", ok, creds)
	}
	var sec corev1.Secret
	must(rt, m.h.apiReader.Get(ctx, types.NamespacedName{Namespace: m.ns, Name: m.secretRef}, &sec), "get secret")
	if _, hasPrev := sec.Data[v1alpha1.ServiceTokenPreviousClientSecretKey]; hasPrev {
		rt.Fatalf("unexpected previous-client-secret retained in Secret on emergency rotation")
	}
}

func (m *rotationMachine) AmbiguousRotateRecovery(rt *rapid.T) {
	ctx := context.Background()
	var tok v1alpha1.ServiceToken
	must(rt, m.h.apiReader.Get(ctx, types.NamespacedName{Namespace: m.ns, Name: m.tokName}, &tok), "get token")

	disabledOutOfBand := rapid.Bool().Draw(rt, "disabledOutOfBand")
	if disabledOutOfBand {
		for _, item := range m.h.stub.State.AccessServiceTokens("accounts/" + wave5cAccountID) {
			if item.ID == tok.Status.TokenID {
				item.Enabled = false
				m.h.stub.State.AddAccessServiceToken(wave5cAccountID, item, "leaked-placeholder")
				break
			}
		}
	}

	if m.inGrace {
		m.clockMu.Lock()
		m.clock = m.clock.Add(65 * time.Minute)
		m.clockMu.Unlock()
	}

	// Inject one ambiguous 503 on RotateServiceToken: controller must halt in RotationRecoveryRequired
	// without re-enabling a disabled remote token before a new RequestedAt confirms recovery.
	m.h.stub.Fault(http.MethodPost, `^/accounts/[^/]+/access/service_tokens/[^/]+/rotate$`, cfstub.Fault{Status: http.StatusServiceUnavailable, Times: 1})
	beforeUpdates := countPublicCalls(m.h.stub, http.MethodPut, `^/accounts/[^/]+/access/service_tokens/[^/]+$`)
	m.bumpRequestedAt(rt)
	must(rt, m.h.waitStable(ctx, expectObject(types.NamespacedName{Namespace: m.ns, Name: m.tokName}, &v1alpha1.ServiceToken{}, func(obj client.Object) error {
		cur := obj.(*v1alpha1.ServiceToken)
		ready := meta.FindStatusCondition(cur.Status.Conditions, "Ready")
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "RotationRecoveryRequired" {
			return fmt.Errorf("token %s Ready=%+v, want False/RotationRecoveryRequired", cur.Name, ready)
		}
		return nil
	})), "rotation recovery required")

	if disabledOutOfBand {
		afterUpdates := countPublicCalls(m.h.stub, http.MethodPut, `^/accounts/[^/]+/access/service_tokens/[^/]+$`)
		if afterUpdates != beforeUpdates {
			rt.Fatalf("emergency rotation recovery called PUT UpdateServiceToken (%d -> %d) while unconfirmed", beforeUpdates, afterUpdates)
		}
		for _, item := range m.h.stub.State.AccessServiceTokens("accounts/" + wave5cAccountID) {
			if item.ID == tok.Status.TokenID && item.Enabled {
				rt.Fatalf("disabled remote token was re-enabled while rotation remained unconfirmed")
			}
		}
	}

	// Bump RequestedAt to explicitly acknowledge and recover cleanly.
	beforeRotates := countPublicCalls(m.h.stub, http.MethodPost, `^/accounts/[^/]+/access/service_tokens/[^/]+/rotate$`)
	m.bumpRequestedAt(rt)
	must(rt, m.h.waitStable(ctx, m.tokenReadyExpectation()), "recovered after explicit requestedAt bump")
	afterRotates := countPublicCalls(m.h.stub, http.MethodPost, `^/accounts/[^/]+/access/service_tokens/[^/]+/rotate$`)
	if afterRotates != beforeRotates+1 {
		rt.Fatalf("recovery rotate calls = %d -> %d, want +1", beforeRotates, afterRotates)
	}
	m.rotCount++
	m.inGrace = !disabledOutOfBand
}

func (m *rotationMachine) Check(*rapid.T) {}
