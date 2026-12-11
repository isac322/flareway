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
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/yaml"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

func loadAdmissionPoliciesFromManifest(t *testing.T, manifestPath string) ([]*admissionregistrationv1.ValidatingAdmissionPolicy, []*admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
	t.Helper()
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read admission policy manifest %s: %v", manifestPath, err)
	}
	decoder := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	var policies []*admissionregistrationv1.ValidatingAdmissionPolicy
	var bindings []*admissionregistrationv1.ValidatingAdmissionPolicyBinding
	for {
		var metaObj struct {
			Kind string `json:"kind"`
		}
		var rawDoc runtime.RawExtension
		err := decoder.Decode(&rawDoc)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode YAML document in %s: %v", manifestPath, err)
		}
		if len(bytes.TrimSpace(rawDoc.Raw)) == 0 {
			continue
		}
		if err := yaml.Unmarshal(rawDoc.Raw, &metaObj); err != nil {
			t.Fatalf("decode kind in %s: %v", manifestPath, err)
		}
		switch metaObj.Kind {
		case "ValidatingAdmissionPolicy":
			var p admissionregistrationv1.ValidatingAdmissionPolicy
			if err := yaml.Unmarshal(rawDoc.Raw, &p); err != nil {
				t.Fatalf("unmarshal ValidatingAdmissionPolicy: %v", err)
			}
			policies = append(policies, &p)
		case "ValidatingAdmissionPolicyBinding":
			var b admissionregistrationv1.ValidatingAdmissionPolicyBinding
			if err := yaml.Unmarshal(rawDoc.Raw, &b); err != nil {
				t.Fatalf("unmarshal ValidatingAdmissionPolicyBinding: %v", err)
			}
			bindings = append(bindings, &b)
		default:
			t.Fatalf("unexpected kind %q in %s", metaObj.Kind, manifestPath)
		}
	}
	return policies, bindings
}

func TestWave4BValidatingAdmissionPolicies(t *testing.T) {
	policiesPath := filepath.Join("..", "..", "config", "admission-policy", "policies.yaml")
	helmTemplatePath := filepath.Join("..", "..", "charts", "flareway", "templates", "admissionpolicies.yaml")
	policies, bindings := loadAdmissionPoliciesFromManifest(t, policiesPath)
	if len(policies) != 3 || len(bindings) != 3 {
		t.Fatalf("got %d policies and %d bindings, want 3 and 3", len(policies), len(bindings))
	}

	helmTemplateRaw, err := os.ReadFile(helmTemplatePath)
	if err != nil {
		t.Fatalf("read helm template %s: %v", helmTemplatePath, err)
	}
	helmTemplate := string(helmTemplateRaw)
	for _, policy := range policies {
		for _, mc := range policy.Spec.MatchConditions {
			if !strings.Contains(helmTemplate, mc.Expression) {
				t.Fatalf("helm template missing matchCondition CEL expression from %s (%s): %s", policiesPath, policy.Name, mc.Expression)
			}
		}
		for _, v := range policy.Spec.Validations {
			if !strings.Contains(helmTemplate, v.Expression) {
				t.Fatalf("helm template missing CEL expression from %s (%s): %s", policiesPath, policy.Name, v.Expression)
			}
		}
	}
	for _, requiredSnippet := range []string{
		"flareway.bhyoo.com/admission-policy: enabled",
		"parameterNotFoundAction: Allow",
		`object.spec.gatewayClassName in %s`,
	} {
		if !strings.Contains(helmTemplate, requiredSnippet) {
			t.Fatalf("helm template %s missing expected Option (a) snippet %q", helmTemplatePath, requiredSnippet)
		}
	}
	gatewayClassTemplatePath := filepath.Join("..", "..", "charts", "flareway", "templates", "gatewayclass.yaml")
	gatewayClassTemplateRaw, err := os.ReadFile(gatewayClassTemplatePath)
	if err != nil {
		t.Fatalf("read gatewayclass template %s: %v", gatewayClassTemplatePath, err)
	}
	gatewayClassTemplate := string(gatewayClassTemplateRaw)
	for _, requiredSnippet := range []string{
		"if not .Values.gatewayClass.config.conformanceMode",
		"flareway.bhyoo.com/admission-policy: enabled",
	} {
		if !strings.Contains(gatewayClassTemplate, requiredSnippet) {
			t.Fatalf("gatewayclass template %s missing expected label snippet %q", gatewayClassTemplatePath, requiredSnippet)
		}
	}

	useExisting := false
	environment := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(managerGatewayAPIDir(), "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
		UseExistingCluster:    &useExisting,
	}
	if dir := managerEnvtestAssets(); dir != "" {
		environment.BinaryAssetsDirectory = dir
	}
	config, err := startManagedEnv(environment)
	if err != nil {
		t.Fatalf("start isolated VAP envtest: %v", err)
	}
	config.QPS = -1
	defer func() {
		if stopErr := stopManagedEnv(environment); stopErr != nil {
			t.Error(stopErr)
		}
	}()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme,
		gatewayv1.Install,
		v1alpha1.AddToScheme,
	} {
		if addErr := add(scheme); addErr != nil {
			t.Fatalf("build scheme: %v", addErr)
		}
	}
	kube, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("new envtest client: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	for _, policy := range policies {
		if err := kube.Create(ctx, policy); err != nil {
			t.Fatalf("create ValidatingAdmissionPolicy %s: %v", policy.Name, err)
		}
	}
	for _, binding := range bindings {
		if err := kube.Create(ctx, binding); err != nil {
			t.Fatalf("create ValidatingAdmissionPolicyBinding %s: %v", binding.Name, err)
		}
	}

	nsNoDisable := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps-strict"}}
	nsAllowDisable := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "apps-allow-disable",
			Labels: map[string]string{"flareway.bhyoo.com/allow-origin-jwt-disable": "true"},
		},
	}
	for _, ns := range []*corev1.Namespace{nsNoDisable, nsAllowDisable} {
		if err := kube.Create(ctx, ns); err != nil {
			t.Fatalf("create namespace %s: %v", ns.Name, err)
		}
	}

	hostname := gatewayv1.Hostname("app.example.com")

	// Opt in Flareway's own GatewayClass explicitly via label + Flareway controllerName.
	flarewayGC := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "flareway",
			Labels: map[string]string{"flareway.bhyoo.com/admission-policy": "enabled"},
		},
		Spec: gatewayv1.GatewayClassSpec{ControllerName: "flareway.bhyoo.com/gateway-controller"},
	}
	if err := kube.Create(ctx, flarewayGC); err != nil {
		t.Fatalf("create Flareway GatewayClass: %v", err)
	}

	// Wait until kube-apiserver starts enforcing all ValidatingAdmissionPolicyBindings.
	deadline := time.Now().Add(15 * time.Second)
	for {
		probe := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "vap-warmup-probe"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Listeners:        []gatewayv1.Listener{{Name: "reserved", Port: 18000, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}},
			},
		}
		err := kube.Create(ctx, probe)
		if apierrors.IsInvalid(err) && strings.Contains(err.Error(), "reserved for Flareway data-plane sidecars") {
			break
		}
		if err == nil {
			_ = kube.Delete(ctx, probe)
		}
		if time.Now().After(deadline) {
			t.Fatalf("ValidatingAdmissionPolicy did not become active in time (last err=%v)", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	t.Run("gateway-guardrails", func(t *testing.T) {
		// While gateway-guardrails is actively enforcing on labeled "flareway",
		// a foreign-controller GatewayClass (even if labeled) and an unlabeled
		// Flareway GatewayClass must both stay completely untouched.
		foreignGC := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "foreign-gc",
				Labels: map[string]string{"flareway.bhyoo.com/admission-policy": "enabled"},
			},
			Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.invalid/other"},
		}
		if err := kube.Create(ctx, foreignGC); err != nil {
			t.Fatalf("create foreign GatewayClass: %v", err)
		}
		foreignGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "foreign-labeled-gw"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "foreign-gc",
				Addresses:        []gatewayv1.GatewaySpecAddress{{Value: "192.0.2.12"}},
				Listeners:        []gatewayv1.Listener{{Name: "tcp", Port: 18000, Protocol: gatewayv1.TCPProtocolType}},
			},
		}
		if err := kube.Create(ctx, foreignGW); err != nil {
			t.Fatalf("expected foreign-controller GatewayClass (even labeled) to bypass active VAP, got: %v", err)
		}
		unlabeledGC := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "flareway-unlabeled"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: "flareway.bhyoo.com/gateway-controller"},
		}
		if err := kube.Create(ctx, unlabeledGC); err != nil {
			t.Fatalf("create unlabeled Flareway GatewayClass: %v", err)
		}
		unlabeledGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "unlabeled-flareway-gw"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway-unlabeled",
				Listeners:        []gatewayv1.Listener{{Name: "tcp", Port: 18000, Protocol: gatewayv1.TCPProtocolType}},
			},
		}
		if err := kube.Create(ctx, unlabeledGW); err != nil {
			t.Fatalf("expected unlabeled GatewayClass to bypass active standalone VAP, got: %v", err)
		}

		validGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "valid-gw", Finalizers: []string{"test.flareway.invalid/keep"}},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				Infrastructure: &gatewayv1.GatewayInfrastructure{
					ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: "edge"},
				},
				Listeners: []gatewayv1.Listener{
					{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname},
					{Name: "priv", Port: 8443, Protocol: gatewayv1.HTTPSProtocolType, Hostname: &hostname},
				},
			},
		}
		if err := kube.Create(ctx, validGW); err != nil {
			t.Fatalf("expected valid Gateway to succeed, got: %v", err)
		}
		// Deleting objects must skip VAP so finalizer removal is never blocked.
		if err := kube.Delete(ctx, validGW); err != nil {
			t.Fatalf("delete validGW: %v", err)
		}
		var deletingGW gatewayv1.Gateway
		_ = kube.Get(ctx, client.ObjectKeyFromObject(validGW), &deletingGW)
		deletingGW.Spec.Addresses = []gatewayv1.GatewaySpecAddress{{Value: "192.0.2.10"}}
		deletingGW.Finalizers = nil
		if err := kube.Update(ctx, &deletingGW); err != nil {
			t.Fatalf("expected deleting Gateway finalizer cleanup to bypass VAP, got: %v", err)
		}

		// Conformance / foreign GatewayClass is untouched by Flareway guardrails.
		conformanceGC := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "conformance"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: "flareway.bhyoo.com/gateway-controller"},
		}
		if err := kube.Create(ctx, conformanceGC); err != nil {
			t.Fatalf("create unlabeled conformance GatewayClass: %v", err)
		}
		conformanceGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "conformance-gw"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "conformance",
				Addresses:        []gatewayv1.GatewaySpecAddress{{Value: "192.0.2.11"}},
				Listeners:        []gatewayv1.Listener{{Name: "bad-port-no-host", Port: 18000, Protocol: gatewayv1.TCPProtocolType}},
			},
		}
		if err := kube.Create(ctx, conformanceGW); err != nil {
			t.Fatalf("expected unlabeled conformance GatewayClass to bypass Flareway VAP, got: %v", err)
		}

		ipType := gatewayv1.IPAddressType
		noneFrom := gatewayv1.NamespacesFromNone
		allFrom := gatewayv1.NamespacesFromAll
		passthroughTLS := gatewayv1.TLSModePassthrough
		for _, tc := range []struct {
			name string
			spec gatewayv1.GatewaySpec
		}{
			{
				name: "reserved port 2000",
				spec: gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "l", Port: 2000, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}}},
			},
			{
				name: "reserved port 8181",
				spec: gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "l", Port: 8181, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}}},
			},
			{
				name: "reserved port 18053",
				spec: gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "l", Port: 18053, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}}},
			},
			{
				name: "reserved port 19000",
				spec: gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "l", Port: 19000, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}}},
			},
			{
				name: "reserved port 19001",
				spec: gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "l", Port: 19001, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}}},
			},
			{
				name: "missing hostname",
				spec: gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "l", Port: 80, Protocol: gatewayv1.HTTPProtocolType}}},
			},
			{
				name: "unsupported protocol TCP",
				spec: gatewayv1.GatewaySpec{GatewayClassName: "flareway", Listeners: []gatewayv1.Listener{{Name: "l", Port: 8443, Protocol: gatewayv1.TCPProtocolType, Hostname: &hostname}}},
			},
			{
				name: "unsupported spec.addresses",
				spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Addresses:        []gatewayv1.GatewaySpecAddress{{Type: &ipType, Value: "192.0.2.1"}},
					Listeners:        []gatewayv1.Listener{{Name: "l", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}},
				},
			},
			{
				name: "unsupported allowedListeners All",
				spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					AllowedListeners: &gatewayv1.AllowedListeners{Namespaces: &gatewayv1.ListenerNamespaces{From: &allFrom}},
					Listeners:        []gatewayv1.Listener{{Name: "l", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}},
				},
			},
			{
				name: "unsupported parametersRef",
				spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Infrastructure:   &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: "", Kind: "ConfigMap", Name: "bad"}},
					Listeners:        []gatewayv1.Listener{{Name: "l", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}},
				},
			},
			{
				name: "HTTP with TLS",
				spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners:        []gatewayv1.Listener{{Name: "l", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname, TLS: &gatewayv1.ListenerTLSConfig{}}},
				},
			},
			{
				name: "HTTPS Passthrough TLS",
				spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners:        []gatewayv1.Listener{{Name: "l", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, Hostname: &hostname, TLS: &gatewayv1.ListenerTLSConfig{Mode: &passthroughTLS}}},
				},
			},
		} {
			badGW := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "bad-" + strings.ReplaceAll(strings.ToLower(tc.name), " ", "-")},
				Spec:       tc.spec,
			}
			badGW.Name = strings.TrimRight(strings.ReplaceAll(badGW.Name, ".", "-"), "-")
			if err := kube.Create(ctx, badGW); !apierrors.IsInvalid(err) {
				t.Fatalf("%s: expected Invalid admission error, got %v", tc.name, err)
			}
		}

		// allowedListeners with From: None is permitted.
		allowedNoneGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "allowed-listeners-none"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "flareway",
				AllowedListeners: &gatewayv1.AllowedListeners{Namespaces: &gatewayv1.ListenerNamespaces{From: &noneFrom}},
				Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}},
			},
		}
		if err := kube.Create(ctx, allowedNoneGW); err != nil {
			t.Fatalf("expected allowedListeners From=None to succeed, got: %v", err)
		}
	})

	t.Run("gateway-guardrails-explicit-allowlist", func(t *testing.T) {
		explicitPolicy := policies[0].DeepCopy()
		explicitPolicy.Name = "flareway-gateway-guardrails-explicit"
		explicitPolicy.ResourceVersion = ""
		explicitPolicy.UID = ""
		explicitPolicy.Spec.ParamKind = nil
		explicitPolicy.Spec.MatchConditions = []admissionregistrationv1.MatchCondition{
			{Name: "skip-deleting-objects", Expression: "!has(object.metadata.deletionTimestamp)"},
			{Name: "flareway-gateway-class", Expression: `object.spec.gatewayClassName in ["explicit-only"]`},
		}
		if err := kube.Create(ctx, explicitPolicy); err != nil {
			t.Fatalf("create explicit allowlist VAP: %v", err)
		}
		defer func() { _ = kube.Delete(ctx, explicitPolicy) }()

		explicitBinding := bindings[0].DeepCopy()
		explicitBinding.Name = "flareway-gateway-guardrails-explicit"
		explicitBinding.ResourceVersion = ""
		explicitBinding.UID = ""
		explicitBinding.Spec.PolicyName = explicitPolicy.Name
		explicitBinding.Spec.ParamRef = nil
		if err := kube.Create(ctx, explicitBinding); err != nil {
			t.Fatalf("create explicit allowlist Binding: %v", err)
		}
		defer func() { _ = kube.Delete(ctx, explicitBinding) }()

		// Remove the selector-based gateway-guardrails binding temporarily so only explicit allowlist governs.
		if err := kube.Delete(ctx, bindings[0].DeepCopy()); err != nil {
			t.Fatalf("delete selector binding: %v", err)
		}
		defer func() {
			restore := bindings[0].DeepCopy()
			restore.ResourceVersion = ""
			restore.UID = ""
			if err := kube.Create(ctx, restore); err != nil {
				t.Errorf("restore selector binding: %v", err)
			}
		}()

		explicitGC := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "explicit-only"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: "flareway.bhyoo.com/gateway-controller"},
		}
		if err := kube.Create(ctx, explicitGC); err != nil {
			t.Fatalf("create explicit-only GatewayClass: %v", err)
		}

		// Wait until explicit allowlist policy is enforced for "explicit-only".
		deadline := time.Now().Add(15 * time.Second)
		for {
			probe := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "explicit-warmup-probe"},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "explicit-only",
					Listeners:        []gatewayv1.Listener{{Name: "reserved", Port: 18000, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}},
				},
			}
			err := kube.Create(ctx, probe)
			if apierrors.IsInvalid(err) && strings.Contains(err.Error(), "reserved for Flareway data-plane sidecars") {
				break
			}
			if err == nil {
				_ = kube.Delete(ctx, probe)
			}
			if time.Now().After(deadline) {
				t.Fatalf("explicit allowlist VAP did not become active in time (last err=%v)", err)
			}
			time.Sleep(50 * time.Millisecond)
		}

		// Labeled Flareway class NOT in explicit allowlist bypasses explicit allowlist policy
		// once selector-binding removal propagates in kube-apiserver.
		deadline = time.Now().Add(10 * time.Second)
		for {
			bypassedGW := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "explicit-bypassed-labeled-gw"},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "flareway",
					Listeners:        []gatewayv1.Listener{{Name: "tcp", Port: 18000, Protocol: gatewayv1.TCPProtocolType}},
				},
			}
			err := kube.Create(ctx, bypassedGW)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("expected class outside explicit gatewayClassNames to bypass explicit allowlist VAP, got: %v", err)
			}
			time.Sleep(50 * time.Millisecond)
		}

		// Valid Gateway on explicit-only class succeeds.
		okExplicitGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "explicit-valid-gw"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "explicit-only",
				Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType, Hostname: &hostname}},
			},
		}
		if err := kube.Create(ctx, okExplicitGW); err != nil {
			t.Fatalf("expected valid Gateway on explicit-only class to succeed, got: %v", err)
		}
	})

	t.Run("access-origin-jwt-guard", func(t *testing.T) {
		mkApp := func(ns, name string, mode v1alpha1.AccessOriginJWTMode, finalizers ...string) *v1alpha1.AccessApplication {
			return &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Finalizers: finalizers},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:  corev1.LocalObjectReference{Name: "acct"},
					Type:        v1alpha1.AccessApplicationTypeSelfHosted,
					SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
					Application: v1alpha1.AccessApplicationSettings{Name: name},
					Policies:    []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol"}}},
					TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
						Group: gatewayv1.Group("gateway.networking.k8s.io"), Kind: "Gateway", Name: "edge",
					}},
					OriginJWT: v1alpha1.AccessOriginJWTSpec{Mode: mode},
				},
			}
		}
		// Wait until origin-jwt-guard is active if needed.
		deadline := time.Now().Add(10 * time.Second)
		for {
			err := kube.Create(ctx, mkApp(nsNoDisable.Name, "jwt-warmup", v1alpha1.AccessOriginJWTModeDisabled))
			if apierrors.IsInvalid(err) && strings.Contains(err.Error(), "allow-origin-jwt-disable") {
				break
			}
			if err == nil {
				_ = kube.Delete(ctx, mkApp(nsNoDisable.Name, "jwt-warmup", v1alpha1.AccessOriginJWTModeDisabled))
			}
			if time.Now().After(deadline) {
				t.Fatalf("access-origin-jwt-guard did not become active in time (last err=%v)", err)
			}
			time.Sleep(50 * time.Millisecond)
		}

		// Allowed when Required in unlabeled namespace.
		if err := kube.Create(ctx, mkApp(nsNoDisable.Name, "jwt-required", v1alpha1.AccessOriginJWTModeRequired)); err != nil {
			t.Fatalf("expected Required AccessApplication in unlabeled ns to succeed, got: %v", err)
		}
		// Allowed when Disabled in labeled namespace, and deleting cleanup after label removal succeeds.
		app := mkApp(nsAllowDisable.Name, "jwt-disabled", v1alpha1.AccessOriginJWTModeDisabled, "test.flareway.invalid/keep")
		if err := kube.Create(ctx, app); err != nil {
			t.Fatalf("expected Disabled AccessApplication in labeled ns to succeed, got: %v", err)
		}
		if err := kube.Delete(ctx, app); err != nil {
			t.Fatalf("delete app: %v", err)
		}
		var nsObj corev1.Namespace
		_ = kube.Get(ctx, types.NamespacedName{Name: nsAllowDisable.Name}, &nsObj)
		nsObj.Labels = nil
		if err := kube.Update(ctx, &nsObj); err != nil {
			t.Fatalf("clear label from nsAllowDisable: %v", err)
		}
		var deletingApp v1alpha1.AccessApplication
		_ = kube.Get(ctx, client.ObjectKeyFromObject(app), &deletingApp)
		deletingApp.Finalizers = nil
		if err := kube.Update(ctx, &deletingApp); err != nil {
			t.Fatalf("expected deleting AccessApplication finalizer removal to bypass VAP even after label removal, got: %v", err)
		}
	})

	t.Run("converged-identity-immutability", func(t *testing.T) {
		// 1. CloudflareAccount: accountId mutable before verified, immutable after verified.
		acct := &v1alpha1.CloudflareAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "vap-acct"},
			Spec: v1alpha1.CloudflareAccountSpec{
				AccountID:   "0123456789abcdef0123456789abcdef",
				Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: nsNoDisable.Name, Name: "tok", Key: "token"}},
			},
		}
		if err := kube.Create(ctx, acct); err != nil {
			t.Fatalf("create CloudflareAccount: %v", err)
		}
		acct.Spec.AccountID = "fedcba9876543210fedcba9876543210"
		if err := kube.Update(ctx, acct); err != nil {
			t.Fatalf("expected pre-verified accountId change to succeed, got: %v", err)
		}
		acct.Status.Verified.AccountID = acct.Spec.AccountID
		if err := kube.Status().Update(ctx, acct); err != nil {
			t.Fatalf("update CloudflareAccount status: %v", err)
		}
		// Wait for immutability VAP to enforce on Update.
		deadline := time.Now().Add(10 * time.Second)
		for {
			tryAcct := acct.DeepCopy()
			tryAcct.Spec.AccountID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			err := kube.Update(ctx, tryAcct)
			if apierrors.IsInvalid(err) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("converged-identity-immutability did not reject CloudflareAccount.spec.accountId change in time (err=%v)", err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		// Status updates remain allowed even with verified accountId.
		if err := kube.Get(ctx, client.ObjectKeyFromObject(acct), acct); err != nil {
			t.Fatal(err)
		}
		acct.Status.Conditions = []metav1.Condition{{
			Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue,
			Reason: "Accepted", Message: "ok", LastTransitionTime: metav1.Now(),
		}}
		if err := kube.Status().Update(ctx, acct); err != nil {
			t.Fatalf("expected /status subresource update to succeed, got: %v", err)
		}

		// 2. CloudflareTunnel: accountRef mutable before tunnelId, immutable after; mode->Direct blocked while gatewayUid set, allowed after cleared.
		tun := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "vap-tun"},
			Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "acct-1"}},
		}
		if err := kube.Create(ctx, tun); err != nil {
			t.Fatalf("create CloudflareTunnel: %v", err)
		}
		tun.Spec.AccountRef.Name = "acct-2"
		if err := kube.Update(ctx, tun); err != nil {
			t.Fatalf("expected pre-tunnelId accountRef update to succeed, got: %v", err)
		}
		tun.Status.TunnelID = "tid-1"
		tun.Status.GatewayUID = "gw-uid-1"
		if err := kube.Status().Update(ctx, tun); err != nil {
			t.Fatalf("update tunnel status: %v", err)
		}
		badAcctTun := tun.DeepCopy()
		badAcctTun.Spec.AccountRef.Name = "acct-3"
		if err := kube.Update(ctx, badAcctTun); !apierrors.IsInvalid(err) {
			t.Fatalf("expected converged CloudflareTunnel.spec.accountRef mutation to be rejected, got: %v", err)
		}
		badDirectTun := tun.DeepCopy()
		badDirectTun.Spec.Configuration = v1alpha1.CloudflareTunnelConfiguration{
			Mode: v1alpha1.CloudflareTunnelConfigurationModeDirect,
			Direct: &v1alpha1.CloudflareTunnelDirectConfiguration{
				Ingress: []v1alpha1.CloudflareTunnelIngressRule{{Service: v1alpha1.CloudflareTunnelIngressService{HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404}}}},
			},
		}
		if err := kube.Update(ctx, badDirectTun); !apierrors.IsInvalid(err) {
			t.Fatalf("expected Gateway->Direct mode change while gatewayUid set to be rejected, got: %v", err)
		}
		// After gatewayUid clears on unbind, Gateway->Direct transition succeeds.
		if err := kube.Get(ctx, client.ObjectKeyFromObject(tun), tun); err != nil {
			t.Fatal(err)
		}
		tun.Status.GatewayUID = ""
		if err := kube.Status().Update(ctx, tun); err != nil {
			t.Fatal(err)
		}
		okDirectTun := tun.DeepCopy()
		okDirectTun.Spec.Configuration = badDirectTun.Spec.Configuration
		if err := kube.Update(ctx, okDirectTun); err != nil {
			t.Fatalf("expected Gateway->Direct mode change after gatewayUid cleared to succeed, got: %v", err)
		}

		// 3. AccessApplication, AccessStandaloneApplication, AccessGroup, ServiceToken: accountRef & zone immutable once remote ID set.
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "vap-app"},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "acct"},
				Zone:        "example.com",
				Type:        v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: "vap-app"},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "pol"}}},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					Group: gatewayv1.Group("gateway.networking.k8s.io"), Kind: "Gateway", Name: "edge",
				}},
			},
		}
		if err := kube.Create(ctx, app); err != nil {
			t.Fatal(err)
		}
		app.Status.ApplicationID = "app-id-1"
		if err := kube.Status().Update(ctx, app); err != nil {
			t.Fatal(err)
		}
		badAppZone := app.DeepCopy()
		badAppZone.Spec.Zone = "other.example.com"
		if err := kube.Update(ctx, badAppZone); !apierrors.IsInvalid(err) {
			t.Fatalf("expected converged AccessApplication.spec.zone mutation to be rejected, got: %v", err)
		}

		sa := &v1alpha1.AccessStandaloneApplication{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "vap-sa"},
			Spec: v1alpha1.AccessStandaloneApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "acct"},
				Zone:        "example.com",
				Type:        v1alpha1.AccessStandaloneApplicationTypeBookmark,
				Bookmark:    &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://bm.example.com"},
				Application: v1alpha1.AccessApplicationSettings{Name: "vap-sa"},
			},
		}
		if err := kube.Create(ctx, sa); err != nil {
			t.Fatal(err)
		}
		sa.Status.ApplicationID = "sa-id-1"
		if err := kube.Status().Update(ctx, sa); err != nil {
			t.Fatal(err)
		}
		badSAAcct := sa.DeepCopy()
		badSAAcct.Spec.AccountRef.Name = "acct-2"
		if err := kube.Update(ctx, badSAAcct); !apierrors.IsInvalid(err) {
			t.Fatalf("expected converged AccessStandaloneApplication.spec.accountRef mutation to be rejected, got: %v", err)
		}

		grp := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "vap-grp"},
			Spec: v1alpha1.AccessGroupSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Zone:       "example.com",
				Name:       "vap-grp",
				Include:    []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
			},
		}
		if err := kube.Create(ctx, grp); err != nil {
			t.Fatal(err)
		}
		grp.Status.GroupID = "grp-id-1"
		if err := kube.Status().Update(ctx, grp); err != nil {
			t.Fatal(err)
		}
		badGrpZone := grp.DeepCopy()
		badGrpZone.Spec.Zone = "other.example.com"
		if err := kube.Update(ctx, badGrpZone); !apierrors.IsInvalid(err) {
			t.Fatalf("expected converged AccessGroup.spec.zone mutation to be rejected, got: %v", err)
		}

		tok := &v1alpha1.ServiceToken{
			ObjectMeta: metav1.ObjectMeta{Namespace: nsNoDisable.Name, Name: "vap-tok"},
			Spec: v1alpha1.ServiceTokenSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
				Zone:       "example.com",
				Name:       "vap-tok",
				SecretRef:  corev1.LocalObjectReference{Name: "vap-tok-sec"},
			},
		}
		if err := kube.Create(ctx, tok); err != nil {
			t.Fatal(err)
		}
		tok.Status.TokenID = "tok-id-1"
		if err := kube.Status().Update(ctx, tok); err != nil {
			t.Fatal(err)
		}
		badTokAcct := tok.DeepCopy()
		badTokAcct.Spec.AccountRef.Name = "acct-2"
		if err := kube.Update(ctx, badTokAcct); !apierrors.IsInvalid(err) {
			t.Fatalf("expected converged ServiceToken.spec.accountRef mutation to be rejected, got: %v", err)
		}
	})
}
