/*
Copyright 2026 The Flareway Authors.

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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	jwtauthnv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/dataplane"
	"github.com/isac322/flareway/internal/freshness"
	"github.com/isac322/flareway/internal/gatewayapi"
	"github.com/isac322/flareway/internal/ir"
)

type tunnelStatusWriteCounterClient struct {
	client.Client
	tunnelName string
	writes     atomic.Int64
}

func (c *tunnelStatusWriteCounterClient) Status() client.SubResourceWriter {
	return &tunnelStatusWriteCounterWriter{writer: c.Client.Status(), owner: c}
}

type tunnelStatusWriteCounterWriter struct {
	writer client.SubResourceWriter
	owner  *tunnelStatusWriteCounterClient
}

func (w *tunnelStatusWriteCounterWriter) Create(ctx context.Context, obj client.Object, subResource client.Object, opts ...client.SubResourceCreateOption) error {
	return w.writer.Create(ctx, obj, subResource, opts...)
}

func (w *tunnelStatusWriteCounterWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if tunnel, ok := obj.(*v1alpha1.CloudflareTunnel); ok && tunnel.Name == w.owner.tunnelName {
		w.owner.writes.Add(1)
	}
	return w.writer.Update(ctx, obj, opts...)
}

func (w *tunnelStatusWriteCounterWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	if tunnel, ok := obj.(*v1alpha1.CloudflareTunnel); ok && tunnel.Name == w.owner.tunnelName {
		w.owner.writes.Add(1)
	}
	return w.writer.Patch(ctx, obj, patch, opts...)
}

func (w *tunnelStatusWriteCounterWriter) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	name := ""
	switch typed := obj.(type) {
	case client.Object:
		name = typed.GetName()
	case interface{ GetName() *string }:
		if value := typed.GetName(); value != nil {
			name = *value
		}
	}
	if name == w.owner.tunnelName {
		w.owner.writes.Add(1)
	}
	return w.writer.Apply(ctx, obj, opts...)
}

type handoffIndexedClient struct {
	client.Client
}

func (c handoffIndexedClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	var listOpts client.ListOptions
	for _, opt := range opts {
		opt.ApplyToList(&listOpts)
	}
	if listOpts.FieldSelector == nil {
		return c.Client.List(ctx, list, opts...)
	}
	wanted, hasIndex := listOpts.FieldSelector.RequiresExactMatch(accessApplicationHandoffOwnerIndex)
	if !hasIndex {
		return c.Client.List(ctx, list, opts...)
	}
	filtered := make([]client.ListOption, 0, len(opts))
	for _, opt := range opts {
		if _, ok := opt.(client.MatchingFields); ok {
			continue
		}
		if fs, ok := opt.(fields.Selector); ok && fs == listOpts.FieldSelector {
			continue
		}
		filtered = append(filtered, opt)
	}
	secrets, isSecretList := list.(*corev1.SecretList)
	if !isSecretList {
		return c.Client.List(ctx, list, filtered...)
	}
	if err := c.Client.List(ctx, secrets, filtered...); err != nil {
		return err
	}
	indexFn := accessHandoffOwnerIndexKeys(accessApplicationAUDNamespace)
	kept := secrets.Items[:0]
	for index := range secrets.Items {
		if slices.Contains(indexFn(&secrets.Items[index]), wanted) {
			kept = append(kept, secrets.Items[index])
		}
	}
	secrets.Items = kept
	return nil
}

var _ = ginkgo.Describe("PR-1 Private Access & Reserved Port Validation (envtest)", func() {
	// QA-1B-1: Invalid Private AccessApplications (pathScope / per-rule split /
	// same-host duplicate) must be rejected with Accepted=False/Invalid on the
	// offending AccessApplication without crashing translator.Build or taking
	// down sibling healthy listeners.
	ginkgo.It("QA-1B-1: rejects invalid Private AccessApplication without failing Gateway snapshot build or healthy siblings", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		ns := f.gatewayKey.Namespace
		tunnel := *f.tunnel()
		accountName := tunnel.Spec.AccountRef.Name

		// Allow wildcard *.internal.example and edge-a.example.com in account grants (Public + Private).
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: accountName}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"edge-a.example.com", "*.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		// Update Gateway to have a Private wildcard listener *.internal.example
		// alongside the healthy Public listener on port 80.
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		privWild := gatewayv1.Hostname("*.internal.example")
		gw.Spec.Listeners[1].Hostname = &privWild
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		// Create ready VirtualNetwork and HostnameRoute prerequisites for *.internal.example.
		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "private-vnet", Namespace: ns},
			Spec:       v1alpha1.VirtualNetworkSpec{Name: "private-vnet", AccountRef: corev1.LocalObjectReference{Name: accountName}},
		}
		gomega.Expect(f.direct.Create(f.ctx, vnet)).To(gomega.Succeed())
		vnet.Status.VirtualNetworkID = "vnet-pr1"
		vnet.Status.ObservedGeneration = vnet.Generation
		vnet.Status.Conditions = []metav1.Condition{{
			Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue,
			Reason: "Accepted", ObservedGeneration: vnet.Generation, LastTransitionTime: metav1.Now(),
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, vnet)).To(gomega.Succeed())

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{{
			Name: "private", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: vnet.Name},
		}}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())

		hr := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "hr-wild-internal", Namespace: ns},
			Spec: v1alpha1.HostnameRouteSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Hostname:   "*.internal.example",
				TunnelRef:  v1alpha1.TunnelReference{Name: tunnel.Name},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, hr)).To(gomega.Succeed())
		hr.Status = v1alpha1.HostnameRouteStatus{
			RouteID:            "route-wild-internal",
			Hostname:           "*.internal.example",
			TunnelID:           tunnel.Status.TunnelID,
			ObservedGeneration: hr.Generation,
			Applied: v1alpha1.HostnameRouteAppliedStatus{
				Hostname:           "*.internal.example",
				TunnelID:           tunnel.Status.TunnelID,
				ObservedGeneration: hr.Generation,
			},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue,
				Reason: "Accepted", ObservedGeneration: hr.Generation, LastTransitionTime: metav1.Now(),
			}},
		}
		gomega.Expect(f.direct.Status().Update(f.ctx, hr)).To(gomega.Succeed())

		// Create backend Service + HTTPRoutes for edge-a.example.com, a.internal.example, b.internal.example.
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())
		port := gatewayv1.PortNumber(8080)
		pathType := gatewayv1.PathMatchPathPrefix
		privSection := gatewayv1.SectionName("private")
		pubSection := gatewayv1.SectionName("http")
		routePub := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "pub-route", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &pubSection}}},
				Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		routeA := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-a", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &privSection}}},
				Hostnames:       []gatewayv1.Hostname{"a.internal.example"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        new(gatewayv1.SectionName("admin")),
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		routeSplit := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-split", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &privSection}}},
				Hostnames:       []gatewayv1.Hostname{"split.internal.example"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        new(gatewayv1.SectionName("admin")),
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		routeB := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-b", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &privSection}}},
				Hostnames:       []gatewayv1.Hostname{"b.internal.example"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, routePub)).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, routeA)).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, routeSplit)).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, routeB)).To(gomega.Succeed())

		// Offending AccessApplication: uses pathScope on Private hostname a.internal.example.
		badApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "bad-private-scoped", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "priv-a"},
				}},
				PathScope:   &v1alpha1.AccessTargetPath{Type: gatewayv1.PathMatchPathPrefix, Value: "/admin"},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "bad-scoped", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		// Offending AccessApplication: uses named per-rule sectionName on Private hostname.
		badRuleApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "bad-private-rule", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "priv-split"},
					SectionName:                new(gatewayv1.SectionName("admin")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "bad-rule", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		// Healthy sibling AccessApplication on b.internal.example.
		goodApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "good-private", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "priv-b"},
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "good-private", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		// Duplicate AccessApplication targeting the same Private host b.internal.example.
		dupApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "z-dup-private", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: accountName},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "priv-b"},
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "dup-private", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, badApp)).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, badRuleApp)).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, goodApp)).To(gomega.Succeed())
		gomega.Eventually(func() time.Time { return metav1.Now().Time }).Should(gomega.BeTemporally(">=", goodApp.CreationTimestamp.Time))
		gomega.Expect(f.direct.Create(f.ctx, dupApp)).To(gomega.Succeed())

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		// Reconcile all AccessApplications (first pass adds finalizer, second pass writes status).
		for _, app := range []*v1alpha1.AccessApplication{badApp, badRuleApp, goodApp, dupApp} {
			for range 2 {
				_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				gomega.Expect(err).NotTo(gomega.HaveOccurred())
			}
		}

		for _, offending := range []*v1alpha1.AccessApplication{badApp, badRuleApp, dupApp} {
			var stored v1alpha1.AccessApplication
			gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(offending), &stored)).To(gomega.Succeed())
			cond := meta.FindStatusCondition(stored.Status.Conditions, accessApplicationConditionAccepted)
			gomega.Expect(cond).NotTo(gomega.BeNil(), "missing Accepted condition for %s", offending.Name)
			gomega.Expect(cond.Status).To(gomega.Equal(metav1.ConditionFalse), "expected Accepted=False for %s", offending.Name)
			gomega.Expect(cond.Reason).To(gomega.Equal("Invalid"), "expected Reason=Invalid for %s", offending.Name)
		}

		var storedGood v1alpha1.AccessApplication
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(goodApp), &storedGood)).To(gomega.Succeed())
		goodCond := meta.FindStatusCondition(storedGood.Status.Conditions, accessApplicationConditionAccepted)
		gomega.Expect(goodCond).NotTo(gomega.BeNil())
		gomega.Expect(goodCond.Status).To(gomega.Equal(metav1.ConditionTrue))
		gomega.Expect(storedGood.Status.ApplicationID).NotTo(gomega.BeEmpty(), "goodApp failed remote provision / AUD handoff: conditions=%#v", storedGood.Status.Conditions)

		// Reconcile GatewayReconciler through the block-first transition:
		// first converge records Blocked + AccessBinding on tunnel status;
		// second converge transitions good-private to Forwarding in xDS.
		f.converge()
		f.converge()
		gomega.Expect(f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionTrue))
		privDegraded := f.condition(v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded)
		gomega.Expect(privDegraded.Reason).To(gomega.Equal("Loopback"), "private listener prerequisite block: %#v", privDegraded)

		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		pubListener := listenerStatusByName(gw.Status.Listeners, "http")
		gomega.Expect(pubListener).NotTo(gomega.BeNil())
		gomega.Expect(meta.FindStatusCondition(pubListener.Conditions, string(gatewayv1.ListenerConditionAccepted)).Status).To(gomega.Equal(metav1.ConditionTrue))

		privListener := listenerStatusByName(gw.Status.Listeners, "private")
		gomega.Expect(privListener).NotTo(gomega.BeNil())
		gomega.Expect(meta.FindStatusCondition(privListener.Conditions, string(gatewayv1.ListenerConditionAccepted)).Status).To(gomega.Equal(metav1.ConditionTrue))

		// Verify xDS snapshot was built and both healthy sibling routes actually
		// forward (not 403), with b.internal.example requiring Access JWT.
		f.snapshots.publisher.mu.RLock()
		snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snap).NotTo(gomega.BeNil())
		forwardingHosts := map[string]bool{}
		jwtProtectedHosts := map[string]bool{}
		for _, res := range snap.GetResources(resourcev3.RouteType) {
			rc := res.(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				hasForward := len(vh.GetRoutes()) > 0 && vh.GetRoutes()[0].GetRoute() != nil
				var hasJWTRequirement bool
				if filterCfg := vh.GetTypedPerFilterConfig()["envoy.filters.http.jwt_authn"]; filterCfg != nil {
					var perRoute jwtauthnv3.PerRouteConfig
					if err := filterCfg.UnmarshalTo(&perRoute); err == nil && perRoute.GetRequirementName() != "" {
						hasJWTRequirement = true
					}
				}
				for _, dom := range vh.GetDomains() {
					if hasForward {
						forwardingHosts[dom] = true
					}
					if hasJWTRequirement {
						jwtProtectedHosts[dom] = true
					}
				}
			}
		}
		gomega.Expect(forwardingHosts["edge-a.example.com"]).To(gomega.BeTrue(), "healthy Public sibling route missing forwarding action in xDS RouteConfiguration: %#v", forwardingHosts)
		gomega.Expect(forwardingHosts["b.internal.example"]).To(gomega.BeTrue(), "healthy Private sibling route missing forwarding action (must not be 403) in xDS RouteConfiguration: %#v", forwardingHosts)
		gomega.Expect(jwtProtectedHosts["b.internal.example"]).To(gomega.BeTrue(), "healthy Private sibling route missing JWT requirement in xDS RouteConfiguration: %#v", jwtProtectedHosts)
	})

	// QA-1G-1: Reserved dataplane pod ports (53, 2000, 18000, 19000, 19001)
	// on Private listeners must be rejected with Accepted=False/PortUnavailable
	// during Gateway validation so they never enter xDS snapshots or cause
	// Envoy LDS EADDRINUSE NACKs affecting sibling healthy listeners.
	ginkgo.It("QA-1G-1: rejects reserved dataplane pod ports on Private listeners while sibling listeners stay healthy", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"edge-a.example.com", "bad.internal.example", "good.internal.example"}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "bad-reserved", Exposure: v1alpha1.ExposurePrivate},
			{Name: "good-private", Exposure: v1alpha1.ExposurePrivate},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		badHost := gatewayv1.Hostname("bad.internal.example")
		goodHost := gatewayv1.Hostname("good.internal.example")
		gw.Spec.Listeners = []gatewayv1.Listener{
			gw.Spec.Listeners[0], // healthy Public HTTP listener on port 80
			{
				Name: "bad-reserved", Hostname: &badHost, Port: 19000, Protocol: gatewayv1.HTTPSProtocolType,
				TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "listener-cert"}}},
			},
			{
				Name: "good-private", Hostname: &goodHost, Port: 8443, Protocol: gatewayv1.HTTPSProtocolType,
				TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "listener-cert"}}},
			},
		}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		f.converge()

		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		badListener := listenerStatusByName(gw.Status.Listeners, "bad-reserved")
		gomega.Expect(badListener).NotTo(gomega.BeNil())
		badAcc := meta.FindStatusCondition(badListener.Conditions, string(gatewayv1.ListenerConditionAccepted))
		gomega.Expect(badAcc).NotTo(gomega.BeNil())
		gomega.Expect(badAcc.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(badAcc.Reason).To(gomega.Equal(string(gatewayv1.ListenerReasonPortUnavailable)))

		goodPub := listenerStatusByName(gw.Status.Listeners, "http")
		gomega.Expect(meta.FindStatusCondition(goodPub.Conditions, string(gatewayv1.ListenerConditionAccepted)).Status).To(gomega.Equal(metav1.ConditionTrue))
		goodPriv := listenerStatusByName(gw.Status.Listeners, "good-private")
		gomega.Expect(meta.FindStatusCondition(goodPriv.Conditions, string(gatewayv1.ListenerConditionAccepted)).Status).To(gomega.Equal(metav1.ConditionTrue))

		// Published xDS snapshot must contain good-private (8443) and http, and MUST NOT
		// bind reserved Envoy Admin port 19000.
		f.snapshots.publisher.mu.RLock()
		snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snap).NotTo(gomega.BeNil())
		var has8443 bool
		for _, res := range snap.GetResources(resourcev3.ListenerType) {
			l := res.(*listenerv3.Listener)
			port := l.GetAddress().GetSocketAddress().GetPortValue()
			gomega.Expect(port).NotTo(gomega.Equal(uint32(19000)), "reserved port 19000 leaked into xDS Listener resources")
			if port == 8443 {
				has8443 = true
			}
		}
		gomega.Expect(has8443).To(gomega.BeTrue(), "healthy sibling private listener 8443 missing from xDS snapshot")
	})

	ginkgo.It("QA-1G-1 (all reserved ports): rejects 53, 2000, 18000, 19000, 19001 in real envtest", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*"}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		reserved := []struct {
			name string
			port gatewayv1.PortNumber
		}{
			{"p53", 53},
			{"p2000", 2000},
			{"p18000", 18000},
			{"p19000", 19000},
			{"p19001", 19001},
		}
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		listeners := []gatewayv1.Listener{gw.Spec.Listeners[0]}
		tunnel.Spec.Listeners = nil
		for _, r := range reserved {
			tunnel.Spec.Listeners = append(tunnel.Spec.Listeners, v1alpha1.CloudflareTunnelListener{
				Name: gatewayv1.SectionName(r.name), Exposure: v1alpha1.ExposurePrivate,
			})
			h := gatewayv1.Hostname(r.name + ".internal.example")
			listeners = append(listeners, gatewayv1.Listener{
				Name: gatewayv1.SectionName(r.name), Hostname: &h, Port: r.port, Protocol: gatewayv1.HTTPSProtocolType,
				TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "listener-cert"}}},
			})
		}
		// Include boundary non-reserved port 18080 (Public allocator start port).
		tunnel.Spec.Listeners = append(tunnel.Spec.Listeners, v1alpha1.CloudflareTunnelListener{
			Name: "p18080", Exposure: v1alpha1.ExposurePrivate,
		})
		h18080 := gatewayv1.Hostname("p18080.internal.example")
		listeners = append(listeners, gatewayv1.Listener{
			Name: "p18080", Hostname: &h18080, Port: 18080, Protocol: gatewayv1.HTTPSProtocolType,
			TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "listener-cert"}}},
		})
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())
		gw.Spec.Listeners = listeners
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		f.converge()

		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		for _, r := range reserved {
			ls := listenerStatusByName(gw.Status.Listeners, gatewayv1.SectionName(r.name))
			gomega.Expect(ls).NotTo(gomega.BeNil())
			acc := meta.FindStatusCondition(ls.Conditions, string(gatewayv1.ListenerConditionAccepted))
			gomega.Expect(acc).NotTo(gomega.BeNil())
			gomega.Expect(acc.Status).To(gomega.Equal(metav1.ConditionFalse), "port %d should be rejected", r.port)
			gomega.Expect(acc.Reason).To(gomega.Equal(string(gatewayv1.ListenerReasonPortUnavailable)), "port %d reason", r.port)
		}
		goodLS := listenerStatusByName(gw.Status.Listeners, "http")
		gomega.Expect(meta.FindStatusCondition(goodLS.Conditions, string(gatewayv1.ListenerConditionAccepted)).Status).To(gomega.Equal(metav1.ConditionTrue))
		p18080LS := listenerStatusByName(gw.Status.Listeners, "p18080")
		gomega.Expect(meta.FindStatusCondition(p18080LS.Conditions, string(gatewayv1.ListenerConditionAccepted)).Status).To(gomega.Equal(metav1.ConditionTrue))
		f.snapshots.publisher.mu.RLock()
		snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snap).NotTo(gomega.BeNil())
		var saw18080 bool
		for _, res := range snap.GetResources(resourcev3.ListenerType) {
			port := res.(*listenerv3.Listener).GetAddress().GetSocketAddress().GetPortValue()
			if port == 18080 {
				saw18080 = true
			}
			for _, r := range reserved {
				gomega.Expect(port).NotTo(gomega.Equal(uint32(r.port)))
			}
		}
		gomega.Expect(saw18080).To(gomega.BeTrue(), "boundary non-reserved Private port 18080 missing from xDS snapshot")
	})

	// QA-1G-1 (retained state) & QA-1-REG-2 (Private tombstone + sibling forwarding):
	// When an existing Private AccessApplication has retained tombstone state on
	// a now-reserved port (19000), GatewayReconciler rejects the Private listener
	// (Accepted=False/PortUnavailable), preserves the Blocked revocation proof in
	// tunnel.Status.Hostnames, and still publishes a valid xDS snapshot serving
	// the healthy sibling listener without binding 19000 or crashing on port 0.
	ginkgo.It("QA-1G-1 (retained tombstone): isolates reserved-port Private tombstone without blocking sibling xDS publication", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"edge-a.example.com", "revoked-reserved.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "private", Exposure: v1alpha1.ExposurePrivate},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		revokedHost := gatewayv1.Hostname("revoked-reserved.internal.example")
		gw.Spec.Listeners[1].Hostname = &revokedHost
		gw.Spec.Listeners[1].Port = 19000
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())
		svcPort := gatewayv1.PortNumber(8080)
		pathType := gatewayv1.PathMatchPathPrefix
		pubSection := gatewayv1.SectionName("http")
		pubRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "pub-sibling", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &pubSection}}},
				Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, pubRoute)).To(gomega.Succeed())

		// Settle the baseline remote version with the healthy Public sibling and
		// rejected reserved-port Private listener before introducing the latched
		// Private revocation tombstone, so the remote config version stays unchanged.
		f.converge()
		baselineVersion := f.tunnel().Status.ConfigVersion.Applied
		gomega.Expect(baselineVersion).To(gomega.BeNumerically(">", 0))

		// Retained deleting Private AccessApplication holding port 19000 tombstone
		// state and an existing revocation latch at the settled baseline version.
		latchPayload, err := json.Marshal(gatewayapi.AccessRevocationLatch{
			Claims: []gatewayapi.AccessRevocationClaim{{
				Tunnel:           tunnel.Name,
				ProtectionDomain: "private-access-default-app-a",
				Hostname:         "revoked-reserved.internal.example",
				BaselineVersion:  baselineVersion,
			}},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "app-a",
				Namespace:   ns,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{gatewayapi.AccessRevocationAnnotation: string(latchPayload)},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("private")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "app-a", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "private",
			ProtectionDomain: "private-access-default-app-a",
			EnvoyPort:        19000,
		}}
		app.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPrivate,
			Hostname: "revoked-reserved.internal.example",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, app)).To(gomega.Succeed())

		f.converge()

		// Remote version must remain unchanged at baselineVersion because Private
		// tombstones are excluded from remote cloudflared ingress.
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(baselineVersion))

		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		privLS := listenerStatusByName(gw.Status.Listeners, "private")
		gomega.Expect(privLS).NotTo(gomega.BeNil())
		privAcc := meta.FindStatusCondition(privLS.Conditions, string(gatewayv1.ListenerConditionAccepted))
		gomega.Expect(privAcc).NotTo(gomega.BeNil())
		gomega.Expect(privAcc.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(privAcc.Reason).To(gomega.Equal(string(gatewayv1.ListenerReasonPortUnavailable)))

		httpLS := listenerStatusByName(gw.Status.Listeners, "http")
		gomega.Expect(meta.FindStatusCondition(httpLS.Conditions, string(gatewayv1.ListenerConditionAccepted)).Status).To(gomega.Equal(metav1.ConditionTrue))

		// Snapshot MUST be published for healthy siblings without binding 19000 or 0.
		f.snapshots.publisher.mu.RLock()
		snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snap).NotTo(gomega.BeNil())
		for _, res := range snap.GetResources(resourcev3.ListenerType) {
			port := res.(*listenerv3.Listener).GetAddress().GetSocketAddress().GetPortValue()
			gomega.Expect(port).NotTo(gomega.Equal(uint32(0)))
			gomega.Expect(port).NotTo(gomega.Equal(uint32(19000)))
		}
		var sawSibling bool
		for _, res := range snap.GetResources(resourcev3.RouteType) {
			rc := res.(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				if slices.Contains(vh.GetDomains(), "edge-a.example.com") && len(vh.GetRoutes()) > 0 && vh.GetRoutes()[0].GetRoute() != nil {
					sawSibling = true
				}
			}
		}
		gomega.Expect(sawSibling).To(gomega.BeTrue(), "healthy sibling edge-a.example.com missing forwarding route from xDS snapshot")

		// Revocation proof for old Private hostname remains recorded as Blocked.
		var sawBlockedProof bool
		for _, h := range tunnel.Status.Hostnames {
			if h.Hostname == "revoked-reserved.internal.example" && h.Guard == v1alpha1.HostnameGuardBlocked {
				sawBlockedProof = true
			}
		}
		gomega.Expect(sawBlockedProof).To(gomega.BeTrue(), "expected Blocked revocation status for revoked-reserved.internal.example in %#v", tunnel.Status.Hostnames)

		// AccessApplicationReconciler MUST acknowledge the Blocked status at the
		// unchanged baselineVersion (requiring Private listener status identity)
		// and finish removing its finalizer.
		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		_, err = accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var deletedCheck v1alpha1.AccessApplication
		err = f.direct.Get(f.ctx, client.ObjectKeyFromObject(app), &deletedCheck)
		gomega.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "deleting Private reserved-port AccessApplication stalled instead of acknowledging Blocked at unchanged version %d; err=%v conditions=%#v", baselineVersion, err, deletedCheck.Status.Conditions)
	})

	// QA-1-REG-2: A retained Private revocation tombstone blocks its old Private
	// host on Envoy while allowing an independent Private sibling listener to
	// build and keep forwarding cleanly in xDS.
	ginkgo.It("QA-1-REG-2: Private revocation tombstone keeps independent Private sibling forwarding", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"edge-a.example.com", "revoked.internal.example", "live.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"live.internal.example"}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "private-vnet", Namespace: ns},
			Spec:       v1alpha1.VirtualNetworkSpec{Name: "private-vnet", AccountRef: corev1.LocalObjectReference{Name: acct.Name}},
		}
		gomega.Expect(f.direct.Create(f.ctx, vnet)).To(gomega.Succeed())
		vnet.Status.VirtualNetworkID = "vnet-reg2"
		vnet.Status.ObservedGeneration = vnet.Generation
		vnet.Status.Conditions = []metav1.Condition{{
			Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue,
			Reason: "Accepted", ObservedGeneration: vnet.Generation, LastTransitionTime: metav1.Now(),
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, vnet)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "revoked-priv", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: vnet.Name}},
			{Name: "live-priv", Exposure: v1alpha1.ExposurePrivate, VirtualNetworkRef: &corev1.LocalObjectReference{Name: vnet.Name}},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		revokedHost := gatewayv1.Hostname("revoked.internal.example")
		liveHost := gatewayv1.Hostname("live.internal.example")
		gw.Spec.Listeners = []gatewayv1.Listener{
			gw.Spec.Listeners[0],
			{
				Name: "revoked-priv", Hostname: &revokedHost, Port: 8443, Protocol: gatewayv1.HTTPSProtocolType,
				TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "listener-cert"}}},
			},
			{
				Name: "live-priv", Hostname: &liveHost, Port: 9443, Protocol: gatewayv1.HTTPSProtocolType,
				TLS: &gatewayv1.ListenerTLSConfig{CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "listener-cert"}}},
			},
		}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())
		svcPort := gatewayv1.PortNumber(8080)
		pathType := gatewayv1.PathMatchPathPrefix
		liveSection := gatewayv1.SectionName("live-priv")
		liveRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "live-route", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &liveSection}}},
				Hostnames:       []gatewayv1.Hostname{"live.internal.example"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, liveRoute)).To(gomega.Succeed())

		// Pre-create ready HostnameRoutes for both Private listeners so live-priv
		// forwards while revoked-priv stays Blocked by its tombstone.
		for _, hrName := range []struct {
			name, host string
		}{
			{"hr-live", "live.internal.example"},
			{"hr-revoked", "revoked.internal.example"},
		} {
			hr := &v1alpha1.HostnameRoute{
				ObjectMeta: metav1.ObjectMeta{Name: hrName.name, Namespace: ns},
				Spec: v1alpha1.HostnameRouteSpec{
					AccountRef: corev1.LocalObjectReference{Name: acct.Name},
					Hostname:   hrName.host,
					TunnelRef:  v1alpha1.TunnelReference{Name: tunnel.Name},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, hr)).To(gomega.Succeed())
			hr.Status = v1alpha1.HostnameRouteStatus{
				RouteID:            "route-" + hrName.name,
				Hostname:           hrName.host,
				TunnelID:           tunnel.Status.TunnelID,
				ObservedGeneration: hr.Generation,
				Applied: v1alpha1.HostnameRouteAppliedStatus{
					Hostname:           hrName.host,
					TunnelID:           tunnel.Status.TunnelID,
					ObservedGeneration: hr.Generation,
				},
				Conditions: []metav1.Condition{{
					Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue,
					Reason: "Accepted", ObservedGeneration: hr.Generation, LastTransitionTime: metav1.Now(),
				}},
			}
			gomega.Expect(f.direct.Status().Update(f.ctx, hr)).To(gomega.Succeed())
		}

		// Deleting Private AccessApplication holding a non-reserved Private tombstone on revoked-priv (8443).
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "revoked-app",
				Namespace:  ns,
				Finalizers: []string{"flareway.bhyoo.com/access-application"},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("revoked-priv")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "revoked-app", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "revoked-priv",
			ProtectionDomain: "revoked-priv-access-default-revoked-app",
			EnvoyPort:        8443,
		}}
		app.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPrivate,
			Hostname: "revoked.internal.example",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, app)).To(gomega.Succeed())

		f.converge()

		f.snapshots.publisher.mu.RLock()
		snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snap).NotTo(gomega.BeNil())

		var sawRevoked403, sawLiveForward bool
		for _, res := range snap.GetResources(resourcev3.RouteType) {
			rc := res.(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				if slices.Contains(vh.GetDomains(), "revoked.internal.example") {
					if len(vh.GetRoutes()) > 0 && vh.GetRoutes()[0].GetDirectResponse().GetStatus() == 403 {
						sawRevoked403 = true
					}
				}
				if slices.Contains(vh.GetDomains(), "live.internal.example") {
					if len(vh.GetRoutes()) > 0 && vh.GetRoutes()[0].GetRoute() != nil {
						sawLiveForward = true
					}
				}
			}
		}
		gomega.Expect(sawRevoked403).To(gomega.BeTrue(), "revoked Private host must answer 403 locally")
		gomega.Expect(sawLiveForward).To(gomega.BeTrue(), "independent Private sibling host must continue forwarding")
	})

	// Finding 2 (v0.5.0 upgrade): When a Gateway's sole Private listener moves
	// onto a newly reserved port (18000 -> Accepted=False/PortUnavailable) while
	// holding a pre-upgrade Forwarding checkpoint, the Gateway must first retract
	// and wait for its dataplane Deployment to drain before clearing Forwarding,
	// acknowledging GuardBlocked, and letting deleting AccessApplication finish.
	ginkgo.It("Finding 2: sole reserved-port Private listener waits for dataplane drain then converges Access revocation", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"sole.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "private", Exposure: v1alpha1.ExposurePrivate},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())

		// Make the sole listener a Private HTTPS listener on reserved port 18000.
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		soleHost := gatewayv1.Hostname("sole.internal.example")
		privListener := gw.Spec.Listeners[1]
		privListener.Hostname = &soleHost
		privListener.Port = 18000
		gw.Spec.Listeners = []gatewayv1.Listener{privListener}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		// Seed pre-upgrade dataplane Deployment running 1 ready replica owned by gw.
		one := int32(1)
		deploy := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey}),
				Namespace: ns,
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: &one,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "sole"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "sole"}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}}},
				},
			},
		}
		gomega.Expect(ctrl.SetControllerReference(&gw, deploy, f.direct.Scheme())).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, deploy)).To(gomega.Succeed())
		deploy.Status.Replicas = 1
		deploy.Status.ReadyReplicas = 1
		gomega.Expect(f.direct.Status().Update(f.ctx, deploy)).To(gomega.Succeed())

		// Seed pre-upgrade converged Tunnel status with Forwarding checkpoint on 18000.
		_, tunnelErr := f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{
			Desired: 1, Applied: 1, Remote: 1,
		}
		tunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:          "sole.internal.example",
			ProtectionDomain:  "private-access-default-sole-app",
			AccessApplication: ns + "/sole-app",
			Guard:             v1alpha1.HostnameGuardForwarding,
			AppliedVersion:    1,
		}}
		tunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "private",
			Exposure: v1alpha1.ExposurePrivate,
			Binding:  v1alpha1.ListenerBindingLoopback,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
				Name: "private-access-default-sole-app", EnvoyPort: 18000, Protected: true,
			}},
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &tunnel)).To(gomega.Succeed())

		// Deleting AccessApplication with pre-upgrade latch at baselineVersion=1.
		latchPayload, err := json.Marshal(gatewayapi.AccessRevocationLatch{
			Claims: []gatewayapi.AccessRevocationClaim{{
				Tunnel:           tunnel.Name,
				ProtectionDomain: "private-access-default-sole-app",
				Hostname:         "sole.internal.example",
				BaselineVersion:  1,
			}},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "sole-app",
				Namespace:   ns,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{gatewayapi.AccessRevocationAnnotation: string(latchPayload)},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("private")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "sole-app", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "private",
			ProtectionDomain: "private-access-default-sole-app",
			EnvoyPort:        18000,
		}}
		app.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPrivate,
			Hostname: "sole.internal.example",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, app)).To(gomega.Succeed())

		// Reconcile Gateway while Deployment still has Status.ReadyReplicas=1:
		// Deployment must be scaled to Spec.Replicas=0, snapshot cleared,
		// Gateway Accepted=False/PortUnavailable, RequeueAfter > 0, and
		// tunnel.Status.Hostnames must NOT yet drop Forwarding/claim Blocked.
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))

		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(deploy), deploy)).To(gomega.Succeed())
		gomega.Expect(deploy.Spec.Replicas).NotTo(gomega.BeNil())
		gomega.Expect(*deploy.Spec.Replicas).To(gomega.Equal(int32(0)))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Hostnames).To(gomega.HaveLen(1))
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardForwarding))

		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		privLS := listenerStatusByName(gw.Status.Listeners, "private")
		gomega.Expect(privLS).NotTo(gomega.BeNil())
		privAcc := meta.FindStatusCondition(privLS.Conditions, string(gatewayv1.ListenerConditionAccepted))
		gomega.Expect(privAcc.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(privAcc.Reason).To(gomega.Equal(string(gatewayv1.ListenerReasonPortUnavailable)))

		// Remove fixture's running dataplane-0 Pod so subsequent assertions isolate
		// Deployment TerminatingReplicas, stale ObservedGeneration, and terminatingPod.
		gomega.Expect(f.direct.Delete(f.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: ns}})).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		// Simulate Deployment with TerminatingReplicas=1 even though Replicas=0 and ReadyReplicas=0:
		// drain must STILL wait because a terminating Envoy Pod can keep serving traffic.
		termOne := int32(1)
		deploy.Status.ObservedGeneration = deploy.Generation
		deploy.Status.Replicas = 0
		deploy.Status.ReadyReplicas = 0
		deploy.Status.TerminatingReplicas = &termOne
		gomega.Expect(f.direct.Status().Update(f.ctx, deploy)).To(gomega.Succeed())

		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardForwarding))

		// Simulate stale ObservedGeneration < deploy.Generation with all replica counts 0:
		// drain must NOT rely on unacknowledged status counts.
		termZero := int32(0)
		deploy.Status.ObservedGeneration = deploy.Generation - 1
		deploy.Status.TerminatingReplicas = &termZero
		gomega.Expect(f.direct.Status().Update(f.ctx, deploy)).To(gomega.Succeed())

		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardForwarding))

		// Even with Deployment fully at 0 and ObservedGeneration up to date, a
		// terminating non-Succeeded/non-Failed dataplane Pod must still block
		// Blocked acknowledgment until terminated.
		deploy.Status.ObservedGeneration = deploy.Generation
		gomega.Expect(f.direct.Status().Update(f.ctx, deploy)).To(gomega.Succeed())
		terminatingPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "envoy-terminating",
				Namespace:  ns,
				Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
				Labels: map[string]string{
					dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
					dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, terminatingPod)).To(gomega.Succeed())
		terminatingPod.Status.Phase = corev1.PodRunning
		gomega.Expect(f.direct.Status().Update(f.ctx, terminatingPod)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, terminatingPod)).To(gomega.Succeed())

		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardForwarding))

		// Remove the terminating Pod finalizer so the Pod finishes disappearing,
		// then reconcile again: tunnel.Status.Hostnames must now transition from
		// Forwarding to Blocked.
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(terminatingPod), terminatingPod)).To(gomega.Succeed())
		terminatingPod.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, terminatingPod)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(terminatingPod), &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var sawBlocked, sawForwarding bool
		for _, h := range tunnel.Status.Hostnames {
			if h.Hostname == "sole.internal.example" {
				if h.Guard == v1alpha1.HostnameGuardBlocked {
					sawBlocked = true
				}
				if h.Guard == v1alpha1.HostnameGuardForwarding {
					sawForwarding = true
				}
			}
		}
		gomega.Expect(sawForwarding).To(gomega.BeFalse(), "stale Forwarding claim must be cleared once dataplane drains: %#v", tunnel.Status.Hostnames)
		gomega.Expect(sawBlocked).To(gomega.BeTrue(), "expected Blocked revocation status once dataplane drains: %#v", tunnel.Status.Hostnames)

		// AccessApplicationReconciler now converges and finishes deleting the AccessApplication.
		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		_, err = accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var deletedCheck v1alpha1.AccessApplication
		err = f.direct.Get(f.ctx, client.ObjectKeyFromObject(app), &deletedCheck)
		gomega.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "AccessApplication should finish deleting once sole rejected Gateway drains and acknowledges Blocked; err=%v", err)
	})

	// Finding 2A (interrupted Private rollout): Desired=2, Applied=1 on a sole
	// reserved-port Private listener must still converge Access revocation once the
	// dataplane is drained and GatewayInvalid is recorded on ConfigApplied.
	ginkgo.It("Finding 2A: interrupted Private rollout (Desired=2, Applied=1) converges Access revocation after drain", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"interrupted.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "private", Exposure: v1alpha1.ExposurePrivate},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		soleHost := gatewayv1.Hostname("interrupted.internal.example")
		privListener := gw.Spec.Listeners[1]
		privListener.Hostname = &soleHost
		privListener.Port = 18000
		gw.Spec.Listeners = []gatewayv1.Listener{privListener}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		_, tunnelErr := f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{
			Desired: 2, Applied: 1, Remote: 2,
		}
		tunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:          "interrupted.internal.example",
			ProtectionDomain:  "private-access-default-interrupted-app",
			AccessApplication: ns + "/interrupted-app",
			Guard:             v1alpha1.HostnameGuardForwarding,
			AppliedVersion:    1,
		}}
		tunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "private",
			Exposure: v1alpha1.ExposurePrivate,
			Binding:  v1alpha1.ListenerBindingLoopback,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
				Name: "private-access-default-interrupted-app", EnvoyPort: 18000, Protected: true,
			}},
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &tunnel)).To(gomega.Succeed())

		latchPayload, err := json.Marshal(gatewayapi.AccessRevocationLatch{
			Claims: []gatewayapi.AccessRevocationClaim{{
				Tunnel:           tunnel.Name,
				ProtectionDomain: "private-access-default-interrupted-app",
				Hostname:         "interrupted.internal.example",
				BaselineVersion:  1,
			}},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "interrupted-app",
				Namespace:   ns,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{gatewayapi.AccessRevocationAnnotation: string(latchPayload)},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("private")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "interrupted-app", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "private",
			ProtectionDomain: "private-access-default-interrupted-app",
			EnvoyPort:        18000,
		}}
		app.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPrivate,
			Hostname: "interrupted.internal.example",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, app)).To(gomega.Succeed())
		// Simulate already-drained dataplane (no running dataplane-0 Pod).
		gomega.Expect(f.direct.Delete(f.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: ns}})).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		// Must not fabricate Desired == Applied for unpushed desired config; stays 2/1.
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(1)))
		gomega.Expect(tunnel.Status.Hostnames).To(gomega.HaveLen(1))
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardBlocked))

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		_, err = accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var deletedCheck v1alpha1.AccessApplication
		err = f.direct.Get(f.ctx, client.ObjectKeyFromObject(app), &deletedCheck)
		gomega.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "AccessApplication should finish deleting on drained GatewayInvalid interrupted Private rollout; err=%v", err)
	})

	// Finding 2B: Sole Public rejected listener (Desired=Applied=1, BaselineVersion=1)
	// pushes genuine deny-only remote Cloudflare config (version 2) once dataplane
	// is drained, publishes Blocked@2, converges Access cleanup, and does 0 remote
	// updates on subsequent steady-state reconciles.
	ginkgo.It("Finding 2B: sole Public rejected listener pushes deny-only remote config and converges Access revocation", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())

		// Make the sole Public listener invalid (ungranted hostname) -> Gateway Accepted=False.
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		gw.Spec.Listeners = []gatewayv1.Listener{{
			Name:     "http",
			Hostname: new(gatewayv1.Hostname("ungranted.example.com")),
			Port:     80,
			Protocol: gatewayv1.HTTPProtocolType,
		}}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		_, tunnelErr := f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())
		f.remote.remoteVersion = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{
			Desired: 1, Applied: 1, Remote: 1,
		}
		tunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:          "edge-a.example.com",
			ProtectionDomain:  "http-access-default-pub-app-a1b2c3d4",
			AccessApplication: ns + "/pub-app",
			Guard:             v1alpha1.HostnameGuardForwarding,
			AppliedVersion:    1,
		}}
		tunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "http",
			Exposure: v1alpha1.ExposurePublic,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
				Name: "http-access-default-pub-app-a1b2c3d4", EnvoyPort: 18080, Protected: true,
			}},
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &tunnel)).To(gomega.Succeed())

		latchPayload, err := json.Marshal(gatewayapi.AccessRevocationLatch{
			Claims: []gatewayapi.AccessRevocationClaim{{
				Tunnel:           tunnel.Name,
				ProtectionDomain: "http-access-default-pub-app-a1b2c3d4",
				Hostname:         "edge-a.example.com",
				BaselineVersion:  1,
			}},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "pub-app",
				Namespace:   ns,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{gatewayapi.AccessRevocationAnnotation: string(latchPayload)},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("http")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "pub-app", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "http",
			ProtectionDomain: "http-access-default-pub-app-a1b2c3d4",
			EnvoyPort:        18080,
		}}
		app.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPublic,
			Hostname: "edge-a.example.com",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, app)).To(gomega.Succeed())
		// Simulate already-drained dataplane (no running dataplane-0 Pod).
		gomega.Expect(f.direct.Delete(f.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: ns}})).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "expected genuine deny-only Cloudflare push")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.Hostnames).To(gomega.HaveLen(1))
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardBlocked))
		gomega.Expect(tunnel.Status.Hostnames[0].AppliedVersion).To(gomega.Equal(int64(2)))

		// Second steady-state Gateway reconcile makes 0 remote updates.
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "steady-state rejected Gateway must not repeat remote updates")

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		_, err = accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var deletedCheck v1alpha1.AccessApplication
		err = f.direct.Get(f.ctx, client.ObjectKeyFromObject(app), &deletedCheck)
		gomega.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "sole Public rejected AccessApplication should finish deleting after deny-only push; err=%v", err)
	})

	// Finding 2C: A rejected Public listener with retained Public revocation
	// must keep the freshness gate active (0 remote reads/writes and 0 status
	// writes + non-zero freshness RequeueAfter when fresh) and still detect and
	// handle out-of-band remote drift under both Overwrite and Hold policies
	// when the freshness TTL expires or is invalidated.
	ginkgo.It("Finding 2C: rejected Public listener keeps freshness requeue and repairs or holds out-of-band drift", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.reconciler.Freshness = freshness.DefaultPolicy()
		f.reconciler.Invalidator = freshness.NewLatch()
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		gw.Spec.Listeners = []gatewayv1.Listener{{
			Name:     "http",
			Hostname: new(gatewayv1.Hostname("ungranted.example.com")),
			Port:     80,
			Protocol: gatewayv1.HTTPProtocolType,
		}}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		_, tunnelErr := f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())
		f.remote.remoteVersion = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{
			Desired: 1, Applied: 1, Remote: 1,
		}
		tunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:          "edge-a.example.com",
			ProtectionDomain:  "http-access-default-pub-drift-app",
			AccessApplication: ns + "/pub-drift-app",
			Guard:             v1alpha1.HostnameGuardForwarding,
			AppliedVersion:    1,
		}}
		tunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "http",
			Exposure: v1alpha1.ExposurePublic,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
				Name: "http-access-default-pub-drift-app", EnvoyPort: 18080, Protected: true,
			}},
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &tunnel)).To(gomega.Succeed())

		latchPayload, err := json.Marshal(gatewayapi.AccessRevocationLatch{
			Claims: []gatewayapi.AccessRevocationClaim{{
				Tunnel:           tunnel.Name,
				ProtectionDomain: "http-access-default-pub-drift-app",
				Hostname:         "edge-a.example.com",
				BaselineVersion:  1,
			}},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "pub-drift-app",
				Namespace:   ns,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{gatewayapi.AccessRevocationAnnotation: string(latchPayload)},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("http")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "pub-drift-app", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "http",
			ProtectionDomain: "http-access-default-pub-drift-app",
			EnvoyPort:        18080,
		}}
		app.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPublic,
			Hostname: "edge-a.example.com",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: ns}})).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		statusCounter := &tunnelStatusWriteCounterClient{Client: f.reconciler.Client, tunnelName: f.tunnelKey.Name}
		f.reconciler.Client = statusCounter

		// Initial deny-only push -> v2 + freshness requeue horizon.
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(f.reconciler.Freshness.Traffic), "initial rejected Public push must return freshness requeue horizon")

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		rvAfterPush := tunnel.ResourceVersion
		locksAfterPush := f.remote.locks
		writesAfterPush := statusCounter.writes.Load()

		// Immediate steady-state reconcile while gate is fresh: 0 remote locks/writes,
		// 0 status write requests on tunnel, non-zero freshness RequeueAfter.
		f.clock = f.clock.Add(30 * time.Second)
		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.locks).To(gomega.Equal(locksAfterPush), "fresh gate must skip remote reads")
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesAfterPush), "fresh steady-state reconcile must emit 0 CloudflareTunnel/status write requests")
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(f.reconciler.Freshness.Traffic-30*time.Second), "fresh steady-state reconcile must keep freshness requeue")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.ResourceVersion).To(gomega.Equal(rvAfterPush), "fresh steady-state reconcile must make 0 tunnel status writes")

		// Advance clock past TTL and simulate out-of-band remote bump to v3:
		// default Overwrite policy must detect drift and repair to deny-only v4.
		f.clock = f.clock.Add(6 * time.Minute)
		f.remote.remoteVersion = 3
		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(2), "expired gate with remote drift must re-apply deny-only config")
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(f.reconciler.Freshness.Traffic))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(4)))
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardBlocked))
		gomega.Expect(tunnel.Status.Hostnames[0].AppliedVersion).To(gomega.Equal(int64(4)))
		driftCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionDriftDetected)
		gomega.Expect(driftCond).NotTo(gomega.BeNil())
		gomega.Expect(driftCond.Status).To(gomega.Equal(metav1.ConditionTrue))
		gomega.Expect(driftCond.Reason).To(gomega.Equal("OutOfBandChangeDetected"))

		// Switch to DriftPolicyHold, invalidate freshness latch, and bump remote to v5:
		// must detect drift WITHOUT overwriting remote and surface DriftHold.
		f.reconciler.DriftPolicy = DriftPolicyHold
		f.reconciler.Invalidator.InvalidateForUID("CloudflareTunnelConfig", f.tunnelKey, tunnel.UID, "sweep detected version drift")
		f.remote.remoteVersion = 5
		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(2), "DriftPolicyHold must not overwrite remote")
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(programmedRequeue))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Remote).To(gomega.Equal(int64(5)))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(4)))
		gomega.Expect(tunnel.Status.Hostnames[0].Guard).To(gomega.Equal(v1alpha1.HostnameGuardBlocked))
		appliedCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(appliedCond).NotTo(gomega.BeNil())
		gomega.Expect(appliedCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(appliedCond.Reason).To(gomega.Equal("DriftHold"))

		// Repeated unchanged DriftHold reconcile must emit 0 CloudflareTunnel/status write requests.
		writesBeforeRepeatHold := statusCounter.writes.Load()
		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(programmedRequeue))
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesBeforeRepeatHold), "repeated unchanged DriftHold reconcile must emit 0 CloudflareTunnel/status write requests")

		// Zero-TTL (--freshness-traffic=0) with matching remote must synchronize
		// once and then emit 0 CloudflareTunnel/status write requests on repeats.
		f.reconciler.Freshness = freshness.Policy{}
		f.reconciler.DriftPolicy = ""
		f.remote.remoteVersion = 4
		res, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Duration(0)))

		writesBeforeZeroTTL := statusCounter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesBeforeZeroTTL), "repeated unchanged --freshness-traffic=0 reconcile must emit 0 CloudflareTunnel/status write requests")

		// ADR 0004 regression 1: legacy-only condition ownership with identical
		// condition values must still migrate to flareway-tunnel-status in 1 write,
		// then settle to 0 writes on the next pass.
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		existingDegraded := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded)
		gomega.Expect(existingDegraded).NotTo(gomega.BeNil())
		keptWithoutDegraded := make([]metav1.Condition, 0, len(tunnel.Status.Conditions))
		for _, cond := range tunnel.Status.Conditions {
			if cond.Type != v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded {
				keptWithoutDegraded = append(keptWithoutDegraded, cond)
			}
		}
		applyTunnelConditions(f.direct, f.tunnelKey, tunnelStatusFieldManager, keptWithoutDegraded...)
		applyTunnelConditions(f.direct, f.tunnelKey, "legacy-tunnel-controller", *existingDegraded)
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnelConditionOwners(&tunnel)[v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded]).To(gomega.Equal([]string{"legacy-tunnel-controller"}))

		writesBeforeMigrate := statusCounter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesBeforeMigrate+1), "legacy-only condition ownership must migrate in exactly 1 condition write")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnelConditionOwners(&tunnel)[v1alpha1.CloudflareTunnelConditionPrivateListenerDegraded]).To(gomega.ContainElement(tunnelStatusFieldManager))

		writesAfterMigrate := statusCounter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesAfterMigrate), "post-migration steady-state reconcile must emit 0 status writes")

		// ADR 0004 regression 2: torn Ready=True alongside ConfigApplied=False
		// must clamp Ready back to False in 1 write, then settle to 0 writes.
		applyTunnelConditions(f.direct, f.tunnelKey, "legacy-tunnel-controller",
			tunnelCondition(v1alpha1.CloudflareTunnelConditionReady, metav1.ConditionTrue, "Ready", "torn ready", tunnel.Generation, metav1.NewTime(f.clock)))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady).Status).To(gomega.Equal(metav1.ConditionTrue))

		writesBeforeClamp := statusCounter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesBeforeClamp+1), "torn Ready=True over ConfigApplied=False must clamp in exactly 1 condition write")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		readyCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionReady)
		gomega.Expect(readyCond).NotTo(gomega.BeNil())
		gomega.Expect(readyCond.Status).To(gomega.Equal(metav1.ConditionFalse))

		writesAfterClamp := statusCounter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesAfterClamp), "post-clamp steady-state reconcile must emit 0 status writes")

		applyTunnelStatusUnstructured := func(manager string, status map[string]any) {
			u := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": v1alpha1.GroupVersion.String(),
				"kind":       "CloudflareTunnel",
				"metadata":   map[string]any{"name": f.tunnelKey.Name, "namespace": f.tunnelKey.Namespace},
				"status":     status,
			}}
			gomega.Expect(f.direct.Status().Apply(f.ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(manager), client.ForceOwnership)).To(gomega.Succeed())
		}
		assertRecoverInOneWrite := func(desc string) {
			before := statusCounter.writes.Load()
			_, recErr := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(recErr).NotTo(gomega.HaveOccurred())
			gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(before+1), "%s: first reconcile must emit 1 write to recover ownership", desc)

			after := statusCounter.writes.Load()
			_, recErr = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(recErr).NotTo(gomega.HaveOccurred())
			gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(after), "%s: second reconcile must emit 0 writes", desc)
		}

		// Leaf ownership loss 1: configVersion.remote owned solely by alternate manager with identical value 4.
		applyTunnelStatusUnstructured("other-status-manager", map[string]any{"configVersion": map[string]any{"remote": int64(99)}})
		applyTunnelStatusUnstructured("other-status-manager", map[string]any{"configVersion": map[string]any{"remote": int64(4)}})
		assertRecoverInOneWrite("configVersion.remote leaf ownership loss")

		// Leaf ownership loss 2: hostnames[composite key].appliedVersion owned solely by alternate manager with identical value 4.
		hostLeaf := func(ver int64) map[string]any {
			return map[string]any{
				"hostnames": []any{map[string]any{
					"hostname":          "edge-a.example.com",
					"protectionDomain":  "http-access-default-pub-drift-app",
					"accessApplication": ns + "/pub-drift-app",
					"guard":             "Blocked",
					"appliedVersion":    ver,
				}},
			}
		}
		applyTunnelStatusUnstructured("other-status-manager", hostLeaf(99))
		applyTunnelStatusUnstructured("other-status-manager", hostLeaf(4))
		assertRecoverInOneWrite("hostnames[].appliedVersion leaf ownership loss")

		// Leaf ownership loss 3: listeners[name].protectionDomains[name].envoyPort owned solely by alternate manager with identical value 18080.
		listenerLeaf := func(port int64) map[string]any {
			return map[string]any{
				"listeners": []any{map[string]any{
					"name":     "http",
					"exposure": "Public",
					"protectionDomains": []any{map[string]any{
						"name":      "http-access-default-pub-drift-app",
						"envoyPort": port,
						"protected": true,
					}},
				}},
			}
		}
		applyTunnelStatusUnstructured("other-status-manager", listenerLeaf(19999))
		applyTunnelStatusUnstructured("other-status-manager", listenerLeaf(18080))
		assertRecoverInOneWrite("listeners[].protectionDomains[].envoyPort leaf ownership loss")

		// Legacy f:conditions co-ownership on flareway-gateway status ManagedFields must be shed in 1 apply.
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnelDataObj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&v1alpha1.CloudflareTunnelStatus{
			ConfigVersion: tunnel.Status.ConfigVersion,
			Hostnames:     tunnel.Status.Hostnames,
			Listeners:     tunnel.Status.Listeners,
			Conditions:    tunnel.Status.Conditions,
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		applyTunnelStatusUnstructured(gatewayFieldManager, tunnelDataObj)
		assertRecoverInOneWrite("legacy f:conditions on flareway-gateway status ManagedFields")

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		for _, entry := range tunnel.ManagedFields {
			if entry.Manager != gatewayFieldManager || entry.Subresource != "status" || entry.Operation != metav1.ManagedFieldsOperationApply || entry.FieldsV1 == nil {
				continue
			}
			var fields map[string]any
			gomega.Expect(json.Unmarshal(entry.FieldsV1.GetRawBytes(), &fields)).To(gomega.Succeed())
			statusMap, _ := fields["f:status"].(map[string]any)
			_, hasConditions := statusMap["f:conditions"]
			gomega.Expect(hasConditions).To(gomega.BeFalse(), "flareway-gateway status Apply ManagedFields must shed f:conditions")
		}

		// ADR 0004 Line 100: A lingering Status().Update entry under flareway-gateway
		// owning f:conditions alongside shared flareway-tunnel-status condition ownership
		// and flareway-gateway Apply data ownership must NOT force status writes.
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnel.Status.Conditions = append(tunnel.Status.Conditions, metav1.Condition{
			Type:               "LegacyUpdateCoOwner",
			Status:             metav1.ConditionTrue,
			Reason:             "Legacy",
			Message:            "lingering Status().Update co-owner entry",
			ObservedGeneration: tunnel.Generation,
			LastTransitionTime: metav1.NewTime(f.clock),
		})
		gomega.Expect(f.direct.Status().Update(f.ctx, &tunnel, client.FieldOwner(gatewayFieldManager))).To(gomega.Succeed())

		hasGatewayUpdateConditions := func(obj *v1alpha1.CloudflareTunnel) bool {
			for _, entry := range obj.ManagedFields {
				if entry.Manager != gatewayFieldManager || entry.Subresource != "status" || entry.Operation != metav1.ManagedFieldsOperationUpdate || entry.FieldsV1 == nil {
					continue
				}
				var fields map[string]any
				if err := json.Unmarshal(entry.FieldsV1.GetRawBytes(), &fields); err != nil {
					continue
				}
				statusMap, _ := fields["f:status"].(map[string]any)
				if _, ok := statusMap["f:conditions"]; ok {
					return true
				}
			}
			return false
		}
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(hasGatewayUpdateConditions(&tunnel)).To(gomega.BeTrue(), "Status().Update must record flareway-gateway Update entry owning f:conditions")

		writesBeforeUpdateCoOwner := statusCounter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesBeforeUpdateCoOwner), "lingering Status().Update f:conditions entry must emit 0 status writes")
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(statusCounter.writes.Load()).To(gomega.Equal(writesBeforeUpdateCoOwner), "repeated reconcile with lingering Status().Update f:conditions entry must emit 0 status writes")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(hasGatewayUpdateConditions(&tunnel)).To(gomega.BeTrue(), "Status().Update f:conditions entry remains intact")

		// Case 5: Non-status subresource (Subresource == "") ownership is ignored so missing
		// status Apply ownership converges 1 -> 0; note Kubernetes omits empty hostnames/listeners
		// from FieldsV1 even on an explicit [] apply (leaving f:configVersion under f:status),
		// and nonempty -> empty transitions still take 1 write to clear both slices -> 0 writes.
		emptyTunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{Name: "empty-list-tunnel", Namespace: ns},
			Spec:       tunnel.Spec,
		}
		gomega.Expect(f.direct.Create(f.ctx, emptyTunnel)).To(gomega.Succeed())
		mainMetaApply := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": v1alpha1.GroupVersion.String(),
			"kind":       "CloudflareTunnel",
			"metadata": map[string]any{
				"name":      emptyTunnel.Name,
				"namespace": ns,
				"labels":    map[string]any{"flareway.test/non-status": "true"},
			},
		}}
		gomega.Expect(f.direct.Apply(f.ctx, client.ApplyConfigurationFromUnstructured(mainMetaApply), client.FieldOwner(gatewayFieldManager), client.ForceOwnership)).To(gomega.Succeed())
		otherEmptyStatus := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": v1alpha1.GroupVersion.String(),
			"kind":       "CloudflareTunnel",
			"metadata":   map[string]any{"name": emptyTunnel.Name, "namespace": ns},
			"status": map[string]any{
				"tunnelId":                "empty-tunnel-id",
				"accountId":               tunnel.Status.AccountID,
				"ownershipVerified":       true,
				"gatewayRef":              map[string]any{"name": f.gatewayKey.Name},
				"gatewayUid":              string(gw.UID),
				"connectorTokenSecretRef": map[string]any{"name": tunnel.Status.ConnectorTokenSecretRef.Name},
				"hostnames":               []any{},
				"listeners":               []any{},
			},
		}}
		gomega.Expect(f.direct.Status().Apply(f.ctx, client.ApplyConfigurationFromUnstructured(otherEmptyStatus), client.FieldOwner("other-status-manager"), client.ForceOwnership)).To(gomega.Succeed())

		emptyCounter := &tunnelStatusWriteCounterClient{Client: f.direct, tunnelName: emptyTunnel.Name}
		emptyWriter := &GatewayReconciler{Client: emptyCounter, APIReader: f.direct, Scheme: f.direct.Scheme()}
		irEmpty := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(emptyTunnel), emptyTunnel)).To(gomega.Succeed())

		// Make gw reference emptyTunnel temporarily so validateGatewayTunnelWriter passes.
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		origParamName := gw.Spec.Infrastructure.ParametersRef.Name
		gw.Spec.Infrastructure.ParametersRef.Name = emptyTunnel.Name
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
		defer func() {
			var cur gatewayv1.Gateway
			if getErr := f.direct.Get(f.ctx, f.gatewayKey, &cur); getErr == nil {
				cur.Spec.Infrastructure.ParametersRef.Name = origParamName
				_ = f.direct.Update(f.ctx, &cur)
			}
		}()

		gomega.Expect(emptyWriter.patchTunnelGatewayData(f.ctx, irEmpty, emptyTunnel, v1alpha1.CloudflareTunnelConfigVersion{}, nil, nil, nil)).To(gomega.Succeed())
		gomega.Expect(emptyCounter.writes.Load()).To(gomega.Equal(int64(1)), "missing status Apply ownership must trigger 1 write even when non-status ManagedFields exists")
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(emptyTunnel), emptyTunnel)).To(gomega.Succeed())
		gomega.Expect(emptyWriter.patchTunnelGatewayData(f.ctx, irEmpty, emptyTunnel, v1alpha1.CloudflareTunnelConfigVersion{}, nil, nil, nil)).To(gomega.Succeed())
		gomega.Expect(emptyCounter.writes.Load()).To(gomega.Equal(int64(1)), "steady-state empty lists + zeroed ConfigVersion must emit 0 writes")

		// Nonempty -> empty clear transition on real API server: 1 write populates nonempty,
		// 1 write clears both hostnames and listeners to [], and follow-up unchanged pass emits 0 writes.
		populatedHostnames := []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:         "clear-me.example.com",
			ProtectionDomain: "http-unprotected",
			Guard:            v1alpha1.HostnameGuardUnprotected,
		}}
		populatedListeners := []v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "http",
			Exposure: v1alpha1.ExposurePublic,
		}}
		gomega.Expect(emptyWriter.patchTunnelGatewayData(f.ctx, irEmpty, emptyTunnel, v1alpha1.CloudflareTunnelConfigVersion{}, populatedHostnames, populatedListeners, nil)).To(gomega.Succeed())
		gomega.Expect(emptyCounter.writes.Load()).To(gomega.Equal(int64(2)), "populating hostnames and listeners must emit 1 write")
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(emptyTunnel), emptyTunnel)).To(gomega.Succeed())
		gomega.Expect(emptyTunnel.Status.Hostnames).To(gomega.HaveLen(1))
		gomega.Expect(emptyTunnel.Status.Listeners).To(gomega.HaveLen(1))

		gomega.Expect(emptyWriter.patchTunnelGatewayData(f.ctx, irEmpty, emptyTunnel, v1alpha1.CloudflareTunnelConfigVersion{}, nil, nil, nil)).To(gomega.Succeed())
		gomega.Expect(emptyCounter.writes.Load()).To(gomega.Equal(int64(3)), "transitioning nonempty hostnames and listeners to empty must emit 1 write")
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(emptyTunnel), emptyTunnel)).To(gomega.Succeed())
		gomega.Expect(emptyTunnel.Status.Hostnames).To(gomega.BeEmpty())
		gomega.Expect(emptyTunnel.Status.Listeners).To(gomega.BeEmpty())

		gomega.Expect(emptyWriter.patchTunnelGatewayData(f.ctx, irEmpty, emptyTunnel, v1alpha1.CloudflareTunnelConfigVersion{}, nil, nil, nil)).To(gomega.Succeed())
		gomega.Expect(emptyCounter.writes.Load()).To(gomega.Equal(int64(3)), "follow-up unchanged pass after clearing to empty must emit 0 writes")
	})

	// #4722620743: After a drained Private interrupted rollout writes Blocked and
	// ConfigApplied=False/GatewayInvalid at Gen 1, a Tunnel spec edit bumping
	// Tunnel.Generation -> Gen 2 (without changing hostnames or listeners) must
	// refresh ConfigApplied.ObservedGeneration -> 2 in 1 write -> 0 on repeat so
	// AccessApplication finishes revocation.
	ginkgo.It("Finding 2D: interrupted Private rollout refreshes ConfigApplied=False/GatewayInvalid on Tunnel generation bump", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"genbump.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "private", Exposure: v1alpha1.ExposurePrivate},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		soleHost := gatewayv1.Hostname("genbump.internal.example")
		privListener := gw.Spec.Listeners[1]
		privListener.Hostname = &soleHost
		privListener.Port = 18000
		gw.Spec.Listeners = []gatewayv1.Listener{privListener}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		_, tunnelErr := f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		tunnel.Status.ConfigVersion = v1alpha1.CloudflareTunnelConfigVersion{
			Desired: 2, Applied: 1, Remote: 2,
		}
		tunnel.Status.Hostnames = []v1alpha1.CloudflareTunnelHostnameStatus{{
			Hostname:          "genbump.internal.example",
			ProtectionDomain:  "private-access-default-genbump-app",
			AccessApplication: ns + "/genbump-app",
			Guard:             v1alpha1.HostnameGuardForwarding,
			AppliedVersion:    1,
		}}
		tunnel.Status.Listeners = []v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "private",
			Exposure: v1alpha1.ExposurePrivate,
			Binding:  v1alpha1.ListenerBindingLoopback,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
				Name: "private-access-default-genbump-app", EnvoyPort: 18000, Protected: true,
			}},
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &tunnel)).To(gomega.Succeed())

		latchPayload, err := json.Marshal(gatewayapi.AccessRevocationLatch{
			Claims: []gatewayapi.AccessRevocationClaim{{
				Tunnel:           tunnel.Name,
				ProtectionDomain: "private-access-default-genbump-app",
				Hostname:         "genbump.internal.example",
				BaselineVersion:  1,
			}},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "genbump-app",
				Namespace:   ns,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{gatewayapi.AccessRevocationAnnotation: string(latchPayload)},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("private")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "genbump-app", SessionDuration: "1h"},
				OriginJWT:   v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired, AssumeGatewayTLSDecryption: true},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())
		app.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "private",
			ProtectionDomain: "private-access-default-genbump-app",
			EnvoyPort:        18000,
		}}
		app.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPrivate,
			Hostname: "genbump.internal.example",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, app)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: ns}})).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		counter := &tunnelStatusWriteCounterClient{Client: f.direct, tunnelName: tunnel.Name}
		f.reconciler.Client = counter
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		genBefore := tunnel.Generation
		cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond).NotTo(gomega.BeNil())
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("GatewayInvalid"))
		gomega.Expect(cfgCond.ObservedGeneration).To(gomega.Equal(genBefore))

		// DNS-only Tunnel spec edit bumps Generation while hostnames/listeners stay equal.
		tunnel.Spec.DNS.Mode = v1alpha1.DNSModeManaged
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Generation).To(gomega.BeNumerically(">", genBefore))

		writesBeforeGenBump := counter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(counter.writes.Load()).To(gomega.Equal(writesBeforeGenBump+1), "Tunnel generation bump must emit 1 condition write refreshing GatewayInvalid ObservedGeneration")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond).NotTo(gomega.BeNil())
		gomega.Expect(cfgCond.ObservedGeneration).To(gomega.Equal(tunnel.Generation))

		writesAfterGenBump := counter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(counter.writes.Load()).To(gomega.Equal(writesAfterGenBump), "steady-state after refreshing GatewayInvalid ObservedGeneration must emit 0 writes")

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		_, err = accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		var deletedCheck v1alpha1.AccessApplication
		err = f.direct.Get(f.ctx, client.ObjectKeyFromObject(app), &deletedCheck)
		gomega.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue(), "AccessApplication should finish deleting once ConfigApplied.ObservedGeneration catches up to Tunnel generation; err=%v", err)
	})

	// #4722620830: When an Unprotected PodIP Private listener without an Access
	// tombstone is rejected (e.g. reserved port 18000) while the Gateway syncs
	// a retained Public revocation claim, desiredTunnelListeners must preserve the
	// recorded PodIP binding as long as the listener stays configured as Private
	// on CloudflareTunnel.Spec.Listeners, while still clearing removed listeners.
	ginkgo.It("Finding 3: rejected Unprotected PodIP Private listener without Access tombstone preserves PodIP binding", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"edge-a.example.com", "pub.example.com", "priv.internal.example"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"priv.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "private", Exposure: v1alpha1.ExposurePrivate},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())
		_, tunnelErr := f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())

		// Pre-existing converged Gateway-owned Tunnel status: Public revocation claim on "http"
		// plus Unprotected PodIP Private listener "private" (and a removed Private
		// listener "stale-private" no longer in Spec.Listeners that must clear).
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		f.remote.remoteVersion = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayData(
			f.ctx, seedIR, &tunnel,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "old-hash", Applied: 1, Remote: 1},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname:          "pub.example.com",
				ProtectionDomain:  "http-access-default-pub-app",
				AccessApplication: ns + "/pub-app",
				Guard:             v1alpha1.HostnameGuardForwarding,
				AppliedVersion:    1,
			}},
			[]v1alpha1.CloudflareTunnelListenerStatus{
				{
					Name: "http", Exposure: v1alpha1.ExposurePublic,
					ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{{
						Name: "http-access-default-pub-app", EnvoyPort: 18080, Protected: true,
					}},
				},
				{
					Name:     "private",
					Exposure: v1alpha1.ExposurePrivate,
					Binding:  v1alpha1.ListenerBindingPodIP,
				},
				{
					Name:     "stale-private",
					Exposure: v1alpha1.ExposurePrivate,
					Binding:  v1alpha1.ListenerBindingPodIP,
				},
			},
			nil,
		)).To(gomega.Succeed())

		rejectedPubHost := gatewayv1.Hostname("ungranted.example.com")
		privHost := gatewayv1.Hostname("priv.internal.example")
		gw.Spec.Listeners[0].Hostname = &rejectedPubHost // Reject "http" while retaining pub-app claim -> Gateway Accepted=False.
		gw.Spec.Listeners[1].Hostname = &privHost
		gw.Spec.Listeners[1].Port = 18000 // Temporarily reject Unprotected Private listener without Access tombstone.
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		// Retaining Public revocation claim on "http" while "private" is rejected.
		latchPayload, err := json.Marshal(gatewayapi.AccessRevocationLatch{
			Claims: []gatewayapi.AccessRevocationClaim{{
				Tunnel:           tunnel.Name,
				ProtectionDomain: "http-access-default-pub-app",
				Hostname:         "pub.example.com",
				BaselineVersion:  1,
			}},
		})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		pubApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "pub-app",
				Namespace:   ns,
				Finalizers:  []string{v1alpha1.AccessApplicationFinalizer},
				Annotations: map[string]string{gatewayapi.AccessRevocationAnnotation: string(latchPayload)},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "Gateway", Name: gatewayv1.ObjectName(gw.Name)},
					SectionName:                new(gatewayv1.SectionName("http")),
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "pub-app", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, pubApp)).To(gomega.Succeed())
		pubApp.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel: tunnel.Name, Listener: "http", ProtectionDomain: "http-access-default-pub-app", EnvoyPort: 18080,
		}}
		pubApp.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type: v1alpha1.AccessApplicationDestinationPublic, Hostname: "pub.example.com",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, pubApp)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, pubApp)).To(gomega.Succeed())

		gomega.Expect(f.direct.Delete(f.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: ns}})).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		acceptedCond := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		gomega.Expect(acceptedCond).NotTo(gomega.BeNil())
		gomega.Expect(acceptedCond.Status).To(gomega.Equal(metav1.ConditionFalse), "Gateway must enter rejected syncRejectedGatewayTunnelRevocation path")

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var privStatus, staleStatus *v1alpha1.CloudflareTunnelListenerStatus
		for i := range tunnel.Status.Listeners {
			switch tunnel.Status.Listeners[i].Name {
			case "private":
				privStatus = &tunnel.Status.Listeners[i]
			case "stale-private":
				staleStatus = &tunnel.Status.Listeners[i]
			}
		}
		gomega.Expect(staleStatus).To(gomega.BeNil(), "removed Private listener absent from Spec.Listeners must clear cleanly; gwConds=%#v, tunnelStatus=%#v", gw.Status.Conditions, tunnel.Status)
		gomega.Expect(privStatus).NotTo(gomega.BeNil(), "rejected Private listener configured in Spec.Listeners must remain in Status.Listeners")
		gomega.Expect(privStatus.Exposure).To(gomega.Equal(v1alpha1.ExposurePrivate))
		gomega.Expect(privStatus.Binding).To(gomega.Equal(v1alpha1.ListenerBindingPodIP), "rejected Unprotected Private listener must preserve recorded PodIP binding")

		// Recover "http" to granted hostname and "private" back to supported port 8443:
		// must keep PodIP rather than reverting to Loopback.
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		grantedPubHost := gatewayv1.Hostname("pub.example.com")
		gw.Spec.Listeners[0].Hostname = &grantedPubHost
		gw.Spec.Listeners[1].Port = 8443
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		privStatus = nil
		for i := range tunnel.Status.Listeners {
			if tunnel.Status.Listeners[i].Name == "private" {
				privStatus = &tunnel.Status.Listeners[i]
				break
			}
		}
		gomega.Expect(privStatus).NotTo(gomega.BeNil())
		gomega.Expect(privStatus.Binding).To(gomega.Equal(v1alpha1.ListenerBindingPodIP), "recovered Private listener must stay PodIP instead of reverting to Loopback")
	})

	// Removing a rejected unprotected PodIP Private listener (no AccessApplication)
	// from CloudflareTunnel.Spec.Listeners while the Gateway stays Accepted=False
	// must clear the stale PodIP entry in Status.Listeners, then settle to 0 writes.
	ginkgo.It("Finding 3B: removing rejected unprotected PodIP Private listener from Spec.Listeners clears Status.Listeners when Gateway stays Accepted=False", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
		})

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"edge-a.example.com", "unprot.internal.example"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"unprot.internal.example"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		tunnel.Spec.Listeners = []v1alpha1.CloudflareTunnelListener{
			{Name: "private", Exposure: v1alpha1.ExposurePrivate},
		}
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())
		_, tunnelErr := f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		privHost := gatewayv1.Hostname("unprot.internal.example")
		privListener := gw.Spec.Listeners[1]
		privListener.Hostname = &privHost
		privListener.Port = 8443
		gw.Spec.Listeners = []gatewayv1.Listener{privListener}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		// Seed previously published, unprotected PodIP Private listener (no AccessApplication).
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayData(
			f.ctx, seedIR, &tunnel,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, Applied: 1, Remote: 1},
			[]v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname:         "unprot.internal.example",
				ProtectionDomain: "private",
				Guard:            v1alpha1.HostnameGuardUnprotected,
				AppliedVersion:   1,
			}},
			[]v1alpha1.CloudflareTunnelListenerStatus{{
				Name:     "private",
				Exposure: v1alpha1.ExposurePrivate,
				Binding:  v1alpha1.ListenerBindingPodIP,
			}},
			nil,
		)).To(gomega.Succeed())

		// Move sole Private listener to reserved port 18000 (Accepted=False) and drain dataplane.
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		gw.Spec.Listeners[0].Port = 18000
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "dataplane-0", Namespace: f.gatewayKey.Namespace}})).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Namespace: f.gatewayKey.Namespace, Name: "dataplane-0"}, &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		// Pass 1: clears unprotected hostname while preserving PodIP in Status.Listeners.
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		acceptedCond := meta.FindStatusCondition(gw.Status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		gomega.Expect(acceptedCond).NotTo(gomega.BeNil())
		gomega.Expect(acceptedCond.Status).To(gomega.Equal(metav1.ConditionFalse))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Hostnames).To(gomega.BeEmpty())
		gomega.Expect(tunnel.Status.Listeners).To(gomega.Equal([]v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "private",
			Exposure: v1alpha1.ExposurePrivate,
			Binding:  v1alpha1.ListenerBindingPodIP,
		}}))

		// Pass 2 (unchanged): emits 0 status writes.
		counter := &tunnelStatusWriteCounterClient{Client: f.direct, tunnelName: tunnel.Name}
		f.reconciler.Client = counter
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(counter.writes.Load()).To(gomega.Equal(int64(0)))

		// Remove "private" from CloudflareTunnel.Spec.Listeners while Gateway stays Accepted=False.
		tunnel.Spec.Listeners = nil
		gomega.Expect(f.direct.Update(f.ctx, &tunnel)).To(gomega.Succeed())
		_, tunnelErr = f.tunnelReconciler.Reconcile(f.ctx, f.tunnelRequest)
		gomega.Expect(tunnelErr).NotTo(gomega.HaveOccurred())

		writesBeforeRemove := counter.writes.Load()
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners).To(gomega.BeEmpty(), "removing Private listener from Spec.Listeners must clear Status.Listeners even when Gateway stays Accepted=False")
		writesAfterClear := counter.writes.Load()
		gomega.Expect(writesAfterClear).To(gomega.Equal(writesBeforeRemove+2), "expected 1 condition write (Gen bump) + 1 data write clearing Status.Listeners")

		// Two subsequent unchanged reconciles emit 0 Tunnel status writes.
		for range 2 {
			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(counter.writes.Load()).To(gomega.Equal(writesAfterClear), "subsequent unchanged reconciles after clearing Status.Listeners must emit 0 writes")
		}
	})

	// #4723566864: During an in-place v0.5.0 upgrade on a wildcard Public listener
	// where base ("web") and carve-out ("web-public") shared 18080, keep the
	// shadow route on xDS port 18080 and "web-public: 18080" in Status.Listeners
	// while connector holds v1, while cloudflared targets ONLY the new port;
	// once connector ACKs v2 (Status.Hostnames drops "web-public"), a follow-up
	// reconcile removes ShadowOnly (403 on 18080), drops "web-public" from
	// Status.Listeners with 0 extra Cloudflare PUTs, and converges to 0 writes.
	ginkgo.It("Finding 4: upgrading v0.5.0 wildcard Public listener keeps legacy carve-out shadow on xDS until connector ACK without extra Cloudflare PUTs", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		gw.Spec.Listeners = []gatewayv1.Listener{{
			Name: "web", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		}}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())
		pathType := gatewayv1.PathMatchPathPrefix
		adminRule := gatewayv1.SectionName("admin")
		healthRule := gatewayv1.SectionName("health")
		homeRule := gatewayv1.SectionName("home")
		port := gatewayv1.PortNumber(8080)
		routeA := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-a", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Name:        &healthRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		}
		routeB := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-b", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"other.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &homeRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, routeA)).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, routeB)).To(gomega.Succeed())

		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app-a", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "route-a"},
					SectionName:                &adminRule,
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "app-a", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		for range 2 {
			_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
		}

		// Seed v0.5.0 Tunnel status (web + web-public both recorded on 18080) and connector holding v1.
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: acct.Name}, &acct)).To(gomega.Succeed())
		var audSecret corev1.Secret
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{
			Namespace: accessApplicationAUDNamespace,
			Name:      accessAUDSecretName(app, f.gatewayKey),
		}, &audSecret)).To(gomega.Succeed())
		appDigest := accessBindingDigest(ir.ProtectionDomain{
			AccessApplication: ns + "/app-a",
			Protected:         true,
			Access: &ir.AccessGuard{
				AUDs:       []string{string(audSecret.Data["aud"])},
				TeamName:   acct.Status.Verified.TeamName,
				AuthDomain: acct.Status.Verified.AuthDomain,
			},
		})
		appHash := sha256.Sum256([]byte(ns + "/app-a\x00app.example.com"))
		appPD := "web-access-" + ns + "-app-a-" + hex.EncodeToString(appHash[:4])
		f.remote.remoteVersion = 1
		f.prober.version = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayData(
			f.ctx, seedIR, &tunnel,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "v05-hash", Applied: 1, Remote: 1},
			[]v1alpha1.CloudflareTunnelHostnameStatus{
				{Hostname: "app.example.com", ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
				{Hostname: "app.example.com", ProtectionDomain: appPD, AccessApplication: ns + "/app-a", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				{Hostname: "other.example.com", ProtectionDomain: "web", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
			},
			[]v1alpha1.CloudflareTunnelListenerStatus{{
				Name:     "web",
				Exposure: v1alpha1.ExposurePublic,
				ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
					{Name: "web", EnvoyPort: 18080},
					{Name: "web-public", EnvoyPort: 18080},
				},
			}},
			nil,
		)).To(gomega.Succeed())

		inspectPort18080 := func() (hasHealthRoute bool, has403Block bool) {
			f.snapshots.publisher.mu.RLock()
			snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(snap).NotTo(gomega.BeNil(), "expected published xDS snapshot")
			var targetRoute string
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				if l.GetAddress().GetSocketAddress().GetPortValue() != 18080 {
					continue
				}
				for _, fc := range l.GetFilterChains() {
					for _, filter := range fc.GetFilters() {
						if filter.Name != "envoy.filters.network.http_connection_manager" {
							continue
						}
						var hcm hcmv3.HttpConnectionManager
						if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
							if rdsName := hcm.GetRds().GetRouteConfigName(); rdsName != "" {
								targetRoute = rdsName
							}
						}
					}
				}
			}
			gomega.Expect(targetRoute).NotTo(gomega.BeEmpty(), "expected listener on 18080")
			rc := snap.GetResources(resourcev3.RouteType)[targetRoute].(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				if !slices.Contains(vh.GetDomains(), "app.example.com") {
					continue
				}
				for _, route := range vh.GetRoutes() {
					if route.GetDirectResponse() != nil && route.GetDirectResponse().GetStatus() == 403 {
						has403Block = true
					}
					if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
						hasHealthRoute = true
					}
				}
			}
			return hasHealthRoute, has403Block
		}

		listenerPDPort := func(tObj *v1alpha1.CloudflareTunnel, pdName string) (int32, bool) {
			for _, ls := range tObj.Status.Listeners {
				if ls.Name != "web" {
					continue
				}
				for _, pd := range ls.ProtectionDomains {
					if pd.Name == pdName {
						return pd.EnvoyPort, true
					}
				}
			}
			return 0, false
		}

		// Pre-Envoy-ACK Reconcile: publishes ShadowOnly xDS snapshot on 18080,
		// emits 0 Cloudflare PUTs, leaves Status.Listeners untouched, and waits for Envoy ACK.
		preRes, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(preRes.RequeueAfter).To(gomega.Equal(programmedRequeue))
		gomega.Expect(f.remote.updates).To(gomega.Equal(0), "ShadowOnly migration must emit 0 Cloudflare PUTs before Envoy ACKs xDS snapshot")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners).To(gomega.Equal([]v1alpha1.CloudflareTunnelListenerStatus{{
			Name:     "web",
			Exposure: v1alpha1.ExposurePublic,
			ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web", EnvoyPort: 18080},
				{Name: "web-public", EnvoyPort: 18080},
			},
		}}), "Status.Listeners must remain untouched while waiting for Envoy ACK")
		cfgCondPre := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCondPre).NotTo(gomega.BeNil())
		gomega.Expect(cfgCondPre.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCondPre.Reason).To(gomega.Equal("Pending"))
		gomega.Expect(cfgCondPre.Message).To(gomega.ContainSubstring("Waiting for Envoy dataplane to acknowledge xDS snapshot before updating Cloudflare Tunnel ingress"))
		var gwPre gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gwPre)).To(gomega.Succeed())
		progPre := meta.FindStatusCondition(gwPre.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		gomega.Expect(progPre).NotTo(gomega.BeNil())
		gomega.Expect(progPre.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(progPre.Reason).To(gomega.Equal(string(gatewayv1.GatewayReasonPending)))
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())

		// Reconcile 1 & 2 after Envoy ACK while connector still holds v1:
		// xDS port 18080 must keep /health (no 403), Status.Listeners keeps web-public:18080,
		// and cloudflared puts only 1 config update targeting ONLY the new port.
		for range 2 {
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			hasHealth, has403 := inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeTrue(), "while connector holds v1, 18080 must keep /health shadow route")
			gomega.Expect(has403).To(gomega.BeFalse(), "while connector holds v1, 18080 must NOT 403 app.example.com")
		}
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "expected exactly 1 Cloudflare configuration update during v1 rollout")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		basePort, hasBasePD := listenerPDPort(&tunnel, "web")
		gomega.Expect(hasBasePD).To(gomega.BeTrue(), "Case A Status.Listeners must retain base web:18080")
		gomega.Expect(basePort).To(gomega.Equal(int32(18080)))
		_, hasLegacyPD := listenerPDPort(&tunnel, "web-public")
		gomega.Expect(hasLegacyPD).To(gomega.BeFalse(), "Case A Status.Listeners must omit duplicate ShadowOnly web-public when base web already records 18080")

		// Verify Case B (no base domain) retains web-public:18080 in desiredTunnelListeners
		// until post-ACK cleanup.
		caseBDomains := []ir.ProtectionDomain{
			{Name: "web-public-ba7765d5", ListenerName: "web", Exposure: ir.ExposurePublic, EnvoyPort: 54598},
			{Name: "web-public", ListenerName: "web", Exposure: ir.ExposurePublic, EnvoyPort: 18080, ShadowOnly: true},
		}
		caseBStatus := tunnelListenerStatus("web", ir.ExposurePublic, "", caseBDomains)
		gomega.Expect(caseBStatus.ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
			Name: "web-public", EnvoyPort: 18080,
		}))

		// Connector ACKs v2: Reconcile 3 promotes ConfigApplied=True and drops legacy web-public from Status.Hostnames.
		f.prober.version = 2
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())

		// Follow-up Reconcile 4 sees web-public absent from Status.Hostnames -> removes ShadowOnly
		// (18080 switches to 403 for app.example.com), drops web-public from Status.Listeners, 0 extra Cloudflare PUTs.
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "removing ShadowOnly post-ACK must cause 0 extra Cloudflare PUTs")
		hasHealth, has403 := inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse(), "post-ACK 18080 must remove /health shadow route")
		gomega.Expect(has403).To(gomega.BeTrue(), "post-ACK 18080 must enforce 403 for app.example.com")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		_, hasLegacyPD = listenerPDPort(&tunnel, "web-public")
		gomega.Expect(hasLegacyPD).To(gomega.BeFalse(), "post-ACK Status.Listeners must drop legacy web-public")

		// Steady-state Reconcile 5 emits 0 writes and 0 Cloudflare PUTs.
		counter := &tunnelStatusWriteCounterClient{Client: f.direct, tunnelName: tunnel.Name}
		f.reconciler.Client = counter
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(counter.writes.Load()).To(gomega.Equal(int64(0)))
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
	})

	// #4723566864 (256-domain Case A boundary + pre-PUT representability guard):
	// Case A with 256 live domains (127 split hosts = 254 + 1 protected-only = 255
	// + 1 base = 256) + legacy web-public:18080 must NOT exceed MaxItems=256 in
	// Status.Listeners, keeps shadow on 18080 across pre-ACK passes, converges
	// post-ACK with 0 extra Cloudflare PUTs, and >256 live domains fails pre-PUT
	// with 0 remote UpdateTunnelConfiguration calls.
	type caseA256Setup struct {
		f                  *qa92Fixture
		tunnel             v1alpha1.CloudflareTunnel
		protOnlyRoute      *gatewayv1.HTTPRoute
		inspectS000On18080 func() (hasHealthRoute bool, has403Block bool)
	}
	setupCaseA256 := func() caseA256Setup {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		gw.Spec.Listeners = []gatewayv1.Listener{{
			Name: "web", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		}}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		pathType := gatewayv1.PathMatchPathPrefix
		adminRule := gatewayv1.SectionName("admin")
		healthRule := gatewayv1.SectionName("health")
		port := gatewayv1.PortNumber(8080)

		// 127 split hosts across 8 HTTPRoutes (maxItems=16 each) -> 254 live domains.
		targetRefs := make([]gatewayv1.LocalPolicyTargetReferenceWithSectionName, 0, 9)
		splitHosts := make([]string, 0, 127)
		for chunk := range 8 {
			count := 16
			if chunk == 7 {
				count = 15
			}
			hostnames := make([]gatewayv1.Hostname, 0, count)
			for j := range count {
				h := fmt.Sprintf("s%03d.example.com", chunk*16+j)
				hostnames = append(hostnames, gatewayv1.Hostname(h))
				splitHosts = append(splitHosts, h)
			}
			routeName := fmt.Sprintf("split-%d", chunk)
			route := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: routeName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(int64(chunk+1), 0))},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
					Hostnames:       hostnames,
					Rules: []gatewayv1.HTTPRouteRule{
						{
							Name:        &adminRule,
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
						},
						{
							Name:        &healthRule,
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
						},
					},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, route)).To(gomega.Succeed())
			targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(routeName)},
				SectionName:                &adminRule,
			})
		}

		// +1 protected-only host -> 255 live domains.
		protOnlyHost := "ponly.example.com"
		protOnlyRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "prot-only", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(20, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
				Hostnames:       []gatewayv1.Hostname{gatewayv1.Hostname(protOnlyHost)},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &adminRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, protOnlyRoute)).To(gomega.Succeed())
		targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "prot-only"},
			SectionName:                &adminRule,
		})

		// Wildcard base listener ("web", *.example.com) contributes the 256th live
		// ProtectionDomain and 256th TunnelHostname without needing an extra route.

		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app-256", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: acct.Name},
				Type:        v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs:  targetRefs,
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "app-256", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		for range 2 {
			_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
		}

		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: acct.Name}, &acct)).To(gomega.Succeed())
		var audSecret corev1.Secret
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{
			Namespace: accessApplicationAUDNamespace,
			Name:      accessAUDSecretName(app, f.gatewayKey),
		}, &audSecret)).To(gomega.Succeed())
		appDigest := accessBindingDigest(ir.ProtectionDomain{
			AccessApplication: ns + "/app-256",
			Protected:         true,
			Access: &ir.AccessGuard{
				AUDs:       []string{string(audSecret.Data["aud"])},
				TeamName:   acct.Status.Verified.TeamName,
				AuthDomain: acct.Status.Verified.AuthDomain,
			},
		})

		// Pre-upgrade v0.5.0 seed: s000.example.com legacy carve-out on web-public:18080 alongside base web:18080.
		seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
		appHashFor := func(h string) string {
			sum := sha256.Sum256([]byte(ns + "/app-256\x00" + h))
			return "web-access-" + ns + "-app-256-" + hex.EncodeToString(sum[:4])
		}
		pubHashFor := func(h string) string {
			sum := sha256.Sum256([]byte("public\x00" + h))
			return "web-public-" + hex.EncodeToString(sum[:4])
		}
		for idx, h := range splitHosts {
			pubPD := pubHashFor(h)
			if idx == 0 {
				pubPD = "web-public"
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-256", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
		}
		seedHostnames = append(seedHostnames,
			v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-256", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			v1alpha1.CloudflareTunnelHostnameStatus{Hostname: "*.example.com", ProtectionDomain: "web", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
		)

		f.remote.remoteVersion = 1
		f.prober.version = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayData(
			f.ctx, seedIR, &tunnel,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "v05-hash", Applied: 1, Remote: 1},
			seedHostnames,
			[]v1alpha1.CloudflareTunnelListenerStatus{{
				Name:     "web",
				Exposure: v1alpha1.ExposurePublic,
				ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
					{Name: "web", EnvoyPort: 18080},
					{Name: "web-public", EnvoyPort: 18080},
				},
			}},
			nil,
		)).To(gomega.Succeed())

		inspectS000On18080 := func() (hasHealthRoute bool, has403Block bool) {
			f.snapshots.publisher.mu.RLock()
			snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(snap).NotTo(gomega.BeNil())
			var targetRoute string
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				if l.GetAddress().GetSocketAddress().GetPortValue() != 18080 {
					continue
				}
				for _, fc := range l.GetFilterChains() {
					for _, filter := range fc.GetFilters() {
						if filter.Name != "envoy.filters.network.http_connection_manager" {
							continue
						}
						var hcm hcmv3.HttpConnectionManager
						if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
							if rdsName := hcm.GetRds().GetRouteConfigName(); rdsName != "" {
								targetRoute = rdsName
							}
						}
					}
				}
			}
			gomega.Expect(targetRoute).NotTo(gomega.BeEmpty())
			rc := snap.GetResources(resourcev3.RouteType)[targetRoute].(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				if !slices.Contains(vh.GetDomains(), "s000.example.com") {
					continue
				}
				for _, route := range vh.GetRoutes() {
					if route.GetDirectResponse() != nil && route.GetDirectResponse().GetStatus() == 403 {
						has403Block = true
					}
					if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
						hasHealthRoute = true
					}
				}
			}
			return hasHealthRoute, has403Block
		}
		return caseA256Setup{f: f, tunnel: tunnel, protOnlyRoute: protOnlyRoute, inspectS000On18080: inspectS000On18080}
	}

	ginkgo.It("Finding 4B: 256 live-domain Case A boundary succeeds with 1 PUT and 257 domains blocks pre-PUT", func() {
		setup := setupCaseA256()
		f := setup.f
		ns := f.gatewayKey.Namespace
		tunnel := setup.tunnel
		protOnlyRoute := setup.protOnlyRoute
		inspectS000On18080 := setup.inspectS000On18080

		// Pre-Envoy-ACK pass emits 0 PUTs; then Reconcile 1 & 2 while connector holds v1:
		// Must succeed without hitting 256 MaxItems rejection, emitting 1 Cloudflare PUT (Desired==2)
		// and keeping s000.example.com /health shadow active on 18080 across both pre-ACK passes.
		assertPreEnvoyACKShadowHold(f)
		for range 2 {
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			hasHealth, has403 := inspectS000On18080()
			gomega.Expect(hasHealth).To(gomega.BeTrue(), "256-domain Case A pre-ACK pass must keep s000 /health on 18080")
			gomega.Expect(has403).To(gomega.BeFalse(), "256-domain Case A pre-ACK pass must not 403 s000")
		}
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "exact 256-domain boundary must emit exactly 1 remote PUT")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.Listeners).To(gomega.HaveLen(1))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))

		// Connector ACKs v2 -> follow-up drops shadow with 0 extra PUTs and 403s legacy 18080.
		f.prober.version = 2
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "post-ACK cleanup must cause 0 extra Cloudflare PUTs")
		hasHealth, has403 := inspectS000On18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse())
		gomega.Expect(has403).To(gomega.BeTrue())

		// Exceeding 256 live domains (add 1 extra protected host -> 257 domains) must fail
		// pre-PUT representability guard with 0 remote UpdateTunnelConfiguration calls.
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "prot-only"}, protOnlyRoute)).To(gomega.Succeed())
		protOnlyRoute.Spec.Hostnames = append(protOnlyRoute.Spec.Hostnames, "overflow-257.example.com")
		gomega.Expect(f.direct.Update(f.ctx, protOnlyRoute)).To(gomega.Succeed())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("exceeds maximum 256")))
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "257-domain config must be blocked pre-PUT (0 extra UpdateTunnelConfiguration calls)")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgApplied := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgApplied).NotTo(gomega.BeNil())
		gomega.Expect(cfgApplied.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgApplied.Reason).To(gomega.Equal("ConfigurationError"))
	})

	// Case B at exact 256 live-domain boundary (no literal "web" base domain):
	// 127 split hosts (254) + 1 protected-only (255) + 1 protected wildcard *.example.com (256)
	// + legacy web-public:18080 must retain web-public:18080 in Status.Listeners by temporarily
	// deferring the trailing new unprotected carve-out status row (255 live + 1 shadow = 256),
	// keep s000 /health reachable on 18080 across Pass 1 & Pass 2 while connector holds v1,
	// keep all 256 dedicated ports deterministic (0 extra Cloudflare PUTs), and post-ACK drop
	// web-public, restore all 256 live domains in Status.Listeners, 403 18080, and converge to 0 writes.
	type caseB256Setup struct {
		f              *qa92Fixture
		tunnel         v1alpha1.CloudflareTunnel
		splitHosts     []string
		pubHashFor     func(string) string
		appHashFor     func(string) string
		inspectHostOn  func(port uint32, host string) (hasListener bool, hasHealthRoute bool, has403Block bool)
		findEnvoyPort  func(host string) (int32, bool)
		listenerPDPort func(tObj *v1alpha1.CloudflareTunnel, pdName string) (int32, bool)
	}
	setupCaseB256WithHosts := func(hostOverrides map[int]string, seedFn func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus)) caseB256Setup {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		gw.Spec.Listeners = []gatewayv1.Listener{{
			Name: "web", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		}}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		pathType := gatewayv1.PathMatchPathPrefix
		adminRule := gatewayv1.SectionName("admin")
		healthRule := gatewayv1.SectionName("health")
		wildRule := gatewayv1.SectionName("wild")
		port := gatewayv1.PortNumber(8080)

		targetRefs := make([]gatewayv1.LocalPolicyTargetReferenceWithSectionName, 0, 10)
		splitHosts := make([]string, 0, 127)
		for chunk := range 8 {
			count := 16
			if chunk == 7 {
				count = 15
			}
			hostnames := make([]gatewayv1.Hostname, 0, count)
			for j := range count {
				idx := chunk*16 + j
				h := fmt.Sprintf("s%03d.example.com", idx)
				if override, ok := hostOverrides[idx]; ok {
					h = override
				}
				hostnames = append(hostnames, gatewayv1.Hostname(h))
				splitHosts = append(splitHosts, h)
			}
			routeName := fmt.Sprintf("split-%d", chunk)
			route := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: routeName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(int64(chunk+1), 0))},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
					Hostnames:       hostnames,
					Rules: []gatewayv1.HTTPRouteRule{
						{
							Name:        &adminRule,
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
						},
						{
							Name:        &healthRule,
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
						},
					},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, route)).To(gomega.Succeed())
			targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(routeName)},
				SectionName:                &adminRule,
			})
		}

		protOnlyHost := "ponly.example.com"
		protOnlyRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "prot-only", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(20, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
				Hostnames:       []gatewayv1.Hostname{gatewayv1.Hostname(protOnlyHost)},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &adminRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, protOnlyRoute)).To(gomega.Succeed())
		targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "prot-only"},
			SectionName:                &adminRule,
		})

		wildRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "wild-protected", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(21, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
				Hostnames:       []gatewayv1.Hostname{wildHost},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &wildRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, wildRoute)).To(gomega.Succeed())
		targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "wild-protected"},
			SectionName:                &wildRule,
		})

		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app-caseb", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: acct.Name},
				Type:        v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs:  targetRefs,
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "app-caseb", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		for range 2 {
			_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
		}

		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: acct.Name}, &acct)).To(gomega.Succeed())
		var audSecret corev1.Secret
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{
			Namespace: accessApplicationAUDNamespace,
			Name:      accessAUDSecretName(app, f.gatewayKey),
		}, &audSecret)).To(gomega.Succeed())
		appDigest := accessBindingDigest(ir.ProtectionDomain{
			AccessApplication: ns + "/app-caseb",
			Protected:         true,
			Access: &ir.AccessGuard{
				AUDs:       []string{string(audSecret.Data["aud"])},
				TeamName:   acct.Status.Verified.TeamName,
				AuthDomain: acct.Status.Verified.AuthDomain,
			},
		})

		appHashFor := func(h string) string {
			sum := sha256.Sum256([]byte(ns + "/app-caseb\x00" + h))
			return "web-access-" + ns + "-app-caseb-" + hex.EncodeToString(sum[:4])
		}
		pubHashFor := func(h string) string {
			sum := sha256.Sum256([]byte("public\x00" + h))
			return "web-public-" + hex.EncodeToString(sum[:4])
		}

		seedHostnames, seedPDs := seedFn(ns, splitHosts, protOnlyHost, string(wildHost), appDigest, pubHashFor, appHashFor)

		f.remote.remoteVersion = 1
		f.prober.version = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayData(
			f.ctx, seedIR, &tunnel,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "v05-caseb-hash", Applied: 1, Remote: 1},
			seedHostnames,
			[]v1alpha1.CloudflareTunnelListenerStatus{{
				Name:              "web",
				Exposure:          v1alpha1.ExposurePublic,
				ProtectionDomains: seedPDs,
			}},
			nil,
		)).To(gomega.Succeed())

		inspectHostOn := func(targetPort uint32, host string) (hasListener bool, hasHealthRoute bool, has403Block bool) {
			f.snapshots.publisher.mu.RLock()
			snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(snap).NotTo(gomega.BeNil())
			var targetRoute string
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				if l.GetAddress().GetSocketAddress().GetPortValue() != targetPort {
					continue
				}
				for _, fc := range l.GetFilterChains() {
					for _, filter := range fc.GetFilters() {
						if filter.Name != "envoy.filters.network.http_connection_manager" {
							continue
						}
						var hcm hcmv3.HttpConnectionManager
						if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
							if rdsName := hcm.GetRds().GetRouteConfigName(); rdsName != "" {
								targetRoute = rdsName
							}
						}
					}
				}
			}
			if targetRoute == "" {
				return false, false, false
			}
			rc := snap.GetResources(resourcev3.RouteType)[targetRoute].(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				if !slices.Contains(vh.GetDomains(), host) {
					continue
				}
				for _, route := range vh.GetRoutes() {
					if route.GetDirectResponse() != nil && route.GetDirectResponse().GetStatus() == 403 {
						has403Block = true
					}
					if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
						hasHealthRoute = true
					}
				}
			}
			return true, hasHealthRoute, has403Block
		}
		findEnvoyPort := func(host string) (int32, bool) {
			f.snapshots.publisher.mu.RLock()
			snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(snap).NotTo(gomega.BeNil())
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				portVal := int32(l.GetAddress().GetSocketAddress().GetPortValue())
				if portVal == 18080 {
					continue
				}
				for _, fc := range l.GetFilterChains() {
					for _, filter := range fc.GetFilters() {
						if filter.Name != "envoy.filters.network.http_connection_manager" {
							continue
						}
						var hcm hcmv3.HttpConnectionManager
						if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
							rdsName := hcm.GetRds().GetRouteConfigName()
							if rdsName == "" {
								continue
							}
							rc := snap.GetResources(resourcev3.RouteType)[rdsName].(*routev3.RouteConfiguration)
							for _, vh := range rc.GetVirtualHosts() {
								if slices.Contains(vh.GetDomains(), host) {
									for _, route := range vh.GetRoutes() {
										if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
											return portVal, true
										}
									}
								}
							}
						}
					}
				}
			}
			return 0, false
		}
		listenerPDPort := func(tObj *v1alpha1.CloudflareTunnel, pdName string) (int32, bool) {
			for _, ls := range tObj.Status.Listeners {
				if ls.Name != "web" {
					continue
				}
				for _, pd := range ls.ProtectionDomains {
					if pd.Name == pdName {
						return pd.EnvoyPort, true
					}
				}
			}
			return 0, false
		}
		return caseB256Setup{
			f: f, tunnel: tunnel, splitHosts: splitHosts, pubHashFor: pubHashFor, appHashFor: appHashFor,
			inspectHostOn: inspectHostOn, findEnvoyPort: findEnvoyPort, listenerPDPort: listenerPDPort,
		}
	}
	setupCaseB256 := func(seedFn func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus)) caseB256Setup {
		return setupCaseB256WithHosts(nil, seedFn)
	}

	ginkgo.It("Finding 4C: Case B 256 live-domain boundary retains shadow across v1 rollout and restores 256 live rows post-ACK", func() {
		ctx := setupCaseB256(func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				// Leave s126 unapplied (not in Status.Hostnames) like a newly added split route during v0.5.0 upgrade;
				// s000 was on legacy web-public:18080 and s001..s125 were already migrated to web-public-<hash>.
				if idx < len(splitHosts)-1 {
					pubPD := pubHashFor(h)
					if idx == 0 {
						pubPD = "web-public"
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{{Name: "web-public", EnvoyPort: 18080}}
		})
		f := ctx.f
		tunnel := ctx.tunnel

		// Pass 0 waits for Envoy ACK with 0 PUTs; Pass 1 & Pass 2 while connector holds v1:
		assertPreEnvoyACKShadowHold(f)
		for pass := 1; pass <= 2; pass++ {
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			hasListener, hasHealth, has403 := ctx.inspectHostOn(18080, "s000.example.com")
			gomega.Expect(hasListener).To(gomega.BeTrue(), fmt.Sprintf("Case B pass %d must keep legacy 18080 listener", pass))
			gomega.Expect(hasHealth).To(gomega.BeTrue(), fmt.Sprintf("Case B pass %d must keep s000 /health on 18080", pass))
			gomega.Expect(has403).To(gomega.BeFalse(), fmt.Sprintf("Case B pass %d must not 403 s000", pass))

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.Listeners).To(gomega.HaveLen(1))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: "web-public", EnvoyPort: 18080,
			}), fmt.Sprintf("Case B pass %d must retain web-public:18080 in Status.Listeners", pass))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web")))
		}
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "Case B 256-domain pre-ACK passes must emit exactly 1 remote PUT")
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))

		f.prober.version = 2
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "post-ACK cleanup and 256-row restoration must cause 0 extra Cloudflare PUTs")
		hasListener, hasHealth, _ := ctx.inspectHostOn(18080, "s000.example.com")
		gomega.Expect(hasListener).To(gomega.BeFalse(), "post-ACK Case B has no base domain so legacy 18080 listener must be removed")
		gomega.Expect(hasHealth).To(gomega.BeFalse())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners).To(gomega.HaveLen(1))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web-public")))

		counter := &tunnelStatusWriteCounterClient{Client: f.direct, tunnelName: tunnel.Name}
		f.reconciler.Client = counter
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(counter.writes.Load()).To(gomega.Equal(int64(0)))
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
	})

	ginkgo.It("Finding 4D-1: colliding retired reservation prevents deferring affected carve-out and avoids Pass 2 port shift", func() {
		var retiredPort int32
		var lastHost, lastPD string
		ctx := setupCaseB256(func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			lastHost = splitHosts[len(splitHosts)-1]
			lastPD = pubHashFor(lastHost)
			sum := sha256.Sum256([]byte("web\x00" + lastPD))
			retiredPort = 18080 + int32(binary.BigEndian.Uint32(sum[:4])%40000)

			// Leave s125 & s126 unapplied (s126 collides with retired web-public-629f8bd4 on retiredPort;
			// s125 is safely deferrable so Status.Listeners stays at 256 with s126 kept on its Pass 1 port).
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				if idx < len(splitHosts)-2 {
					pubPD := pubHashFor(h)
					if idx == 0 {
						pubPD = "web-public"
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18080},
				{Name: "web-public-629f8bd4", EnvoyPort: retiredPort},
			}
		})
		f := ctx.f
		tunnel := ctx.tunnel

		// Pass 0 waits for Envoy ACK with 0 PUTs; Pass 1: retired web-public-629f8bd4 blocks retiredPort -> s126 allocates non-default port (!= retiredPort).
		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		pass1Port, ok := ctx.findEnvoyPort(lastHost)
		gomega.Expect(ok).To(gomega.BeTrue())
		gomega.Expect(pass1Port).NotTo(gomega.Equal(retiredPort), "retired reservation must force s126 off retiredPort")

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		recordedPort, ok := ctx.listenerPDPort(&tunnel, lastPD)
		gomega.Expect(ok).To(gomega.BeTrue(), "Pass 1 must NOT defer s126 because its port depended on retired web-public-629f8bd4")
		gomega.Expect(recordedPort).To(gomega.Equal(pass1Port))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
			Name: "web-public", EnvoyPort: 18080,
		}))

		// Pass 2 (v1): s126 keeps pass1Port (must NOT shift back to retiredPort!) -> 0 extra PUTs.
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		pass2Port, ok := ctx.findEnvoyPort(lastHost)
		gomega.Expect(ok).To(gomega.BeTrue())
		gomega.Expect(pass2Port).To(gomega.Equal(pass1Port), "Pass 2 must NOT shift s126 to retiredPort")
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "Colliding retired reservation must emit exactly 1 remote PUT across Pass 1 & 2")

		// Post-ACK restores all 256 live rows cleanly with 0 extra PUTs.
		f.prober.version = 2
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web-public")))
	})

	ginkgo.It("Finding 4D-2: pinned applied v1 carve-out in Status.Hostnames is never deferred across rollout", func() {
		var pinnedPort int32
		var lastHost, lastPD string
		ctx := setupCaseB256(func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			lastHost = splitHosts[len(splitHosts)-1]
			lastPD = pubHashFor(lastHost)
			sum := sha256.Sum256([]byte("web\x00" + lastPD))
			pinnedPort = 18080 + int32(binary.BigEndian.Uint32(sum[:4])%40000) + 17

			// s126 IS already applied in Status.Hostnames and pinned on non-hash pinnedPort in Status.Listeners;
			// s125 is unapplied, so s125 is deferred while s126 stays pinned across Pass 1 & Pass 2.
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				if idx != len(splitHosts)-2 {
					pubPD := pubHashFor(h)
					if idx == 0 {
						pubPD = "web-public"
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18080},
				{Name: lastPD, EnvoyPort: pinnedPort},
			}
		})
		f := ctx.f
		tunnel := ctx.tunnel

		assertPreEnvoyACKShadowHold(f)
		for pass := 1; pass <= 2; pass++ {
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			hasPinned, hasHealth, _ := ctx.inspectHostOn(uint32(pinnedPort), lastHost)
			gomega.Expect(hasPinned).To(gomega.BeTrue(), fmt.Sprintf("pass %d must keep Envoy socket on pinnedPort", pass))
			gomega.Expect(hasHealth).To(gomega.BeTrue(), fmt.Sprintf("pass %d must serve s126 /health on pinnedPort", pass))

			hasLegacy, s000Health, _ := ctx.inspectHostOn(18080, "s000.example.com")
			gomega.Expect(hasLegacy).To(gomega.BeTrue())
			gomega.Expect(s000Health).To(gomega.BeTrue())

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			recordedPort, ok := ctx.listenerPDPort(&tunnel, lastPD)
			gomega.Expect(ok).To(gomega.BeTrue(), fmt.Sprintf("pass %d must never defer applied v1 carve-out %s", pass, lastPD))
			gomega.Expect(recordedPort).To(gomega.Equal(pinnedPort))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: "web-public", EnvoyPort: 18080,
			}))
		}
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "Pinned v1 carve-out must emit exactly 1 remote PUT across Pass 1 & 2")

		// Post-ACK restores all 256 live rows with s126 still on pinnedPort and 0 extra PUTs.
		f.prober.version = 2
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		recordedPort, ok := ctx.listenerPDPort(&tunnel, lastPD)
		gomega.Expect(ok).To(gomega.BeTrue())
		gomega.Expect(recordedPort).To(gomega.Equal(pinnedPort))
	})

	ginkgo.It("Finding 4D-3: non-deferrable Case B 256 rejects pre-PUT with ConfigurationError and 0 PUTs", func() {
		ctx := setupCaseB256(func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			// 256 Status.Hostnames rows (CRD MaxItems=256): s001..s126 unprotected carve-outs + all 129
			// Protected domains are pinned in Status.Hostnames (appliedDomains), while s000's new
			// web-public-<hash> (the only unapplied carve-out) collides with retired web-public-629f8bd4
			// on its hash port so zero live domains can be safely deferred.
			s000PD := pubHashFor(splitHosts[0])
			sum := sha256.Sum256([]byte("web\x00" + s000PD))
			retiredS000Port := 18080 + int32(binary.BigEndian.Uint32(sum[:4])%40000)

			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				pubPD := pubHashFor(h)
				if idx == 0 {
					pubPD = "web-public"
				}
				seedHostnames = append(seedHostnames,
					v1alpha1.CloudflareTunnelHostnameStatus{Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
					v1alpha1.CloudflareTunnelHostnameStatus{Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				)
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18080},
				{Name: "web-public-629f8bd4", EnvoyPort: retiredS000Port},
			}
		})
		f := ctx.f
		var tunnel v1alpha1.CloudflareTunnel

		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("cannot retain legacy shadow domain")))
		gomega.Expect(f.remote.updates).To(gomega.Equal(0), "non-deferrable 256 Case B must block pre-PUT (0 UpdateTunnelConfiguration calls)")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgApplied := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgApplied).NotTo(gomega.BeNil())
		gomega.Expect(cfgApplied.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgApplied.Reason).To(gomega.Equal("ConfigurationError"))
	})

	ginkgo.It("Finding 4D-4: Case B deferral accounts for pre-partition takeBase port allocation", func() {
		var baseHashPort int32
		var tpvbHost, tpvbPD string
		ctx := setupCaseB256WithHosts(map[int]string{126: "tpvb.example.com"}, func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			tpvbHost = splitHosts[len(splitHosts)-1]
			tpvbPD = pubHashFor(tpvbHost)
			baseSum := sha256.Sum256([]byte("web\x00web"))
			baseHashPort = 18080 + int32(binary.BigEndian.Uint32(baseSum[:4])%40000)

			// Leave s125 & tpvb unapplied; pending checkpoint holds tpvbPD on baseHashPort (21348).
			// Deferring tpvb would let Pass 2 translateListeners takeBase("web") claim 21348 and shift tpvb to 21349.
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				if idx < len(splitHosts)-2 {
					pubPD := pubHashFor(h)
					if idx == 0 {
						pubPD = "web-public"
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18080},
				{Name: tpvbPD, EnvoyPort: baseHashPort},
			}
		})
		f := ctx.f
		tunnel := ctx.tunnel

		assertPreEnvoyACKShadowHold(f)
		for pass := 1; pass <= 2; pass++ {
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			hasLegacy, s000Health, _ := ctx.inspectHostOn(18080, "s000.example.com")
			gomega.Expect(hasLegacy).To(gomega.BeTrue())
			gomega.Expect(s000Health).To(gomega.BeTrue())

			tpvbEnvoyPort, ok := ctx.findEnvoyPort(tpvbHost)
			gomega.Expect(ok).To(gomega.BeTrue())
			gomega.Expect(tpvbEnvoyPort).To(gomega.Equal(baseHashPort), fmt.Sprintf("pass %d must keep tpvb on %d instead of losing it to takeBase", pass, baseHashPort))

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			recordedPort, ok := ctx.listenerPDPort(&tunnel, tpvbPD)
			gomega.Expect(ok).To(gomega.BeTrue(), fmt.Sprintf("pass %d must keep %s recorded in Status.Listeners so takeBase cannot steal %d", pass, tpvbPD, baseHashPort))
			gomega.Expect(recordedPort).To(gomega.Equal(baseHashPort))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: "web-public", EnvoyPort: 18080,
			}))
		}
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "pre-partition takeBase collision must emit exactly 1 remote PUT across Pass 1 & 2")

		f.prober.version = 2
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web-public")))
	})

	ginkgo.It("Finding 4D-5: deficit=2 backtracking skips non-greedy tail blocker and defers reconstructible pair", func() {
		webHash := sha256.Sum256([]byte("web"))
		disambigLegacyPD := "web-public-" + hex.EncodeToString(webHash[:4])
		var tb9yHost, tclbHost, tcqxHost string
		var tb9yPD, tclbPD, tcqxPD string
		var tcqxHashPort int32

		ctx := setupCaseB256WithHosts(map[int]string{
			124: "tb9y.example.com",
			125: "tclb.example.com",
			126: "tcqx.example.com",
		}, func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			tb9yHost = splitHosts[124]
			tclbHost = splitHosts[125]
			tcqxHost = splitHosts[126]
			tb9yPD = pubHashFor(tb9yHost)
			tclbPD = pubHashFor(tclbHost)
			tcqxPD = pubHashFor(tcqxHost)
			tcqxSum := sha256.Sum256([]byte("web\x00" + tcqxPD))
			tcqxHashPort = 18080 + int32(binary.BigEndian.Uint32(tcqxSum[:4])%40000)

			// Seed two legacy shadows (s000 -> web-public:18080, s001 -> disambigLegacyPD:18081),
			// pin all 253 other live domains in Status.Hostnames (255 rows <= 256 MaxItems) so ONLY
			// (tb9y, tclb, tcqx) are unapplied candidates, and seed tcqx at tcqxHashPort in Status.Listeners.
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				if idx < 124 {
					switch idx {
					case 0:
						seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
							Hostname: h, ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
						})
					case 1:
						seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
							Hostname: h, ProtectionDomain: disambigLegacyPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
						})
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubHashFor(h), Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18080},
				{Name: disambigLegacyPD, EnvoyPort: 18081},
				{Name: tcqxPD, EnvoyPort: tcqxHashPort},
			}
		})
		f := ctx.f
		tunnel := ctx.tunnel

		assertPreEnvoyACKShadowHold(f)
		for pass := 1; pass <= 2; pass++ {
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())

			hasL1, hasH1, _ := ctx.inspectHostOn(18080, "s000.example.com")
			gomega.Expect(hasL1).To(gomega.BeTrue())
			gomega.Expect(hasH1).To(gomega.BeTrue())
			hasL2, hasH2, _ := ctx.inspectHostOn(18081, "s001.example.com")
			gomega.Expect(hasL2).To(gomega.BeTrue())
			gomega.Expect(hasH2).To(gomega.BeTrue())

			pTb9y, ok1 := ctx.findEnvoyPort(tb9yHost)
			pTclb, ok2 := ctx.findEnvoyPort(tclbHost)
			pTcqx, ok3 := ctx.findEnvoyPort(tcqxHost)
			gomega.Expect(ok1 && ok2 && ok3).To(gomega.BeTrue())
			gomega.Expect(pTcqx).To(gomega.Equal(tcqxHashPort))
			gomega.Expect(pTb9y).To(gomega.Equal(tcqxHashPort + 1))
			gomega.Expect(pTclb).To(gomega.Equal(tcqxHashPort + 2))

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: "web-public", EnvoyPort: 18080,
			}))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: disambigLegacyPD, EnvoyPort: 18081,
			}))
			recordedTcqx, hasTcqx := ctx.listenerPDPort(&tunnel, tcqxPD)
			gomega.Expect(hasTcqx).To(gomega.BeTrue(), fmt.Sprintf("pass %d must retain %s on %d instead of greedy tail deferral", pass, tcqxPD, tcqxHashPort))
			gomega.Expect(recordedTcqx).To(gomega.Equal(tcqxHashPort))
			_, hasTb9y := ctx.listenerPDPort(&tunnel, tb9yPD)
			_, hasTclb := ctx.listenerPDPort(&tunnel, tclbPD)
			gomega.Expect(hasTb9y).To(gomega.BeFalse())
			gomega.Expect(hasTclb).To(gomega.BeFalse())
		}
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "deficit=2 backtracking must emit exactly 1 remote PUT across Pass 1 & 2")

		f.prober.version = 2
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web-public")))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", disambigLegacyPD)))
	})

	ginkgo.It("Finding 4D-6: disambiguated carve-out replays raw pre-rename name and rejects unrecoverable plans before xDS SetSnapshot", func() {
		webHash := sha256.Sum256([]byte("web"))
		disambigLegacyPD := "web-public-" + hex.EncodeToString(webHash[:4])
		tpvbRawPD := "web-public-5134f5ea"
		tpvbRenamedPD := tpvbRawPD + "-" + hex.EncodeToString(webHash[:4])
		renamedHashPort := gatewayapi.PublicDomainHashPort("web", tpvbRenamedPD)

		setupDisambiguatedCaseB := func(seedExtraPD []v1alpha1.CloudflareProtectionDomainStatus) (*qa92Fixture, v1alpha1.CloudflareTunnel, func(string) string, func(uint32, string) (bool, bool, bool), func(string) (int32, bool), func(*v1alpha1.CloudflareTunnel, string) (int32, bool)) {
			f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
			ns := f.gatewayKey.Namespace

			var tunnel v1alpha1.CloudflareTunnel
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			var acct v1alpha1.CloudflareAccount
			gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
			acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
			acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
			acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
			acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
				Namespaces: v1alpha1.BackendNamespaceSame,
				Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
			}
			gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

			var gw gatewayv1.Gateway
			gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
			wildHost := gatewayv1.Hostname("*.example.com")
			siblingHost := gatewayv1.Hostname("sibling.example.com")
			gw.Spec.Listeners = []gatewayv1.Listener{
				{Name: "web", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType},
				{
					Name: gatewayv1.SectionName(tpvbRawPD), Hostname: &siblingHost, Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
				},
			}
			gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
			}
			gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

			pathType := gatewayv1.PathMatchPathPrefix
			adminRule := gatewayv1.SectionName("admin")
			healthRule := gatewayv1.SectionName("health")
			wildRule := gatewayv1.SectionName("wild")
			port := gatewayv1.PortNumber(8080)

			// 126 split hosts (s000..s124 + tpvb) = 252 + 2 ponly = 254 + 1 wildcard = 255 live domains on "web",
			// +1 on sibling HTTPS listener ("sibling.other.test") = 256 Status.Hostnames total.
			targetRefs := make([]gatewayv1.LocalPolicyTargetReferenceWithSectionName, 0, 12)
			splitHosts := make([]string, 0, 126)
			for chunk := range 8 {
				count := 16
				if chunk == 7 {
					count = 14
				}
				hostnames := make([]gatewayv1.Hostname, 0, count)
				for j := range count {
					idx := chunk*16 + j
					h := fmt.Sprintf("s%03d.example.com", idx)
					if idx == 125 {
						h = "tpvb.example.com"
					}
					hostnames = append(hostnames, gatewayv1.Hostname(h))
					splitHosts = append(splitHosts, h)
				}
				routeName := fmt.Sprintf("split-%d", chunk)
				route := &gatewayv1.HTTPRoute{
					ObjectMeta: metav1.ObjectMeta{Name: routeName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(int64(chunk+1), 0))},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name), SectionName: new(gatewayv1.SectionName("web"))}}},
						Hostnames:       hostnames,
						Rules: []gatewayv1.HTTPRouteRule{
							{
								Name:        &adminRule,
								Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
								BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
							},
							{
								Name:        &healthRule,
								Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
								BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
							},
						},
					},
				}
				gomega.Expect(f.direct.Create(f.ctx, route)).To(gomega.Succeed())
				targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(routeName)},
					SectionName:                &adminRule,
				})
			}

			for i := range 2 {
				rName := fmt.Sprintf("prot-only-%d", i)
				hName := fmt.Sprintf("ponly%d.example.com", i)
				r := &gatewayv1.HTTPRoute{
					ObjectMeta: metav1.ObjectMeta{Name: rName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(int64(20+i), 0))},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name), SectionName: new(gatewayv1.SectionName("web"))}}},
						Hostnames:       []gatewayv1.Hostname{gatewayv1.Hostname(hName)},
						Rules: []gatewayv1.HTTPRouteRule{{
							Name:        &adminRule,
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
						}},
					},
				}
				gomega.Expect(f.direct.Create(f.ctx, r)).To(gomega.Succeed())
				targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(rName)},
					SectionName:                &adminRule,
				})
			}

			wildRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: "wild-protected", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(25, 0))},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name), SectionName: new(gatewayv1.SectionName("web"))}}},
					Hostnames:       []gatewayv1.Hostname{wildHost},
					Rules: []gatewayv1.HTTPRouteRule{{
						Name:        &wildRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, wildRoute)).To(gomega.Succeed())
			targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "wild-protected"},
				SectionName:                &wildRule,
			})

			app := &v1alpha1.AccessApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "app-caseb", Namespace: ns},
				Spec: v1alpha1.AccessApplicationSpec{
					AccountRef:  corev1.LocalObjectReference{Name: acct.Name},
					Type:        v1alpha1.AccessApplicationTypeSelfHosted,
					SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
					TargetRefs:  targetRefs,
					Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
					Application: v1alpha1.AccessApplicationSettings{Name: "app-caseb", SessionDuration: "1h"},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())

			indexedClient := handoffIndexedClient{Client: f.direct}
			accessReconciler := &AccessApplicationReconciler{
				Client:              indexedClient,
				APIReader:           indexedClient,
				Scheme:              f.direct.Scheme(),
				NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
				OperatorNamespace:   accessApplicationAUDNamespace,
				Now:                 func() time.Time { return f.clock },
			}
			for range 2 {
				_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				gomega.Expect(err).NotTo(gomega.HaveOccurred())
			}

			gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: acct.Name}, &acct)).To(gomega.Succeed())
			var audSecret corev1.Secret
			gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{
				Namespace: accessApplicationAUDNamespace,
				Name:      accessAUDSecretName(app, f.gatewayKey),
			}, &audSecret)).To(gomega.Succeed())
			appDigest := accessBindingDigest(ir.ProtectionDomain{
				AccessApplication: ns + "/app-caseb",
				Protected:         true,
				Access: &ir.AccessGuard{
					AUDs:       []string{string(audSecret.Data["aud"])},
					TeamName:   acct.Status.Verified.TeamName,
					AuthDomain: acct.Status.Verified.AuthDomain,
				},
			})

			appHashFor := func(h string) string {
				sum := sha256.Sum256([]byte(ns + "/app-caseb\x00" + h))
				return "web-access-" + ns + "-app-caseb-" + hex.EncodeToString(sum[:4])
			}
			pubHashFor := func(h string) string {
				sum := sha256.Sum256([]byte("public\x00" + h))
				return "web-public-" + hex.EncodeToString(sum[:4])
			}

			// Pin all 253 other domains on "web" in Status.Hostnames (256 rows total <= MaxItems=256),
			// leaving ONLY tpvb's unprotected disambiguated carve-out unapplied.
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				if idx < 125 {
					switch idx {
					case 0:
						seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
							Hostname: h, ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
						})
					case 1:
						seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
							Hostname: h, ProtectionDomain: disambigLegacyPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
						})
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubHashFor(h), Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: "ponly0.example.com", ProtectionDomain: appHashFor("ponly0.example.com"), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: "ponly1.example.com", ProtectionDomain: appHashFor("ponly1.example.com"), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: string(wildHost), ProtectionDomain: appHashFor(string(wildHost)), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)

			f.remote.remoteVersion = 1
			f.prober.version = 1
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			seedPDs := append([]v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18080},
				{Name: disambigLegacyPD, EnvoyPort: 18081},
			}, seedExtraPD...)
			seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
			seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
			gomega.Expect(seedWriter.patchTunnelGatewayData(
				f.ctx, seedIR, &tunnel,
				v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "v05-disambig-hash", Applied: 1, Remote: 1},
				seedHostnames,
				[]v1alpha1.CloudflareTunnelListenerStatus{{
					Name:              "web",
					Exposure:          v1alpha1.ExposurePublic,
					ProtectionDomains: seedPDs,
				}},
				nil,
			)).To(gomega.Succeed())

			inspectHostOn := func(targetPort uint32, host string) (hasListener bool, hasHealthRoute bool, has403Block bool) {
				f.snapshots.publisher.mu.RLock()
				snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
				f.snapshots.publisher.mu.RUnlock()
				if snap == nil {
					return false, false, false
				}
				var targetRoute string
				for _, res := range snap.GetResources(resourcev3.ListenerType) {
					l := res.(*listenerv3.Listener)
					if l.GetAddress().GetSocketAddress().GetPortValue() != targetPort {
						continue
					}
					for _, fc := range l.GetFilterChains() {
						for _, filter := range fc.GetFilters() {
							if filter.Name != "envoy.filters.network.http_connection_manager" {
								continue
							}
							var hcm hcmv3.HttpConnectionManager
							if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
								if rdsName := hcm.GetRds().GetRouteConfigName(); rdsName != "" {
									targetRoute = rdsName
								}
							}
						}
					}
				}
				if targetRoute == "" {
					return false, false, false
				}
				rc := snap.GetResources(resourcev3.RouteType)[targetRoute].(*routev3.RouteConfiguration)
				for _, vh := range rc.GetVirtualHosts() {
					if !slices.Contains(vh.GetDomains(), host) {
						continue
					}
					for _, route := range vh.GetRoutes() {
						if route.GetDirectResponse() != nil && route.GetDirectResponse().GetStatus() == 403 {
							has403Block = true
						}
						if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
							hasHealthRoute = true
						}
					}
				}
				return true, hasHealthRoute, has403Block
			}
			findEnvoyPort := func(host string) (int32, bool) {
				f.snapshots.publisher.mu.RLock()
				snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
				f.snapshots.publisher.mu.RUnlock()
				if snap == nil {
					return 0, false
				}
				for _, res := range snap.GetResources(resourcev3.ListenerType) {
					l := res.(*listenerv3.Listener)
					portVal := int32(l.GetAddress().GetSocketAddress().GetPortValue())
					if portVal == 18080 || portVal == 18081 {
						continue
					}
					for _, fc := range l.GetFilterChains() {
						for _, filter := range fc.GetFilters() {
							if filter.Name != "envoy.filters.network.http_connection_manager" {
								continue
							}
							var hcm hcmv3.HttpConnectionManager
							if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
								rdsName := hcm.GetRds().GetRouteConfigName()
								if rdsName == "" {
									continue
								}
								rc := snap.GetResources(resourcev3.RouteType)[rdsName].(*routev3.RouteConfiguration)
								for _, vh := range rc.GetVirtualHosts() {
									if slices.Contains(vh.GetDomains(), host) {
										for _, route := range vh.GetRoutes() {
											if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
												return portVal, true
											}
										}
									}
								}
							}
						}
					}
				}
				return 0, false
			}
			listenerPDPort := func(tObj *v1alpha1.CloudflareTunnel, pdName string) (int32, bool) {
				for _, ls := range tObj.Status.Listeners {
					if ls.Name != "web" {
						continue
					}
					for _, pd := range ls.ProtectionDomains {
						if pd.Name == pdName {
							return pd.EnvoyPort, true
						}
					}
				}
				return 0, false
			}
			return f, tunnel, pubHashFor, inspectHostOn, findEnvoyPort, listenerPDPort
		}

		// Subcase (a): seeded with non-reproducible renamedHashPort on tpvbRenamedPD ->
		// must reject BEFORE xDS SetSnapshot and BEFORE UpdateTunnelConfiguration (0 PUTs).
		fBad, tunnelBad, _, _, _, _ := setupDisambiguatedCaseB([]v1alpha1.CloudflareProtectionDomainStatus{
			{Name: tpvbRenamedPD, EnvoyPort: renamedHashPort},
		})
		fBad.snapshots.publisher.mu.Lock()
		fBad.snapshots.publisher.versions[fBad.gatewayKey.String()] = "baseline-v1"
		fBad.snapshots.publisher.mu.Unlock()

		_, err := fBad.reconciler.Reconcile(fBad.ctx, fBad.request)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("cannot retain legacy shadow domain")))
		gomega.Expect(fBad.remote.updates).To(gomega.Equal(0), "non-reproducible renamed port must fail BEFORE Cloudflare PUT")
		fBad.snapshots.publisher.mu.RLock()
		snapAfter := fBad.snapshots.publisher.snapshots[fBad.gatewayKey.String()]
		verAfter := fBad.snapshots.publisher.versions[fBad.gatewayKey.String()]
		fBad.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snapAfter).To(gomega.BeNil(), "unrecoverable upgrade must fail BEFORE r.Snapshots.SetSnapshot")
		gomega.Expect(verAfter).To(gomega.Equal("baseline-v1"))
		gomega.Expect(fBad.direct.Get(fBad.ctx, fBad.tunnelKey, &tunnelBad)).To(gomega.Succeed())
		cfgApplied := meta.FindStatusCondition(tunnelBad.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgApplied).NotTo(gomega.BeNil())
		gomega.Expect(cfgApplied.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgApplied.Reason).To(gomega.Equal("ConfigurationError"))

		// Subcase (b): raw-allocated port 21349 replays cleanly across Pass 1 & Pass 2 (1 PUT total),
		// keeps both legacy shadows active on 18080/18081 and tpvb on 21349, and restores all 255 "web" rows post-ACK.
		fGood, tunnelGood, _, inspectHostOn, findEnvoyPort, listenerPDPort := setupDisambiguatedCaseB(nil)
		assertPreEnvoyACKShadowHold(fGood)
		for pass := 1; pass <= 2; pass++ {
			_, err := fGood.reconciler.Reconcile(fGood.ctx, fGood.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(fGood.snapshots.ACK(fGood.gatewayKey.String())).To(gomega.Succeed())
			hasL1, hasH1, _ := inspectHostOn(18080, "s000.example.com")
			gomega.Expect(hasL1 && hasH1).To(gomega.BeTrue())
			hasL2, hasH2, _ := inspectHostOn(18081, "s001.example.com")
			gomega.Expect(hasL2 && hasH2).To(gomega.BeTrue())

			tpvbPort, ok := findEnvoyPort("tpvb.example.com")
			gomega.Expect(ok).To(gomega.BeTrue())
			gomega.Expect(tpvbPort).To(gomega.Equal(int32(21349)), fmt.Sprintf("pass %d must keep tpvb on raw-allocated 21349", pass))

			gomega.Expect(fGood.direct.Get(fGood.ctx, fGood.tunnelKey, &tunnelGood)).To(gomega.Succeed())
			gomega.Expect(tunnelGood.Status.Listeners).To(gomega.HaveLen(2))
			var webLS *v1alpha1.CloudflareTunnelListenerStatus
			for idx := range tunnelGood.Status.Listeners {
				if tunnelGood.Status.Listeners[idx].Name == "web" {
					webLS = &tunnelGood.Status.Listeners[idx]
					break
				}
			}
			gomega.Expect(webLS).NotTo(gomega.BeNil())
			gomega.Expect(webLS.ProtectionDomains).To(gomega.HaveLen(256))
			gomega.Expect(webLS.ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: "web-public", EnvoyPort: 18080,
			}))
			gomega.Expect(webLS.ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: disambigLegacyPD, EnvoyPort: 18081,
			}))
		}
		gomega.Expect(fGood.remote.updates).To(gomega.Equal(1), "disambiguated raw port replay must emit exactly 1 PUT across Pass 1 & 2")

		fGood.prober.version = 2
		_, err = fGood.reconciler.Reconcile(fGood.ctx, fGood.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(fGood.snapshots.ACK(fGood.gatewayKey.String())).To(gomega.Succeed())
		_, err = fGood.reconciler.Reconcile(fGood.ctx, fGood.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(fGood.remote.updates).To(gomega.Equal(1))
		gomega.Expect(fGood.direct.Get(fGood.ctx, fGood.tunnelKey, &tunnelGood)).To(gomega.Succeed())
		var webLS *v1alpha1.CloudflareTunnelListenerStatus
		for idx := range tunnelGood.Status.Listeners {
			if tunnelGood.Status.Listeners[idx].Name == "web" {
				webLS = &tunnelGood.Status.Listeners[idx]
				break
			}
		}
		gomega.Expect(webLS).NotTo(gomega.BeNil())
		gomega.Expect(webLS.ProtectionDomains).To(gomega.HaveLen(255))
		p, ok := listenerPDPort(&tunnelGood, tpvbRenamedPD)
		gomega.Expect(ok).To(gomega.BeTrue())
		gomega.Expect(p).To(gomega.Equal(int32(21349)))
		gomega.Expect(webLS.ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web-public")))
		gomega.Expect(webLS.ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", disambigLegacyPD)))
	})

	ginkgo.It("Finding 4D-7: holds.apply removing a public carve-out leaves MustMatch=false so Case B 256 deferral succeeds", func() {
		webHash := sha256.Sum256([]byte("web"))
		disambigLegacyPD := "web-public-" + hex.EncodeToString(webHash[:4])
		s010PubSum := sha256.Sum256([]byte("public\x00s010.example.com"))
		s010PubPD := "web-public-" + hex.EncodeToString(s010PubSum[:4])
		revokedPD := "web-access-revoked-s010"

		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		siblingHost := gatewayv1.Hostname("sibling.example.com")
		gw.Spec.Listeners = []gatewayv1.Listener{
			{Name: "web", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			{Name: "api", Hostname: &siblingHost, Port: 443, Protocol: gatewayv1.HTTPSProtocolType},
		}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		pathType := gatewayv1.PathMatchPathPrefix
		adminRule := gatewayv1.SectionName("admin")
		healthRule := gatewayv1.SectionName("health")
		wildRule := gatewayv1.SectionName("wild")
		port := gatewayv1.PortNumber(8080)

		// 126 split hosts (s000..s124 + tpvb) = 252 - 1 (held s010 carve-out) = 251 + 2 ponly + 1 wild + 1 tombstone = 255 live domains on "web",
		// +1 on sibling "api" = 256 Status.Hostnames total, and 255 + 2 legacy shadows = 257 on "web" (deficit=1).
		targetRefs := make([]gatewayv1.LocalPolicyTargetReferenceWithSectionName, 0, 12)
		splitHosts := make([]string, 0, 126)
		for chunk := range 8 {
			count := 16
			if chunk == 7 {
				count = 14
			}
			hostnames := make([]gatewayv1.Hostname, 0, count)
			for j := range count {
				idx := chunk*16 + j
				h := fmt.Sprintf("s%03d.example.com", idx)
				if idx == 125 {
					h = "tpvb.example.com"
				}
				hostnames = append(hostnames, gatewayv1.Hostname(h))
				splitHosts = append(splitHosts, h)
			}
			routeName := fmt.Sprintf("split-%d", chunk)
			route := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: routeName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(int64(chunk+1), 0))},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name), SectionName: new(gatewayv1.SectionName("web"))}}},
					Hostnames:       hostnames,
					Rules: []gatewayv1.HTTPRouteRule{
						{
							Name:        &adminRule,
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
						},
						{
							Name:        &healthRule,
							Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
						},
					},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, route)).To(gomega.Succeed())
			targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(routeName)},
				SectionName:                &adminRule,
			})
		}

		for i := range 2 {
			rName := fmt.Sprintf("prot-only-%d", i)
			hName := fmt.Sprintf("ponly%d.example.com", i)
			r := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: rName, Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(int64(20+i), 0))},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name), SectionName: new(gatewayv1.SectionName("web"))}}},
					Hostnames:       []gatewayv1.Hostname{gatewayv1.Hostname(hName)},
					Rules: []gatewayv1.HTTPRouteRule{{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, r)).To(gomega.Succeed())
			targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: gatewayv1.ObjectName(rName)},
				SectionName:                &adminRule,
			})
		}

		wildRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "wild-protected", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(25, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name), SectionName: new(gatewayv1.SectionName("web"))}}},
				Hostnames:       []gatewayv1.Hostname{wildHost},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &wildRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, wildRoute)).To(gomega.Succeed())
		targetRefs = append(targetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
			LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "wild-protected"},
			SectionName:                &wildRule,
		})

		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app-caseb", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: acct.Name},
				Type:        v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs:  targetRefs,
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "app-caseb", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		for range 2 {
			_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
		}

		// Deleting AccessApplication holding s010.example.com on tombstone port 19081.
		revokedApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "app-revoked",
				Namespace:  ns,
				Finalizers: []string{v1alpha1.AccessApplicationFinalizer},
			},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "deleted-route"},
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "app-revoked", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, revokedApp)).To(gomega.Succeed())
		revokedApp.Status.DataPlanes = []v1alpha1.AccessApplicationDataPlaneStatus{{
			Tunnel:           tunnel.Name,
			Listener:         "web",
			ProtectionDomain: revokedPD,
			EnvoyPort:        19081,
		}}
		revokedApp.Status.Destinations = []v1alpha1.AccessApplicationDestinationStatus{{
			Type:     v1alpha1.AccessApplicationDestinationPublic,
			Hostname: "s010.example.com",
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, revokedApp)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, revokedApp)).To(gomega.Succeed())

		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: acct.Name}, &acct)).To(gomega.Succeed())
		var audSecret corev1.Secret
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{
			Namespace: accessApplicationAUDNamespace,
			Name:      accessAUDSecretName(app, f.gatewayKey),
		}, &audSecret)).To(gomega.Succeed())
		appDigest := accessBindingDigest(ir.ProtectionDomain{
			AccessApplication: ns + "/app-caseb",
			Protected:         true,
			Access: &ir.AccessGuard{
				AUDs:       []string{string(audSecret.Data["aud"])},
				TeamName:   acct.Status.Verified.TeamName,
				AuthDomain: acct.Status.Verified.AuthDomain,
			},
		})

		appHashFor := func(h string) string {
			sum := sha256.Sum256([]byte(ns + "/app-caseb\x00" + h))
			return "web-access-" + ns + "-app-caseb-" + hex.EncodeToString(sum[:4])
		}
		pubHashFor := func(h string) string {
			sum := sha256.Sum256([]byte("public\x00" + h))
			return "web-public-" + hex.EncodeToString(sum[:4])
		}

		// 256 Status.Hostnames rows: all other live domains + tombstone applied, leaving ONLY tpvb unapplied.
		seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
		for idx, h := range splitHosts {
			if idx < 125 && idx != 10 {
				switch idx {
				case 0:
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				case 1:
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: disambigLegacyPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: pubHashFor(h), Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
				})
			}
			seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
				Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
			})
		}
		seedHostnames = append(seedHostnames,
			v1alpha1.CloudflareTunnelHostnameStatus{Hostname: "s010.example.com", ProtectionDomain: revokedPD, AccessApplication: ns + "/app-revoked", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1},
			v1alpha1.CloudflareTunnelHostnameStatus{Hostname: "ponly0.example.com", ProtectionDomain: appHashFor("ponly0.example.com"), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			v1alpha1.CloudflareTunnelHostnameStatus{Hostname: "ponly1.example.com", ProtectionDomain: appHashFor("ponly1.example.com"), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			v1alpha1.CloudflareTunnelHostnameStatus{Hostname: string(wildHost), ProtectionDomain: appHashFor(string(wildHost)), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
		)

		f.remote.remoteVersion = 1
		f.prober.version = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayData(
			f.ctx, seedIR, &tunnel,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "v05-held-carveout-hash", Applied: 1, Remote: 1},
			seedHostnames,
			[]v1alpha1.CloudflareTunnelListenerStatus{{
				Name:     "web",
				Exposure: v1alpha1.ExposurePublic,
				ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
					{Name: "web-public", EnvoyPort: 18080},
					{Name: disambigLegacyPD, EnvoyPort: 18081},
					{Name: s010PubPD, EnvoyPort: 19080},
					{Name: revokedPD, EnvoyPort: 19081, Protected: true},
				},
			}},
			nil,
		)).To(gomega.Succeed())

		inspectHostOn := func(targetPort uint32, host string) (hasListener bool, hasHealthRoute bool, has403Block bool) {
			f.snapshots.publisher.mu.RLock()
			snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(snap).NotTo(gomega.BeNil())
			var targetRoute string
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				if l.GetAddress().GetSocketAddress().GetPortValue() != targetPort {
					continue
				}
				for _, fc := range l.GetFilterChains() {
					for _, filter := range fc.GetFilters() {
						if filter.Name != "envoy.filters.network.http_connection_manager" {
							continue
						}
						var hcm hcmv3.HttpConnectionManager
						if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
							if rdsName := hcm.GetRds().GetRouteConfigName(); rdsName != "" {
								targetRoute = rdsName
							}
						}
					}
				}
			}
			if targetRoute == "" {
				return false, false, false
			}
			rc := snap.GetResources(resourcev3.RouteType)[targetRoute].(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				if !slices.Contains(vh.GetDomains(), host) {
					continue
				}
				for _, route := range vh.GetRoutes() {
					if route.GetDirectResponse() != nil && route.GetDirectResponse().GetStatus() == 403 {
						has403Block = true
					}
					if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
						hasHealthRoute = true
					}
				}
			}
			return true, hasHealthRoute, has403Block
		}
		findEnvoyPort := func(host string) (int32, bool) {
			f.snapshots.publisher.mu.RLock()
			snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(snap).NotTo(gomega.BeNil())
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				portVal := int32(l.GetAddress().GetSocketAddress().GetPortValue())
				if portVal == 18080 || portVal == 18081 {
					continue
				}
				for _, fc := range l.GetFilterChains() {
					for _, filter := range fc.GetFilters() {
						if filter.Name != "envoy.filters.network.http_connection_manager" {
							continue
						}
						var hcm hcmv3.HttpConnectionManager
						if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
							rdsName := hcm.GetRds().GetRouteConfigName()
							if rdsName == "" {
								continue
							}
							rc := snap.GetResources(resourcev3.RouteType)[rdsName].(*routev3.RouteConfiguration)
							for _, vh := range rc.GetVirtualHosts() {
								if slices.Contains(vh.GetDomains(), host) {
									for _, route := range vh.GetRoutes() {
										if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
											return portVal, true
										}
									}
								}
							}
						}
					}
				}
			}
			return 0, false
		}

		// Pass 0 waits for Envoy ACK with 0 PUTs; Pass 1 & Pass 2 (v1): holds.apply omits s010PubPD, tpvb (21349) defers cleanly,
		// both 18080/18081 shadows + 19081 deny tombstone stay active, 1 total PUT.
		assertPreEnvoyACKShadowHold(f)
		for pass := 1; pass <= 2; pass++ {
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred(), fmt.Sprintf("pass %d must NOT reject valid holds.apply removal", pass))
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			hasL1, hasH1, _ := inspectHostOn(18080, "s000.example.com")
			gomega.Expect(hasL1 && hasH1).To(gomega.BeTrue())
			hasL2, hasH2, _ := inspectHostOn(18081, "s001.example.com")
			gomega.Expect(hasL2 && hasH2).To(gomega.BeTrue())

			hasRevL, hasRevHealth, hasRev403 := inspectHostOn(19081, "s010.example.com")
			gomega.Expect(hasRevL).To(gomega.BeTrue())
			gomega.Expect(hasRevHealth).To(gomega.BeFalse())
			gomega.Expect(hasRev403).To(gomega.BeTrue())
			_, hasS010Forward := findEnvoyPort("s010.example.com")
			gomega.Expect(hasS010Forward).To(gomega.BeFalse(), "held s010 must have no forwarding health route")

			tpvbPort, ok := findEnvoyPort("tpvb.example.com")
			gomega.Expect(ok).To(gomega.BeTrue())
			gomega.Expect(tpvbPort).To(gomega.Equal(int32(21349)))

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			var webLS *v1alpha1.CloudflareTunnelListenerStatus
			for idx := range tunnel.Status.Listeners {
				if tunnel.Status.Listeners[idx].Name == "web" {
					webLS = &tunnel.Status.Listeners[idx]
					break
				}
			}
			gomega.Expect(webLS).NotTo(gomega.BeNil())
			gomega.Expect(webLS.ProtectionDomains).To(gomega.HaveLen(256))
			gomega.Expect(webLS.ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", s010PubPD)))
			gomega.Expect(webLS.ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: revokedPD, EnvoyPort: 19081, Protected: true,
			}))
		}
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		// Post-ACK restores all 255 "web" rows (including tpvb:21349 & revokedPD:19081) with 0 extra PUTs.
		f.prober.version = 2
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var webLS *v1alpha1.CloudflareTunnelListenerStatus
		for idx := range tunnel.Status.Listeners {
			if tunnel.Status.Listeners[idx].Name == "web" {
				webLS = &tunnel.Status.Listeners[idx]
				break
			}
		}
		gomega.Expect(webLS).NotTo(gomega.BeNil())
		gomega.Expect(webLS.ProtectionDomains).To(gomega.HaveLen(255))
		gomega.Expect(webLS.ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
			Name: "web-public-5134f5ea", EnvoyPort: 21349,
		}))
		gomega.Expect(webLS.ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web-public")))
		gomega.Expect(webLS.ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", disambigLegacyPD)))
	})

	ginkgo.It("Finding 4D-8: terminating dataplane Pod blocks Applied promotion and retains ShadowOnly until Pod disappears", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		gw.Spec.Listeners = []gatewayv1.Listener{{
			Name: "web", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		}}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())
		pathType := gatewayv1.PathMatchPathPrefix
		adminRule := gatewayv1.SectionName("admin")
		healthRule := gatewayv1.SectionName("health")
		port := gatewayv1.PortNumber(8080)
		routeA := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-term", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"app.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{
					{
						Name:        &adminRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
					{
						Name:        &healthRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					},
				},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, routeA)).To(gomega.Succeed())

		app := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app-term", Namespace: ns},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: acct.Name},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "route-term"},
					SectionName:                &adminRule,
				}},
				Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
				Application: v1alpha1.AccessApplicationSettings{Name: "app-term", SessionDuration: "1h"},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())

		indexedClient := handoffIndexedClient{Client: f.direct}
		accessReconciler := &AccessApplicationReconciler{
			Client:              indexedClient,
			APIReader:           indexedClient,
			Scheme:              f.direct.Scheme(),
			NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
			OperatorNamespace:   accessApplicationAUDNamespace,
			Now:                 func() time.Time { return f.clock },
		}
		for range 2 {
			_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
		}

		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: acct.Name}, &acct)).To(gomega.Succeed())
		var audSecret corev1.Secret
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{
			Namespace: accessApplicationAUDNamespace,
			Name:      accessAUDSecretName(app, f.gatewayKey),
		}, &audSecret)).To(gomega.Succeed())
		appDigest := accessBindingDigest(ir.ProtectionDomain{
			AccessApplication: ns + "/app-term",
			Protected:         true,
			Access: &ir.AccessGuard{
				AUDs:       []string{string(audSecret.Data["aud"])},
				TeamName:   acct.Status.Verified.TeamName,
				AuthDomain: acct.Status.Verified.AuthDomain,
			},
		})
		appHash := sha256.Sum256([]byte(ns + "/app-term\x00app.example.com"))
		appPD := "web-access-" + ns + "-app-term-" + hex.EncodeToString(appHash[:4])
		f.remote.remoteVersion = 1
		f.prober.version = 1
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayData(
			f.ctx, seedIR, &tunnel,
			v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "v05-term-hash", Applied: 1, Remote: 1},
			[]v1alpha1.CloudflareTunnelHostnameStatus{
				{Hostname: "app.example.com", ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
				{Hostname: "app.example.com", ProtectionDomain: appPD, AccessApplication: ns + "/app-term", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			},
			[]v1alpha1.CloudflareTunnelListenerStatus{{
				Name:     "web",
				Exposure: v1alpha1.ExposurePublic,
				ProtectionDomains: []v1alpha1.CloudflareProtectionDomainStatus{
					{Name: "web", EnvoyPort: 18080},
					{Name: "web-public", EnvoyPort: 18080},
				},
			}},
			nil,
		)).To(gomega.Succeed())

		inspectPort18080 := func() (hasHealthRoute, has403 bool) {
			f.snapshots.publisher.mu.RLock()
			snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(snap).NotTo(gomega.BeNil())
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				if l.GetAddress().GetSocketAddress().GetPortValue() != 18080 {
					continue
				}
				for _, fc := range l.GetFilterChains() {
					for _, filter := range fc.GetFilters() {
						if filter.Name != "envoy.filters.network.http_connection_manager" {
							continue
						}
						var hcm hcmv3.HttpConnectionManager
						if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
							if rdsName := hcm.GetRds().GetRouteConfigName(); rdsName != "" {
								rc := snap.GetResources(resourcev3.RouteType)[rdsName].(*routev3.RouteConfiguration)
								for _, vh := range rc.GetVirtualHosts() {
									if !slices.Contains(vh.GetDomains(), "app.example.com") {
										continue
									}
									for _, route := range vh.GetRoutes() {
										if route.GetDirectResponse() != nil && route.GetDirectResponse().GetStatus() == 403 {
											has403 = true
										}
										if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
											hasHealthRoute = true
										}
									}
								}
							}
						}
					}
				}
			}
			return hasHealthRoute, has403
		}

		// Publish ShadowOnly xDS snapshot, ACK it, and emit the single Cloudflare PUT.
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		// Active pod converges to v2, while a second rolling-restart Pod is still terminating.
		terminatingPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "dataplane-1-term",
				Namespace:  ns,
				Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
				Labels: map[string]string{
					dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
					dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, terminatingPod)).To(gomega.Succeed())
		terminatingPod.Status.Phase = corev1.PodRunning
		gomega.Expect(f.direct.Status().Update(f.ctx, terminatingPod)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, terminatingPod)).To(gomega.Succeed())

		f.prober.version = 2
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(1)), "terminating Pod must prevent Applied from advancing during ShadowOnly migration")
		cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond).NotTo(gomega.BeNil())
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCond.Message).To(gomega.ContainSubstring("dataplane-1-term(terminating)"))
		hasHealth, has403 := inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeTrue(), "while terminating Pod exists, 18080 must retain ShadowOnly /health")
		gomega.Expect(has403).To(gomega.BeFalse())

		// Let terminating Pod finish disappearing -> next reconcile promotes Applied=2,
		// and follow-up drops ShadowOnly from 18080 with 0 extra PUTs.
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(terminatingPod), terminatingPod)).To(gomega.Succeed())
		terminatingPod.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, terminatingPod)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(terminatingPod), &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue))

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		hasHealth, has403 = inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse())
		gomega.Expect(has403).To(gomega.BeTrue())
	})

	ginkgo.It("Finding 4D-9: pre-SetSnapshot validation error with blocked Access domain publishes deny-only xDS snapshot", func() {
		ctx := setupCaseB256(func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			s000PD := pubHashFor(splitHosts[0])
			sum := sha256.Sum256([]byte("web\x00" + s000PD))
			retiredS000Port := 18080 + int32(binary.BigEndian.Uint32(sum[:4])%40000)

			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				pubPD := pubHashFor(h)
				if idx == 0 {
					pubPD = "web-public"
				}
				seedHostnames = append(seedHostnames,
					v1alpha1.CloudflareTunnelHostnameStatus{Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
					v1alpha1.CloudflareTunnelHostnameStatus{Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				)
			}
			// Changed AccessBinding on protOnlyHost triggers block-first (ir.GuardBlocked)
			// simultaneously with the unrecoverable Case B 256 shadow overflow.
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: "stale-access-digest"},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{
				{Name: "web-public", EnvoyPort: 18080},
				{Name: "web-public-629f8bd4", EnvoyPort: retiredS000Port},
			}
		})
		f := ctx.f
		var tunnel v1alpha1.CloudflareTunnel

		f.snapshots.publisher.mu.Lock()
		f.snapshots.publisher.versions[f.gatewayKey.String()] = "baseline-v1"
		f.snapshots.publisher.mu.Unlock()

		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("cannot retain legacy shadow domain")))
		gomega.Expect(f.remote.updates).To(gomega.Equal(0), "pre-SetSnapshot config error must emit 0 Cloudflare PUTs")

		f.snapshots.publisher.mu.RLock()
		snapAfter := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		verAfter := f.snapshots.publisher.versions[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snapAfter).NotTo(gomega.BeNil(), "blocked Access domain + compile error must publish fail-closed deny-only xDS snapshot")
		gomega.Expect(verAfter).NotTo(gomega.Equal("baseline-v1"))
		gomega.Expect(snapAfter.GetResources(resourcev3.ListenerType)).NotTo(gomega.BeEmpty(), "deny-only snapshot must retain Envoy listeners")

		for _, res := range snapAfter.GetResources(resourcev3.RouteType) {
			rc := res.(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				for _, route := range vh.GetRoutes() {
					gomega.Expect(route.GetRoute()).To(gomega.BeNil(), "deny-only snapshot must contain 0 forwarding routes")
					gomega.Expect(route.GetDirectResponse()).NotTo(gomega.BeNil())
					gomega.Expect(route.GetDirectResponse().GetStatus()).To(gomega.Equal(uint32(403)))
				}
			}
		}

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgApplied := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgApplied).NotTo(gomega.BeNil())
		gomega.Expect(cfgApplied.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgApplied.Reason).To(gomega.Equal("ConfigurationError"))
	})

	ginkgo.It("Finding 4D-10: terminating-only Running Pod holds pre-PUT ShadowOnly migration while terminal Pods allow initial PUT", func() {
		// Subcase (a): Only dataplane Pod (dataplane-0) is Running with DeletionTimestamp != nil
		// (held by finalizer on v1) during ShadowOnly migration -> must emit 0 Cloudflare PUTs
		// and keep legacy /health on 18080 until terminating Pod disappears.
		f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(false)
		ns := f.gatewayKey.Namespace

		var pod0 corev1.Pod
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &pod0)).To(gomega.Succeed())
		pod0.Finalizers = []string{"test.flareway.bhyoo.com/terminating"}
		gomega.Expect(f.direct.Update(f.ctx, &pod0)).To(gomega.Succeed())
		pod0.Status.Phase = corev1.PodRunning
		gomega.Expect(f.direct.Status().Update(f.ctx, &pod0)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, &pod0)).To(gomega.Succeed())

		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(programmedRequeue))
		gomega.Expect(f.remote.updates).To(gomega.Equal(0), "terminating-only Running Pod must hold pre-PUT ShadowOnly migration at 0 PUTs")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(1)))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(1)))
		cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond).NotTo(gomega.BeNil())
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("Pending"))
		gomega.Expect(cfgCond.Message).To(gomega.ContainSubstring("dataplane-0"))
		var gwObj gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gwObj)).To(gomega.Succeed())
		progCond := meta.FindStatusCondition(gwObj.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		gomega.Expect(progCond).NotTo(gomega.BeNil())
		gomega.Expect(progCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		hasHealth, has403 := inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeTrue(), "legacy xDS /health on 18080 must remain active while terminating Pod holds rollout")
		gomega.Expect(has403).To(gomega.BeFalse())

		// Remove finalizer so terminating Pod completes deletion -> next reconcile issues the 1 PUT (empty fleet).
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(&pod0), &pod0)).To(gomega.Succeed())
		pod0.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, &pod0)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(&pod0), &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		// Subcase (b): Genuinely empty fleet (even with a Succeeded Pod still holding a finalizer)
		// must NOT stall and must issue the initial PUT cleanly.
		succeededTerm := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "dataplane-succeeded-term",
				Namespace:  ns,
				Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
				Labels: map[string]string{
					dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
					dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, succeededTerm)).To(gomega.Succeed())
		succeededTerm.Status.Phase = corev1.PodSucceeded
		gomega.Expect(f.direct.Status().Update(f.ctx, succeededTerm)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, succeededTerm)).To(gomega.Succeed())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1), "empty/terminal-only fleet must proceed with initial Cloudflare PUT")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(1)))

		// Clean up finalizer on succeededTerm before teardown.
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(succeededTerm), succeededTerm)).To(gomega.Succeed())
		succeededTerm.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, succeededTerm)).To(gomega.Succeed())
	})

	ginkgo.It("Finding 4D-11: late terminating Pod veto preserves/restores Applied=1, Status.Hostnames, and Status.Listeners across both promotion windows", func() {
		for _, injectAfterDataWrite := range []bool{false, true} {
			f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(true)
			ns := f.gatewayKey.Namespace

			// Pass 0 -> ACK -> Pass 1 emits the single Cloudflare PUT (Desired=2) with Case B web-public:18080.
			assertPreEnvoyACKShadowHold(f)
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))

			// Converge active Pod to v2, and wrap Client so a late terminating Running Pod
			// appears either right BEFORE patchTunnelGatewayData (window 1) or right AFTER
			// patchTunnelGatewayData commits Applied=2 and BEFORE gatewayPromotionGuard (window 2).
			f.prober.version = 2
			termPod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "dataplane-late-term",
					Namespace:  ns,
					Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
					Labels: map[string]string{
						dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
						dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
				},
			}
			injected := false
			injectTermPod := func() {
				if injected {
					return
				}
				injected = true
				gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
				termPod.Status.Phase = corev1.PodRunning
				gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
				gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())
			}

			baseClient := f.reconciler.Client
			baseReader := f.reconciler.APIReader
			hookClient := &tunnelApplyHookClient{
				Client:     baseClient,
				tunnelName: tunnel.Name,
				onPodList: func() {
					if !injectAfterDataWrite {
						injectTermPod()
					}
				},
				onApplyData: func() {
					if injectAfterDataWrite {
						injectTermPod()
					}
				},
			}
			f.reconciler.Client = hookClient
			f.reconciler.APIReader = hookClient

			res, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))
			gomega.Expect(injected).To(gomega.BeTrue(), "expected late-terminating-Pod hook to trigger (window injectAfterDataWrite=%v)", injectAfterDataWrite)
			f.reconciler.Client = baseClient
			f.reconciler.APIReader = baseReader

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
			gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(1)), "late veto must keep/restore Applied=1 (injectAfterDataWrite=%v)", injectAfterDataWrite)
			cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
			gomega.Expect(cfgCond).NotTo(gomega.BeNil())
			gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
			gomega.Expect(cfgCond.Reason).To(gomega.Equal("Pending"))
			gomega.Expect(tunnel.Status.Hostnames).To(gomega.ContainElement(gomega.HaveField("ProtectionDomain", "web-public")), "late veto must preserve/restore web-public in Status.Hostnames")
			gomega.Expect(tunnel.Status.Listeners).To(gomega.HaveLen(1))
			gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.ContainElement(v1alpha1.CloudflareProtectionDomainStatus{
				Name: "web-public", EnvoyPort: 18080,
			}), "late veto must preserve/restore Case B web-public:18080 in Status.Listeners")

			// Next reconcile while terminating Pod remains must recreate/keep /health on 18080 and emit 0 extra PUTs.
			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1), "late veto recovery reconcile must emit 0 extra Cloudflare PUTs")
			hasHealth, has403 := inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeTrue(), "next reconcile after late veto must serve /health on 18080")
			gomega.Expect(has403).To(gomega.BeFalse())

			// Removing terminating Pod allows clean promotion and post-ACK ShadowOnly removal with 0 extra PUTs.
			gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), termPod)).To(gomega.Succeed())
			termPod.Finalizers = nil
			gomega.Expect(f.direct.Update(f.ctx, termPod)).To(gomega.Succeed())
			gomega.Eventually(func() bool {
				return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &corev1.Pod{}))
			}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
			gomega.Expect(tunnel.Status.Hostnames).NotTo(gomega.ContainElement(gomega.HaveField("ProtectionDomain", "web-public")))

			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))
			hasHealth, _ = inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeFalse())
		}
	})

	ginkgo.It("Finding 4D-12: post-PUT Reconcile 2 with newly persisted sibling web-public preserves ShadowOnly via Status.LegacyCarveOuts in Case A and Case B", func() {
		for _, caseB := range []bool{false, true} {
			f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(caseB)
			ns := f.gatewayKey.Namespace

			// Add newly declared sibling HTTP listener literally named "web-public" on port 80
			// along with its grant & route so PUT #1 checkpoints both "web" and "web-public"
			// in Status.Listeners simultaneously.
			var gw gatewayv1.Gateway
			gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
			siblingHost := gatewayv1.Hostname("new-sibling.example.com")
			gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
				Name: "web-public", Hostname: &siblingHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			})
			gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

			pathType := gatewayv1.PathMatchPathPrefix
			rootRule := gatewayv1.SectionName("root")
			port := gatewayv1.PortNumber(8080)
			siblingRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: "route-sibling-webpub", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(3, 0))},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name), SectionName: new(gatewayv1.SectionName("web-public"))}}},
					Hostnames:       []gatewayv1.Hostname{siblingHost},
					Rules: []gatewayv1.HTTPRouteRule{{
						Name:        &rootRule,
						Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, siblingRoute)).To(gomega.Succeed())

			// Pass 0 (pre-Envoy-ACK): 0 PUTs; Pass 1 (post-Envoy-ACK, connector on v1): 1 PUT
			// persisting both "web" and sibling "web-public" in Status.Listeners plus Status.LegacyCarveOuts.
			assertPreEnvoyACKShadowHold(f)
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
			gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(1)))
			gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.Equal([]v1alpha1.CloudflareTunnelLegacyCarveOutStatus{{
				Hostname: "app.example.com", Listener: "web", ProtectionDomain: "web-public", EnvoyPort: 18080,
			}}), "PUT #1 must durably checkpoint LegacyCarveOuts for caseB=%v", caseB)
			gomega.Expect(tunnel.Status.Listeners).To(gomega.ContainElement(gomega.HaveField("Name", gatewayv1.SectionName("web-public"))))

			// Reconcile 2 immediately with connector STILL on v1:
			// Status.Listeners already contains sibling "web-public", yet Status.LegacyCarveOuts
			// MUST preserve ShadowOnly /health on 18080 with 0 extra PUTs.
			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1), "post-PUT Reconcile 2 must emit 0 extra PUTs (caseB=%v)", caseB)
			hasHealth, has403 := inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeTrue(), "post-PUT Reconcile 2 (v1 connector) MUST keep /health on 18080 (caseB=%v)", caseB)
			gomega.Expect(has403).To(gomega.BeFalse())

			// Connector converges to v2 -> promotes Applied=2, ConfigApplied=True, clears LegacyCarveOuts,
			// and follow-up drops ShadowOnly cleanly with 0 extra PUTs.
			f.prober.version = 2
			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
			gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty(), "committed promotion must clear Status.LegacyCarveOuts (caseB=%v)", caseB)

			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))
			hasHealth, _ = inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeFalse())
		}
	})

	ginkgo.It("Finding 4D-13: errTunnelGateObservation and crash/compensating-restore failure recover ShadowOnly via Status.LegacyCarveOuts", func() {
		for _, failCompensatingWrite := range []bool{false, true} {
			f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(true)
			ns := f.gatewayKey.Namespace

			assertPreEnvoyACKShadowHold(f)
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))

			// Converge active Pod to v2, then right AFTER Step A writes Applied=2:
			// inject a Running terminating Pod AND inject a one-shot PodList error
			// inside the condition guard (errTunnelGateObservation).
			// When failCompensatingWrite=true, also fail the compensating restore Apply
			// so Applied=2 + stripped Hostnames + LegacyCarveOuts remain in etcd.
			f.prober.version = 2
			termPod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "dataplane-obs-term",
					Namespace:  ns,
					Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
					Labels: map[string]string{
						dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
						dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
				},
			}
			armedGuardErr := false
			failNextPodList := false
			failNextTunnelApply := false

			baseClient := f.reconciler.Client
			baseReader := f.reconciler.APIReader
			hookClient := &tunnelApplyHookClient{
				Client:     baseClient,
				tunnelName: tunnel.Name,
				failPodList: func() error {
					if failNextPodList {
						failNextPodList = false
						return fmt.Errorf("simulated apiserver PodList timeout")
					}
					return nil
				},
				onApplyData: func() {
					if armedGuardErr {
						return
					}
					armedGuardErr = true
					gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
					termPod.Status.Phase = corev1.PodRunning
					gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
					gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())
					failNextPodList = true
					if failCompensatingWrite {
						failNextTunnelApply = true
					}
				},
				failApply: func(statusMap map[string]any) error {
					if !failNextTunnelApply {
						return nil
					}
					if cv, ok := statusMap["configVersion"].(map[string]any); ok {
						if configAppliedVersion(cv) == 1 {
							failNextTunnelApply = false
							return fmt.Errorf("simulated apiserver compensating write failure")
						}
					}
					return nil
				},
			}
			f.reconciler.Client = hookClient
			f.reconciler.APIReader = hookClient

			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).To(gomega.HaveOccurred())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("simulated apiserver PodList timeout"))
			gomega.Expect(armedGuardErr).To(gomega.BeTrue())
			f.reconciler.Client = baseClient
			f.reconciler.APIReader = baseReader

			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.LegacyCarveOuts).NotTo(gomega.BeEmpty(), "LegacyCarveOuts must remain durably stored when Step B fails (failCompensating=%v)", failCompensatingWrite)
			cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
			gomega.Expect(cfgCond).NotTo(gomega.BeNil())
			gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))

			// Next reconcile with healthy API and terminating Pod still present MUST recreate /health
			// on 18080 from Status.LegacyCarveOuts with ConfigApplied=False/Pending, Programmed=False, 0 extra PUTs.
			res, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1), "recovery reconcile must emit 0 extra PUTs (failCompensating=%v)", failCompensatingWrite)
			hasHealth, has403 := inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeTrue(), "recovery reconcile MUST recreate /health on 18080 (failCompensating=%v)", failCompensatingWrite)
			gomega.Expect(has403).To(gomega.BeFalse())
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
			gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
			var gwObj gatewayv1.Gateway
			gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gwObj)).To(gomega.Succeed())
			progCond := meta.FindStatusCondition(gwObj.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
			gomega.Expect(progCond.Status).To(gomega.Equal(metav1.ConditionFalse))

			// Clear terminating Pod -> next reconcile promotes cleanly and clears LegacyCarveOuts; follow-up drops /health.
			gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), termPod)).To(gomega.Succeed())
			termPod.Finalizers = nil
			gomega.Expect(f.direct.Update(f.ctx, termPod)).To(gomega.Succeed())
			gomega.Eventually(func() bool {
				return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &corev1.Pod{}))
			}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
			gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
			cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
			gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue))

			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))
			hasHealth, _ = inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeFalse())
		}
	})

	ginkgo.It("Finding 4D-14: Case B 256-domain dual fault (Step B + Applied=1 compensating restore failure) resumes promotion without ConfigurationError", func() {
		ctx := setupCaseB256(func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				if idx < len(splitHosts)-1 {
					pubPD := pubHashFor(h)
					if idx == 0 {
						pubPD = "web-public"
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{{Name: "web-public", EnvoyPort: 18080}}
		})
		f := ctx.f
		tunnel := ctx.tunnel
		ns := f.gatewayKey.Namespace

		// Pass 0 holds before Envoy ACK; Pass 1 issues PUT #1 and checkpoints LegacyCarveOuts + 255 live + 1 shadow = 256.
		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.Listeners).To(gomega.HaveLen(1))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

		// Converge active Pod to v2, then trigger dual fault right after Step A commits Applied=2 + 256 tentative Hostnames:
		// 1) Inject finalizer-held Running terminating Pod + PodList error in Step B (errTunnelGateObservation),
		// 2) Reject ONLY the compensating data apply carrying Applied=1 while letting ConfigApplied=False/GateError succeed.
		f.prober.version = 2
		termPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "dataplane-caseb-term",
				Namespace:  ns,
				Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
				Labels: map[string]string{
					dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
					dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
			},
		}
		armedDualFault := false
		failNextPodList := false
		failCompensatingData := false
		sawCompensatingDataRejection := false

		baseClient := f.reconciler.Client
		baseReader := f.reconciler.APIReader
		hookClient := &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: tunnel.Name,
			failPodList: func() error {
				if failNextPodList {
					failNextPodList = false
					return fmt.Errorf("simulated apiserver PodList timeout")
				}
				return nil
			},
			onApplyData: func() {
				if armedDualFault {
					return
				}
				armedDualFault = true
				gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
				termPod.Status.Phase = corev1.PodRunning
				gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
				gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())
				failNextPodList = true
				failCompensatingData = true
			},
			failApply: func(statusMap map[string]any) error {
				if !failCompensatingData {
					return nil
				}
				if cv, ok := statusMap["configVersion"].(map[string]any); ok && configAppliedVersion(cv) == 1 {
					failCompensatingData = false
					sawCompensatingDataRejection = true
					return fmt.Errorf("simulated apiserver compensating write failure")
				}
				return nil
			},
		}
		f.reconciler.Client = hookClient
		f.reconciler.APIReader = hookClient

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("simulated apiserver PodList timeout"))
		gomega.Expect(armedDualFault).To(gomega.BeTrue())
		gomega.Expect(sawCompensatingDataRejection).To(gomega.BeTrue(), "expected selective rejection of compensating Applied=1 data apply")
		f.reconciler.Client = baseClient
		f.reconciler.APIReader = baseReader

		// Verify etcd now holds ConfigApplied=False/GateError, Applied=Desired=2, 256 tentative Hostnames, 256 Listeners, 1 LegacyCarveOuts.
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond).NotTo(gomega.BeNil())
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("GateError"))
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.Hostnames).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

		// Reset snapshot publisher (cold-start empty xDS cache) while keeping terminating Pod.
		// Next reconcile MUST NOT hit ConfigurationError; it must reconstruct s000 /health on 18080
		// with ConfigApplied=False, Programmed=False, and 1 total PUT.
		f.snapshots.publisher = newFakeSnapshotPublisher()
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", 0))
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		hasListener, hasHealth, has403 := ctx.inspectHostOn(18080, "s000.example.com")
		gomega.Expect(hasListener).To(gomega.BeTrue(), "recovery pass after cold restart must keep legacy 18080 listener")
		gomega.Expect(hasHealth).To(gomega.BeTrue(), "recovery pass must keep s000 /health on 18080")
		gomega.Expect(has403).To(gomega.BeFalse())

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		var gwObj gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gwObj)).To(gomega.Succeed())
		progCond := meta.FindStatusCondition(gwObj.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		gomega.Expect(progCond.Status).To(gomega.Equal(metav1.ConditionFalse))

		// Drain terminating Pod -> next reconciles promote (ConfigApplied=True, Programmed=True), clear LegacyCarveOuts,
		// restore all 256 live ProtectionDomains, drop 18080 listener, and keep 1 total PUT.
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), termPod)).To(gomega.Succeed())
		termPod.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, termPod)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
		gomega.Expect(tunnel.Status.Listeners).To(gomega.HaveLen(1))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).To(gomega.HaveLen(256))
		gomega.Expect(tunnel.Status.Listeners[0].ProtectionDomains).NotTo(gomega.ContainElement(gomega.HaveField("Name", "web-public")))
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue))
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gwObj)).To(gomega.Succeed())
		progCond = meta.FindStatusCondition(gwObj.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		gomega.Expect(progCond.Status).To(gomega.Equal(metav1.ConditionTrue))
		hasListener, hasHealth, _ = ctx.inspectHostOn(18080, "s000.example.com")
		gomega.Expect(hasListener).To(gomega.BeFalse())
		gomega.Expect(hasHealth).To(gomega.BeFalse())
	})

	ginkgo.It("Finding 4D-15: interrupted Step C clears committed LegacyCarveOuts before later RemoteError demotion so shadow route never revives", func() {
		f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(false)
		ns := f.gatewayKey.Namespace

		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		// Converge active Pod to v2, then reject Step C (the post-promotion data apply
		// clearing LegacyCarveOuts after ConfigApplied=True commits).
		f.prober.version = 2
		failStepCClear := true
		sawStepCReject := false
		baseClient := f.reconciler.Client
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: tunnel.Name,
			failApply: func(statusMap map[string]any) error {
				if !failStepCClear {
					return nil
				}
				cv, hasCV := statusMap["configVersion"].(map[string]any)
				lco, hasLCO := statusMap["legacyCarveOuts"].([]any)
				if hasCV && configAppliedVersion(cv) == 2 && hasLCO && len(lco) == 0 {
					failStepCClear = false
					sawStepCReject = true
					return fmt.Errorf("simulated Step C legacyCarveOuts clear failure")
				}
				return nil
			},
		}

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("simulated Step C legacyCarveOuts clear failure"))
		gomega.Expect(sawStepCReject).To(gomega.BeTrue())
		f.reconciler.Client = baseClient

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond).NotTo(gomega.BeNil())
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

		// Inject a terminating Running Pod and trigger a transient Cloudflare GET error
		// (GetTunnelConfiguration) in the next reconcile. Committed LegacyCarveOuts must
		// clear BEFORE RemoteError demotes ConfigApplied away from True.
		termPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "dataplane-stepc-term",
				Namespace:  ns,
				Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
				Labels: map[string]string{
					dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
					dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
		termPod.Status.Phase = corev1.PodRunning
		gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())

		f.clock = f.clock.Add(f.reconciler.Freshness.TTL(freshness.GradeTraffic) + time.Second)
		f.remote.getConfigErr = fmt.Errorf("simulated Cloudflare GET error")
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("simulated Cloudflare GET error"))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("RemoteError"))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty(), "committed LegacyCarveOuts must be cleared before RemoteError demotion")

		// Recover GetTunnelConfiguration while terminating Pod remains: recovered snapshot
		// MUST NEVER restore /health on 18080, LegacyCarveOuts stays empty, and ConfigApplied
		// is False/Pending awaiting xDS ACK (no shadow revival), with 1 total PUT.
		f.remote.getConfigErr = nil
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		hasHealth, has403 := inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse(), "recovered snapshot must NEVER revive legacy /health on 18080")
		gomega.Expect(has403).To(gomega.BeTrue())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("Pending"))

		// ACK new xDS snapshot and finish Pod drain -> clean promotion with 1 total PUT.
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), termPod)).To(gomega.Succeed())
		termPod.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, termPod)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		hasHealth, has403 = inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse())
		gomega.Expect(has403).To(gomega.BeTrue())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue))
	})

	ginkgo.It("Finding 4D-16: failCloudflaredCompile clears committed LegacyCarveOuts before ConfigurationError demotion so revert never revives shadow", func() {
		setup := setupCaseA256()
		f := setup.f
		ns := f.gatewayKey.Namespace
		tunnel := setup.tunnel
		protOnlyRoute := setup.protOnlyRoute
		inspectS000On18080 := setup.inspectS000On18080

		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		// Converge Pod to v2, interrupt Step C clear so etcd holds ConfigApplied=True + Applied=Desired=2 + LegacyCarveOuts=1.
		f.prober.version = 2
		failStepCClear := true
		baseClient := f.reconciler.Client
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: tunnel.Name,
			failApply: func(statusMap map[string]any) error {
				if !failStepCClear {
					return nil
				}
				cv, hasCV := statusMap["configVersion"].(map[string]any)
				lco, hasLCO := statusMap["legacyCarveOuts"].([]any)
				if hasCV && configAppliedVersion(cv) == 2 && hasLCO && len(lco) == 0 {
					failStepCClear = false
					return fmt.Errorf("simulated Step C legacyCarveOuts clear failure")
				}
				return nil
			},
		}
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("simulated Step C legacyCarveOuts clear failure"))
		f.reconciler.Client = baseClient

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

		// Add 257th domain -> triggers ConfigurationError path. First fail LegacyCarveOuts clear
		// and verify ConfigApplied=True stays intact; then allow clear and verify LegacyCarveOuts=0
		// before ConfigurationError demotes ConfigApplied=False.
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "prot-only"}, protOnlyRoute)).To(gomega.Succeed())
		protOnlyRoute.Spec.Hostnames = append(protOnlyRoute.Spec.Hostnames, "overflow-257.example.com")
		gomega.Expect(f.direct.Update(f.ctx, protOnlyRoute)).To(gomega.Succeed())

		failClearBeforeCompile := true
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: tunnel.Name,
			failApply: func(statusMap map[string]any) error {
				if !failClearBeforeCompile {
					return nil
				}
				lco, hasLCO := statusMap["legacyCarveOuts"].([]any)
				if hasLCO && len(lco) == 0 {
					failClearBeforeCompile = false
					return fmt.Errorf("simulated clear failure before ConfigurationError")
				}
				return nil
			},
		}
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("simulated clear failure before ConfigurationError"))
		f.reconciler.Client = baseClient
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue), "clear failure must abort before dropping ConfigApplied=True")
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("exceeds maximum 256")))
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty(), "committed LegacyCarveOuts must be cleared before ConfigurationError demotion")
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("ConfigurationError"))

		// Revert to 256 domains with a finalizer-held terminating Pod -> recovered snapshot must enforce
		// 403 and NEVER revive s000 /health on 18080, keeping 1 total PUT.
		termPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "dataplane-4d16-term",
				Namespace:  ns,
				Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
				Labels: map[string]string{
					dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
					dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
		termPod.Status.Phase = corev1.PodRunning
		gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())

		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "prot-only"}, protOnlyRoute)).To(gomega.Succeed())
		protOnlyRoute.Spec.Hostnames = []gatewayv1.Hostname{"ponly.example.com"}
		gomega.Expect(f.direct.Update(f.ctx, protOnlyRoute)).To(gomega.Succeed())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		hasHealth, has403 := inspectS000On18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse(), "reverted 256-domain snapshot must NEVER revive s000 /health on 18080")
		gomega.Expect(has403).To(gomega.BeTrue())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
	})

	ginkgo.It("Finding 4D-17: lagging informer Client.Get or concurrent promotion race never publishes stale shadow or recreates retired LegacyCarveOuts", func() {
		// Subcase A: Lagging Client.Get returns pre-promotion Tunnel while APIReader holds live committed state
		// (both with Step C already succeeded and with Step C previously interrupted).
		for _, stepCInterrupted := range []bool{false, true} {
			f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(false)
			ns := f.gatewayKey.Namespace

			assertPreEnvoyACKShadowHold(f)
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))

			var stalePrePromotion v1alpha1.CloudflareTunnel
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &stalePrePromotion)).To(gomega.Succeed())
			gomega.Expect(stalePrePromotion.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

			f.prober.version = 2
			baseClient := f.reconciler.Client
			if stepCInterrupted {
				failStepCClear := true
				f.reconciler.Client = &tunnelApplyHookClient{
					Client:     baseClient,
					tunnelName: tunnel.Name,
					failApply: func(statusMap map[string]any) error {
						if !failStepCClear {
							return nil
						}
						cv, hasCV := statusMap["configVersion"].(map[string]any)
						lco, hasLCO := statusMap["legacyCarveOuts"].([]any)
						if hasCV && configAppliedVersion(cv) == 2 && hasLCO && len(lco) == 0 {
							failStepCClear = false
							return fmt.Errorf("simulated Step C clear failure")
						}
						return nil
					},
				}
				_, err = f.reconciler.Reconcile(f.ctx, f.request)
				gomega.Expect(err).To(gomega.HaveOccurred())
				f.reconciler.Client = baseClient
			} else {
				_, err = f.reconciler.Reconcile(f.ctx, f.request)
				gomega.Expect(err).NotTo(gomega.HaveOccurred())
			}

			termPod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "dataplane-lag-term",
					Namespace:  ns,
					Finalizers: []string{"test.flareway.bhyoo.com/terminating"},
					Labels: map[string]string{
						dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
						dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "envoy", Image: "envoyproxy/envoy:v1.32.0"}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
			termPod.Status.Phase = corev1.PodRunning
			gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
			gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())

			// Wrap Client so Client.Get returns stalePrePromotion while APIReader (f.direct) holds committed state.
			f.reconciler.Client = &laggingTunnelGetClient{
				Client:    baseClient,
				tunnelKey: f.tunnelKey,
				stale:     stalePrePromotion.DeepCopy(),
			}
			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			_, err = f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			f.reconciler.Client = baseClient

			gomega.Expect(f.remote.updates).To(gomega.Equal(1), "stepCInterrupted=%v must emit 0 extra PUTs", stepCInterrupted)
			hasHealth, has403 := inspectPort18080()
			gomega.Expect(hasHealth).To(gomega.BeFalse(), "stepCInterrupted=%v must never publish stale shadow /health on 18080", stepCInterrupted)
			gomega.Expect(has403).To(gomega.BeTrue(), "stepCInterrupted=%v must keep 403 block on 18080", stepCInterrupted)
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
			cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
			gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue))
			gomega.Expect(cfgCond.Reason).To(gomega.Equal("Applied"))
		}

		// Subcase B: Concurrent race without lagging Client (initial read sees pre-promotion v1 tunnel,
		// then another worker commits ConfigApplied=True/Applied=2 before validateGatewayTunnelWriter runs).
		f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(false)
		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		// Reset snapshot publisher so we directly prove the raced pass never calls SetSnapshot with stale shadow.
		f.snapshots.publisher = newFakeSnapshotPublisher()
		f.prober.version = 2
		racedCommitted := false
		baseReader := f.reconciler.APIReader
		f.reconciler.APIReader = &raceTunnelAPIReader{
			Reader:    baseReader,
			tunnelKey: f.tunnelKey,
			onSecondGet: func() {
				if racedCommitted {
					return
				}
				racedCommitted = true
				var gw gatewayv1.Gateway
				gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
				var curTunnel v1alpha1.CloudflareTunnel
				gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &curTunnel)).To(gomega.Succeed())
				appPD := ""
				appDigest := ""
				pubNewPD := ""
				for _, hs := range curTunnel.Status.Hostnames {
					if hs.AccessApplication != "" {
						appPD = hs.ProtectionDomain
						appDigest = hs.AccessBinding
					}
				}
				for _, ls := range curTunnel.Status.Listeners {
					if ls.Name != "web" {
						continue
					}
					for _, pd := range ls.ProtectionDomains {
						if pd.Name != "web" && pd.Name != "web-public" && !pd.Protected {
							pubNewPD = pd.Name
						}
					}
				}
				gomega.Expect(pubNewPD).NotTo(gomega.BeEmpty())
				commitWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
				commitIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
				v2Hostnames := []v1alpha1.CloudflareTunnelHostnameStatus{
					{Hostname: "app.example.com", ProtectionDomain: pubNewPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 2},
					{Hostname: "app.example.com", ProtectionDomain: appPD, AccessApplication: f.gatewayKey.Namespace + "/app-a", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 2, AccessBinding: appDigest},
					{Hostname: "other.example.com", ProtectionDomain: "web", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 2},
				}
				v2Config := curTunnel.Status.ConfigVersion
				v2Config.Applied = 2
				gomega.Expect(commitWriter.patchTunnelGatewayData(f.ctx, commitIR, &curTunnel, v2Config, v2Hostnames, curTunnel.Status.Listeners, nil)).To(gomega.Succeed())
				gomega.Expect(commitWriter.patchTunnelGatewayConditions(f.ctx, commitIR, &curTunnel, metav1.NewTime(f.clock),
					gatewayTunnelCondition(&curTunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "promoted concurrently", metav1.NewTime(f.clock)))).To(gomega.Succeed())
			},
		}

		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(racedCommitted).To(gomega.BeTrue())
		f.reconciler.APIReader = baseReader
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond))

		// Verify the raced pass NEVER published the stale shadow snapshot or re-wrote LegacyCarveOuts.
		f.snapshots.publisher.mu.RLock()
		publishedSnap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(publishedSnap).To(gomega.BeNil(), "raced pass must requeue cleanly without publishing stale shadow snapshot")
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())

		// Follow-up reconcile translates from fresh currentTunnel without ShadowOnly and enforces 403 on 18080.
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))
		hasHealth, has403 := inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse())
		gomega.Expect(has403).To(gomega.BeTrue())
	})

	ginkgo.It("Finding 4D-18: healthy converged v0.5.0 Tunnel (Case A and Case B) can start and complete wildcard carve-out migration", func() {
		// Case A: healthy converged v0.5.0 Tunnel (ConfigApplied=True/Applied, Applied==Desired==1,
		// LegacyCarveOuts empty) with unprotected wildcard on 18080 + new Access carve-out.
		f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(false)
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(seedWriter.patchTunnelGatewayConditions(
			f.ctx, seedIR, &tunnel, metav1.NewTime(f.clock),
			gatewayTunnelCondition(&tunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "healthy v0.5.0 applied", metav1.NewTime(f.clock)),
		)).To(gomega.Succeed())

		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.BeNumerically(">", time.Millisecond),
			"healthy v0.5.0 Case A must publish shadow xDS instead of looping on 1ms stale requeue")
		gomega.Expect(f.remote.updates).To(gomega.Equal(0))
		hasHealth, has403 := inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeTrue())
		gomega.Expect(has403).To(gomega.BeFalse())

		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		f.prober.version = 2
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
		gomega.Expect(meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionTrue))

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		hasHealth, has403 = inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse())
		gomega.Expect(has403).To(gomega.BeTrue())

		// Case B: healthy converged v0.5.0 Tunnel at the 256-entry protectionDomains cap.
		ctxB := setupCaseB256(func(ns string, splitHosts []string, protOnlyHost, wildHost, appDigest string, pubHashFor, appHashFor func(string) string) ([]v1alpha1.CloudflareTunnelHostnameStatus, []v1alpha1.CloudflareProtectionDomainStatus) {
			seedHostnames := make([]v1alpha1.CloudflareTunnelHostnameStatus, 0, 256)
			for idx, h := range splitHosts {
				if idx < len(splitHosts)-1 {
					pubPD := pubHashFor(h)
					if idx == 0 {
						pubPD = "web-public"
					}
					seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
						Hostname: h, ProtectionDomain: pubPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
					})
				}
				seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
					Hostname: h, ProtectionDomain: appHashFor(h), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest,
				})
			}
			seedHostnames = append(seedHostnames,
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: protOnlyHost, ProtectionDomain: appHashFor(protOnlyHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
				v1alpha1.CloudflareTunnelHostnameStatus{Hostname: wildHost, ProtectionDomain: appHashFor(wildHost), AccessApplication: ns + "/app-caseb", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
			)
			return seedHostnames, []v1alpha1.CloudflareProtectionDomainStatus{{Name: "web-public", EnvoyPort: 18080}}
		})
		fB := ctxB.f
		var tunnelB v1alpha1.CloudflareTunnel
		gomega.Expect(fB.direct.Get(fB.ctx, fB.tunnelKey, &tunnelB)).To(gomega.Succeed())
		var gwB gatewayv1.Gateway
		gomega.Expect(fB.direct.Get(fB.ctx, fB.gatewayKey, &gwB)).To(gomega.Succeed())
		seedWriterB := &GatewayReconciler{Client: fB.direct, APIReader: fB.direct, Scheme: fB.direct.Scheme()}
		seedIRB := &ir.Gateway{Key: fB.gatewayKey, UID: gwB.UID}
		gomega.Expect(seedWriterB.patchTunnelGatewayConditions(
			fB.ctx, seedIRB, &tunnelB, metav1.NewTime(fB.clock),
			gatewayTunnelCondition(&tunnelB, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "healthy v0.5.0 case B applied", metav1.NewTime(fB.clock)),
		)).To(gomega.Succeed())

		resB, err := fB.reconciler.Reconcile(fB.ctx, fB.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(resB.RequeueAfter).To(gomega.BeNumerically(">", time.Millisecond),
			"healthy v0.5.0 Case B must publish shadow xDS instead of looping on 1ms stale requeue")
		gomega.Expect(fB.snapshots.ACK(fB.gatewayKey.String())).To(gomega.Succeed())
		_, err = fB.reconciler.Reconcile(fB.ctx, fB.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(fB.remote.updates).To(gomega.Equal(1))

		gomega.Expect(fB.snapshots.ACK(fB.gatewayKey.String())).To(gomega.Succeed())
		fB.prober.version = 2
		_, err = fB.reconciler.Reconcile(fB.ctx, fB.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(fB.direct.Get(fB.ctx, fB.tunnelKey, &tunnelB)).To(gomega.Succeed())
		gomega.Expect(tunnelB.Status.ConfigVersion.Applied).To(gomega.Equal(int64(2)))
		gomega.Expect(tunnelB.Status.LegacyCarveOuts).To(gomega.BeEmpty())
	})

	ginkgo.It("Finding 4D-19: rejected Gateway clears committed LegacyCarveOuts before GatewayInvalid demotion so repair never revives shadow route", func() {
		f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(false)
		ns := f.gatewayKey.Namespace

		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		// Promote v2 with interrupted Step C so ConfigApplied=True/Applied holds LegacyCarveOuts=[app.example.com].
		f.prober.version = 2
		failStepCClear := true
		baseClient := f.reconciler.Client
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: tunnel.Name,
			failApply: func(statusMap map[string]any) error {
				if !failStepCClear {
					return nil
				}
				lco, hasLCO := statusMap["legacyCarveOuts"].([]any)
				if hasLCO && len(lco) == 0 {
					failStepCClear = false
					return fmt.Errorf("simulated Step C clear failure")
				}
				return nil
			},
		}
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		f.reconciler.Client = baseClient

		// Transition tunnel.Status.Hostnames for app-a to Blocked (no Forwarding entry, so
		// syncRejectedGatewayTunnelRevocation reaches GatewayInvalid directly), while keeping
		// ConfigApplied=True/Applied and LegacyCarveOuts=[app.example.com].
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		blockedHostnames := slices.Clone(tunnel.Status.Hostnames)
		for i := range blockedHostnames {
			if blockedHostnames[i].AccessApplication != "" {
				blockedHostnames[i].Guard = v1alpha1.HostnameGuardBlocked
			}
		}
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		patchWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		patchIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
		gomega.Expect(patchWriter.patchTunnelGatewayData(
			f.ctx, patchIR, &tunnel, tunnel.Status.ConfigVersion, blockedHostnames, tunnel.Status.Listeners, tunnel.Status.LegacyCarveOuts,
		)).To(gomega.Succeed())

		// Make Gateway top-level invalid and drain dataplane Pod.
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		gw.Spec.Addresses = []gatewayv1.GatewaySpecAddress{{Type: new(gatewayv1.IPAddressType), Value: "192.0.2.1"}}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
		var pod corev1.Pod
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Namespace: ns, Name: "dataplane-0"}, &pod)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, &pod)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(&pod), &corev1.Pod{}))
		}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())
		var dep appsv1.Deployment
		depKey := types.NamespacedName{Namespace: ns, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		if getDepErr := f.direct.Get(f.ctx, depKey, &dep); getDepErr == nil {
			gomega.Expect(f.direct.Delete(f.ctx, &dep)).To(gomega.Succeed())
			gomega.Eventually(func() bool {
				return apierrors.IsNotFound(f.direct.Get(f.ctx, depKey, &appsv1.Deployment{}))
			}, 10*time.Second, 50*time.Millisecond).Should(gomega.BeTrue())
		}

		// Inject data-apply failure on the first write in syncRejectedGatewayTunnelRevocation.
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: tunnel.Name,
			failApply: func(statusMap map[string]any) error {
				lco, hasLCO := statusMap["legacyCarveOuts"].([]any)
				if hasLCO && len(lco) == 0 {
					return fmt.Errorf("simulated GatewayInvalid data apply failure")
				}
				return nil
			},
		}
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		f.reconciler.Client = baseClient

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond := meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond).NotTo(gomega.BeNil())
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionTrue),
			"failed LegacyCarveOuts clear must preserve ConfigApplied=True/Applied before GatewayInvalid can commit")
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("Applied"))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.HaveLen(1))

		// Retry without fault: LegacyCarveOuts clears and GatewayInvalid commits cleanly.
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		cfgCond = meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgCond.Reason).To(gomega.Equal("GatewayInvalid"))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())

		// Repair Gateway and bring dataplane Pod back: /health must NEVER revive on 18080.
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		gw.Spec.Addresses = nil
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
		pod = corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "dataplane-0", Namespace: ns,
				Labels: map[string]string{
					dataplane.GatewayLabelKey:         dataplane.GatewayLabelValueForKey(ns, f.gatewayKey.Name),
					dataplane.StandardGatewayLabelKey: dataplane.StandardGatewayLabelValue(f.gatewayKey.Name),
				},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "cloudflared", Image: "example.invalid/cloudflared:latest"}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, &pod)).To(gomega.Succeed())
		pod.Status.Phase = corev1.PodRunning
		pod.Status.PodIP = "10.0.0.7"
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &pod)).To(gomega.Succeed())

		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		hasHealth, has403 := inspectPort18080()
		gomega.Expect(hasHealth).To(gomega.BeFalse(), "repaired Gateway must not revive /health on retired 18080")
		gomega.Expect(has403).To(gomega.BeTrue(), "repaired Gateway must keep 403 block on 18080")
	})

	ginkgo.It("Finding 4D-20: cleanup direct read vetoes superseding promotion/version before SetSnapshot and write-path guards veto stale projections", func() {
		// Subcase A: Concurrent promotion (completed Step C and interrupted newer v3) lands on the
		// 3rd direct Get (inside clearCommittedLegacyCarveOuts after validateGatewayTunnelWriter).
		for _, interruptedNewer := range []bool{false, true} {
			f, tunnel, inspectPort18080 := setupWildcardLegacyUpgrade(false)
			assertPreEnvoyACKShadowHold(f)
			_, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))

			f.snapshots.publisher = newFakeSnapshotPublisher()
			f.prober.version = 2
			racedAtCleanup := false
			baseReader := f.reconciler.APIReader
			f.reconciler.APIReader = &raceTunnelAPIReader{
				Reader:    baseReader,
				tunnelKey: f.tunnelKey,
				onThirdGet: func() {
					if racedAtCleanup {
						return
					}
					racedAtCleanup = true
					var gw gatewayv1.Gateway
					gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
					var curTunnel v1alpha1.CloudflareTunnel
					gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &curTunnel)).To(gomega.Succeed())
					appPD, appDigest, pubNewPD := "", "", ""
					for _, hs := range curTunnel.Status.Hostnames {
						if hs.AccessApplication != "" {
							appPD = hs.ProtectionDomain
							appDigest = hs.AccessBinding
						}
					}
					for _, ls := range curTunnel.Status.Listeners {
						if ls.Name != "web" {
							continue
						}
						for _, pd := range ls.ProtectionDomains {
							if pd.Name != "web" && pd.Name != "web-public" && !pd.Protected {
								pubNewPD = pd.Name
							}
						}
					}
					gomega.Expect(pubNewPD).NotTo(gomega.BeEmpty())
					commitWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
					commitIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}
					v2Hostnames := []v1alpha1.CloudflareTunnelHostnameStatus{
						{Hostname: "app.example.com", ProtectionDomain: pubNewPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 2},
						{Hostname: "app.example.com", ProtectionDomain: appPD, AccessApplication: f.gatewayKey.Namespace + "/app-a", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 2, AccessBinding: appDigest},
						{Hostname: "other.example.com", ProtectionDomain: "web", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 2},
					}
					cfg := curTunnel.Status.ConfigVersion
					if interruptedNewer {
						cfg.Desired = 3
						cfg.Applied = 2
						cfg.Remote = 3
						cfg.DesiredHash = "v3-hash"
						gomega.Expect(commitWriter.patchTunnelGatewayData(f.ctx, commitIR, &curTunnel, cfg, v2Hostnames, curTunnel.Status.Listeners, nil)).To(gomega.Succeed())
					} else {
						cfg.Applied = 2
						gomega.Expect(commitWriter.patchTunnelGatewayData(f.ctx, commitIR, &curTunnel, cfg, v2Hostnames, curTunnel.Status.Listeners, nil)).To(gomega.Succeed())
						gomega.Expect(commitWriter.patchTunnelGatewayConditions(f.ctx, commitIR, &curTunnel, metav1.NewTime(f.clock),
							gatewayTunnelCondition(&curTunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "promoted at cleanup", metav1.NewTime(f.clock)))).To(gomega.Succeed())
					}
				},
			}

			res, err := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(racedAtCleanup).To(gomega.BeTrue())
			f.reconciler.APIReader = baseReader
			gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
				"cleanup-stage race (interruptedNewer=%v) must veto SetSnapshot and requeue cleanly", interruptedNewer)

			f.snapshots.publisher.mu.RLock()
			publishedSnap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(publishedSnap).To(gomega.BeNil(),
				"cleanup-stage race (interruptedNewer=%v) must NOT publish stale shadow snapshot", interruptedNewer)
			gomega.Expect(f.remote.updates).To(gomega.Equal(1))

			if !interruptedNewer {
				_, err = f.reconciler.Reconcile(f.ctx, f.request)
				gomega.Expect(err).NotTo(gomega.HaveOccurred())
				hasHealth, has403 := inspectPort18080()
				gomega.Expect(hasHealth).To(gomega.BeFalse())
				gomega.Expect(has403).To(gomega.BeTrue())
			}
			_ = tunnel
		}

		// Subcase B: Write-path projection guard vetoes stale patchTunnelGatewayData,
		// patchTunnelGatewayConditions, and patchTunnelGatewayStatus after a superseding commit.
		f, tunnel, _ := setupWildcardLegacyUpgrade(false)
		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())

		var staleV2 v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &staleV2)).To(gomega.Succeed())
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())

		supersedeWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		irGW := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID, Generation: gw.Generation}
		var live v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &live)).To(gomega.Succeed())
		v3Config := v1alpha1.CloudflareTunnelConfigVersion{Desired: 3, DesiredHash: "v3-superseded-hash", Applied: 3, Remote: 3}
		gomega.Expect(supersedeWriter.patchTunnelGatewayData(f.ctx, irGW, &live, v3Config, live.Status.Hostnames, live.Status.Listeners, nil)).To(gomega.Succeed())
		gomega.Expect(supersedeWriter.patchTunnelGatewayConditions(f.ctx, irGW, &live, metav1.NewTime(f.clock),
			gatewayTunnelCondition(&live, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "v3 committed", metav1.NewTime(f.clock)))).To(gomega.Succeed())

		staleWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		gomega.Expect(staleWriter.patchTunnelGatewayData(f.ctx, irGW, staleV2.DeepCopy(), staleV2.Status.ConfigVersion, staleV2.Status.Hostnames, staleV2.Status.Listeners, staleV2.Status.LegacyCarveOuts)).To(gomega.HaveOccurred())
		gomega.Expect(staleWriter.patchTunnelGatewayConditions(f.ctx, irGW, staleV2.DeepCopy(), metav1.NewTime(f.clock),
			gatewayTunnelCondition(&staleV2, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "Pending", "stale pending", metav1.NewTime(f.clock)))).To(gomega.HaveOccurred())
		gomega.Expect(staleWriter.patchTunnelGatewayStatus(f.ctx, irGW, staleV2.DeepCopy(), staleV2.Status.ConfigVersion, staleV2.Status.Hostnames, staleV2.Status.Listeners, staleV2.Status.LegacyCarveOuts,
			gatewayTunnelCondition(&staleV2, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionFalse, "Pending", "stale demote", metav1.NewTime(f.clock)))).To(gomega.HaveOccurred())

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(tunnel.Status.ConfigVersion.Desired).To(gomega.Equal(int64(3)))
		gomega.Expect(tunnel.Status.ConfigVersion.Applied).To(gomega.Equal(int64(3)))
		gomega.Expect(tunnel.Status.ConfigVersion.DesiredHash).To(gomega.Equal("v3-superseded-hash"))
		gomega.Expect(tunnel.Status.LegacyCarveOuts).To(gomega.BeEmpty())
		gomega.Expect(meta.FindStatusCondition(tunnel.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionTrue))
	})

	ginkgo.It("Finding 4D-21: per-Gateway xDS publication fence vetoes post-cleanup promotion before SetSnapshot and enforces monotonic watermark", func() {
		// Subcase A: promotion commits right during ensureXDSClientCertificate (after
		// clearCommittedLegacyCarveOuts and after isGatewayGenerationSuperseded, right
		// before SetSnapshot). The publication fence must re-check CloudflareTunnel and
		// veto SetSnapshot cleanly with RequeueAfter=1ms.
		f, _, _ := setupWildcardLegacyUpgrade(false)
		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		gomega.Expect(f.remote.updates).To(gomega.Equal(1))

		f.snapshots.publisher = newFakeSnapshotPublisher()
		f.prober.version = 2
		racedBeforePublish := false
		baseClient := f.reconciler.Client
		f.reconciler.Client = &xdsSecretRaceClient{
			Client: baseClient,
			onCertGet: func() {
				if racedBeforePublish {
					return
				}
				racedBeforePublish = true
				var gw gatewayv1.Gateway
				gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
				var curTunnel v1alpha1.CloudflareTunnel
				gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &curTunnel)).To(gomega.Succeed())
				appPD, appDigest, pubNewPD := "", "", ""
				for _, hs := range curTunnel.Status.Hostnames {
					if hs.AccessApplication != "" {
						appPD = hs.ProtectionDomain
						appDigest = hs.AccessBinding
					}
				}
				for _, ls := range curTunnel.Status.Listeners {
					if ls.Name != "web" {
						continue
					}
					for _, pd := range ls.ProtectionDomains {
						if pd.Name != "web" && pd.Name != "web-public" && !pd.Protected {
							pubNewPD = pd.Name
						}
					}
				}
				gomega.Expect(pubNewPD).NotTo(gomega.BeEmpty())
				commitWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
				commitIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID, Generation: gw.Generation}
				v2Hostnames := []v1alpha1.CloudflareTunnelHostnameStatus{
					{Hostname: "app.example.com", ProtectionDomain: pubNewPD, Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 2},
					{Hostname: "app.example.com", ProtectionDomain: appPD, AccessApplication: f.gatewayKey.Namespace + "/app-a", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 2, AccessBinding: appDigest},
					{Hostname: "other.example.com", ProtectionDomain: "web", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 2},
				}
				cfg := curTunnel.Status.ConfigVersion
				cfg.Applied = 2
				gomega.Expect(commitWriter.patchTunnelGatewayData(f.ctx, commitIR, &curTunnel, cfg, v2Hostnames, curTunnel.Status.Listeners, nil)).To(gomega.Succeed())
				gomega.Expect(commitWriter.patchTunnelGatewayConditions(f.ctx, commitIR, &curTunnel, metav1.NewTime(f.clock),
					gatewayTunnelCondition(&curTunnel, v1alpha1.CloudflareTunnelConditionConfigApplied, metav1.ConditionTrue, "Applied", "promoted during cert ensure", metav1.NewTime(f.clock)))).To(gomega.Succeed())
			},
		}

		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(racedBeforePublish).To(gomega.BeTrue())
		f.reconciler.Client = baseClient
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"post-cleanup promotion race before SetSnapshot must requeue cleanly")

		f.snapshots.publisher.mu.RLock()
		publishedSnap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(publishedSnap).To(gomega.BeNil(),
			"post-cleanup promotion race must veto SetSnapshot so stale shadow route cannot be published")

		// Subcase B: Two concurrent Reconcile goroutines racing on the same Gateway key:
		// goroutine 1 pauses right after isGatewayGenerationSuperseded (inside
		// ensureXDSClientCertificate) while goroutine 2 bumps Gateway generation and
		// runs Reconcile to publish gen-2's snapshot. Once goroutine 1 unblocks,
		// the per-Gateway xDS fence must veto goroutine 1 instead of overwriting gen-2's
		// snapshot.
		baseClient2 := f.reconciler.Client
		enteredCert := make(chan struct{})
		releaseCert := make(chan struct{})
		var releaseOnce sync.Once
		closeRelease := func() {
			releaseOnce.Do(func() {
				close(releaseCert)
			})
		}
		var pausedOnce atomic.Bool
		pausedClient := &xdsSecretRaceClient{
			Client: baseClient2,
			onCertGet: func() {
				if pausedOnce.CompareAndSwap(false, true) {
					close(enteredCert)
					<-releaseCert
				}
			},
		}
		recSnapshots := &recordingSnapshotPublisher{base: newFakeSnapshotPublisher()}
		f.reconciler.Client = pausedClient
		f.reconciler.Snapshots = recSnapshots

		g1Ctx, g1Cancel := context.WithCancel(f.ctx)
		g1Done := make(chan struct{})
		ginkgo.DeferCleanup(func() {
			closeRelease()
			timer := time.NewTimer(10 * time.Second)
			defer timer.Stop()
			select {
			case <-g1Done:
			case <-timer.C:
				g1Cancel()
				cancelTimer := time.NewTimer(5 * time.Second)
				defer cancelTimer.Stop()
				select {
				case <-g1Done:
				case <-cancelTimer.C:
					ginkgo.Fail("timed out waiting for paused Finding 4D-21 reconcile goroutine to exit before cleanup")
				}
			}
			g1Cancel()
			f.reconciler.Client = baseClient2
		})

		var g1Err error
		go func() {
			defer ginkgo.GinkgoRecover()
			defer close(g1Done)
			_, g1Err = f.reconciler.Reconcile(g1Ctx, f.request)
		}()

		enteredTimer := time.NewTimer(10 * time.Second)
		defer enteredTimer.Stop()
		select {
		case <-enteredCert:
		case <-enteredTimer.C:
			ginkgo.Fail("timed out waiting for goroutine 1 to enter xDS client cert Get")
		}
		// Advance Gateway generation while goroutine 1 is paused (subsequent client
		// gets pass through pausedClient immediately) and let goroutine 2 publish gen-2.
		gomega.Eventually(func() error {
			var gw gatewayv1.Gateway
			if err := f.direct.Get(f.ctx, f.gatewayKey, &gw); err != nil {
				return err
			}
			extra := gatewayv1.Hostname("gen-newer.example.com")
			gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
				Name: "extra", Hostname: &extra, Port: 8080, Protocol: gatewayv1.HTTPProtocolType,
			})
			return f.direct.Update(f.ctx, &gw)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		_, g2Err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(g2Err).NotTo(gomega.HaveOccurred())
		countAfterG2 := recSnapshots.countFor(f.gatewayKey.String())
		gomega.Expect(countAfterG2).To(gomega.Equal(1))

		closeRelease()
		doneTimer := time.NewTimer(10 * time.Second)
		defer doneTimer.Stop()
		select {
		case <-g1Done:
		case <-doneTimer.C:
			ginkgo.Fail("timed out waiting for goroutine 1 to finish")
		}
		f.reconciler.Client = baseClient2
		gomega.Expect(g1Err).NotTo(gomega.HaveOccurred())
		gomega.Expect(recSnapshots.countFor(f.gatewayKey.String())).To(gomega.Equal(countAfterG2),
			"resumed older goroutine must NOT publish an obsolete xDS snapshot over goroutine 2")
	})

	ginkgo.It("Finding 4D-22: tunnelTranslationStale detects UID, Generation, mode, and writer provenance changes on cleanup read", func() {
		// Direct unit matrix for tunnelTranslationStale coverage.
		baseGW := &ir.Gateway{Key: types.NamespacedName{Namespace: "default", Name: "edge"}, UID: types.UID("gw-uid-1")}
		baseTunnel := &v1alpha1.CloudflareTunnel{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default", Name: "edge", UID: types.UID("tunnel-uid-1"), Generation: 3,
			},
			Spec: v1alpha1.CloudflareTunnelSpec{
				AccountRef: corev1.LocalObjectReference{Name: "acct"},
			},
			Status: v1alpha1.CloudflareTunnelStatus{
				TunnelID:   "tun-1",
				AccountID:  "acc-1",
				GatewayUID: types.UID("gw-uid-1"),
				GatewayRef: &corev1.LocalObjectReference{Name: "edge"},
			},
		}
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, baseTunnel.DeepCopy())).To(gomega.BeFalse())

		diffUID := baseTunnel.DeepCopy()
		diffUID.UID = "tunnel-uid-2"
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, diffUID)).To(gomega.BeTrue(), "UID change must mark translation stale")

		diffGen := baseTunnel.DeepCopy()
		diffGen.Generation = 4
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, diffGen)).To(gomega.BeTrue(), "Generation change must mark translation stale")

		diffMode := baseTunnel.DeepCopy()
		diffMode.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeDirect
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, diffMode)).To(gomega.BeTrue(), "tunnelConfigurationMode change must mark translation stale")

		diffTunnelID := baseTunnel.DeepCopy()
		diffTunnelID.Status.TunnelID = "tun-2"
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, diffTunnelID)).To(gomega.BeTrue(), "TunnelID change must mark translation stale")

		diffAccountID := baseTunnel.DeepCopy()
		diffAccountID.Status.AccountID = "acc-2"
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, diffAccountID)).To(gomega.BeTrue(), "AccountID change must mark translation stale")

		diffGatewayUID := baseTunnel.DeepCopy()
		diffGatewayUID.Status.GatewayUID = "gw-uid-2"
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, diffGatewayUID)).To(gomega.BeTrue(), "GatewayUID change must mark translation stale")

		diffGatewayRef := baseTunnel.DeepCopy()
		diffGatewayRef.Status.GatewayRef = &corev1.LocalObjectReference{Name: "other"}
		gomega.Expect(tunnelTranslationStale(baseGW, baseTunnel, diffGatewayRef)).To(gomega.BeTrue(), "GatewayRef change must mark translation stale")

		// Envtest race: Tunnel Spec.DNS.RecordComment bumps Tunnel.Generation on the 3rd direct Get
		// (inside clearCommittedLegacyCarveOuts after validateGatewayTunnelWriter already ran).
		f, _, _ := setupWildcardLegacyUpgrade(false)
		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		f.snapshots.publisher = newFakeSnapshotPublisher()

		racedOnThirdGet := false
		baseReader := f.reconciler.APIReader
		f.reconciler.APIReader = &raceTunnelAPIReader{
			Reader:    baseReader,
			tunnelKey: f.tunnelKey,
			onThirdGet: func() {
				if racedOnThirdGet {
					return
				}
				racedOnThirdGet = true
				gomega.Eventually(func() error {
					var cur v1alpha1.CloudflareTunnel
					if err := f.direct.Get(f.ctx, f.tunnelKey, &cur); err != nil {
						return err
					}
					cur.Spec.DNS.RecordComment = "bumped-at-cleanup-read"
					return f.direct.Update(f.ctx, &cur)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
			},
		}

		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(racedOnThirdGet).To(gomega.BeTrue())
		f.reconciler.APIReader = baseReader
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"Tunnel spec/Generation change at cleanup read must mark translation stale and requeue")
		f.snapshots.publisher.mu.RLock()
		publishedSnap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(publishedSnap).To(gomega.BeNil(),
			"Tunnel spec/Generation change at cleanup read must veto SetSnapshot")
	})

	ginkgo.It("Finding 4D-23: validateTunnelProjectionBaseline protects Hostnames, Listeners, and LegacyCarveOuts against same-version SSA retries", func() {
		f, _, _ := setupWildcardLegacyUpgrade(false)
		assertPreEnvoyACKShadowHold(f)
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		f.prober.version = 2
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		var staleV2 v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &staleV2)).To(gomega.Succeed())
		irGW := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID, Generation: gw.Generation}

		// A concurrent same-version write appends an updated Hostname/Listener projection
		// (e.g. a LegacyCarveOuts entry or Hostname status change) WITHOUT changing ConfigVersion
		// or ConfigApplied.
		newerWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		var live v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &live)).To(gomega.Succeed())
		updatedHostnames := append([]v1alpha1.CloudflareTunnelHostnameStatus{}, live.Status.Hostnames...)
		updatedHostnames = append(updatedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname:         "same-version-extra.example.com",
			ProtectionDomain: "web",
			Guard:            v1alpha1.HostnameGuardUnprotected,
			AppliedVersion:   live.Status.ConfigVersion.Applied,
		})
		gomega.Expect(newerWriter.patchTunnelGatewayData(f.ctx, irGW, &live, live.Status.ConfigVersion, updatedHostnames, live.Status.Listeners, live.Status.LegacyCarveOuts)).To(gomega.Succeed())

		staleWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
		staleErr := staleWriter.patchTunnelGatewayData(f.ctx, irGW, staleV2.DeepCopy(), staleV2.Status.ConfigVersion, staleV2.Status.Hostnames, staleV2.Status.Listeners, staleV2.Status.LegacyCarveOuts)
		gomega.Expect(errors.Is(staleErr, errTunnelProjectionMoved)).To(gomega.BeTrue(),
			"same-version Hostnames movement must trigger errTunnelProjectionMoved instead of clobbering newer Hostnames; got %v", staleErr)

		// Also verify Listeners and LegacyCarveOuts individually trip validateTunnelProjectionBaseline
		// against identical baselines (no Hostnames delta masking the comparison).
		liveWithListener := staleV2.DeepCopy()
		liveWithListener.Status.Listeners = append(liveWithListener.Status.Listeners, v1alpha1.CloudflareTunnelListenerStatus{Name: "extra-listener"})
		gomega.Expect(errors.Is(validateTunnelProjectionBaseline(&staleV2, liveWithListener), errTunnelProjectionMoved)).To(gomega.BeTrue())

		liveWithCarveOut := staleV2.DeepCopy()
		liveWithCarveOut.Status.LegacyCarveOuts = []v1alpha1.CloudflareTunnelLegacyCarveOutStatus{{
			Hostname: "app.example.com", Listener: "web", ProtectionDomain: "web-public-abc", EnvoyPort: 19080,
		}}
		gomega.Expect(errors.Is(validateTunnelProjectionBaseline(&staleV2, liveWithCarveOut), errTunnelProjectionMoved)).To(gomega.BeTrue())

		var after v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &after)).To(gomega.Succeed())
		gomega.Expect(after.Status.Hostnames).To(gomega.Equal(updatedHostnames))
	})

	ginkgo.It("Finding 4D-24: stale cached Gateway at Reconcile entry stops before provisioning implicit default CloudflareTunnel", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		ns := gw.Namespace
		className := gw.Spec.GatewayClassName

		// Create an implicit-tunnel gen-1 Gateway (no Infrastructure.ParametersRef) and snapshot it as stale.
		implicitGWName := "implicit-race-gw"
		implicitGWKey := types.NamespacedName{Namespace: ns, Name: implicitGWName}
		pubHost := gatewayv1.Hostname("implicit-race.example.com")
		gen1GW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: implicitGWName, Namespace: ns},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: className,
				Listeners:        []gatewayv1.Listener{{Name: "http", Hostname: &pubHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, gen1GW)).To(gomega.Succeed())
		var staleGen1 gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, implicitGWKey, &staleGen1)).To(gomega.Succeed())
		gomega.Expect(staleGen1.Generation).To(gomega.Equal(int64(1)))

		// Advance the live Gateway to gen-2 pointing explicitly to the already-created explicit tunnel.
		gomega.Eventually(func() error {
			var live gatewayv1.Gateway
			if err := f.direct.Get(f.ctx, implicitGWKey, &live); err != nil {
				return err
			}
			live.Spec.Infrastructure = &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{Group: v1alpha1.Group, Kind: "CloudflareTunnel", Name: f.tunnelKey.Name},
			}
			return f.direct.Update(f.ctx, &live)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		// Reconcile with Client returning stale gen-1 (no ParametersRef) while APIReader reads live gen-2.
		baseClient := f.reconciler.Client
		f.reconciler.Client = &qa92StaleGatewayClient{
			Client:     baseClient,
			gatewayKey: implicitGWKey,
			stale:      staleGen1.DeepCopy(),
		}
		defer func() { f.reconciler.Client = baseClient }()

		res, err := f.reconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: implicitGWKey})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res).To(gomega.Equal(ctrl.Result{}))

		var defaultTunnel v1alpha1.CloudflareTunnel
		getErr := f.direct.Get(f.ctx, implicitGWKey, &defaultTunnel)
		gomega.Expect(apierrors.IsNotFound(getErr)).To(gomega.BeTrue(),
			"stale gen-1 Gateway must stop before provisioning default CloudflareTunnel %s; err=%v", implicitGWKey, getErr)
	})

	ginkgo.It("Finding 4D-25: UID-bound watermarks admit replacement same-name Gateway at gen 1 while rejecting retired UID", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		var baseGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &baseGW)).To(gomega.Succeed())
		ns := baseGW.Namespace

		// Dedicated ConformanceMode GatewayClassConfig + GatewayClass so this test exercises
		// pure Gateway lifecycle replacement cleanly on the same GatewayReconciler instance.
		cfgName := "conf-replace-cfg"
		className := "conf-replace-class"
		cfgObj := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: cfgName},
			Spec:       v1alpha1.GatewayClassConfigSpec{ConformanceMode: true},
		}
		gomega.Expect(f.direct.Create(f.ctx, cfgObj)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = f.direct.Delete(context.Background(), cfgObj) })
		classObj := &gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: className},
			Spec: gatewayv1.GatewayClassSpec{
				ControllerName: gatewayapi.ControllerName,
				ParametersRef: &gatewayv1.ParametersReference{
					Group: v1alpha1.Group, Kind: "GatewayClassConfig", Name: cfgName,
				},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, classObj)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = f.direct.Delete(context.Background(), classObj) })

		gwName := "replace-same-name"
		gwKey := types.NamespacedName{Namespace: ns, Name: gwName}
		req := ctrl.Request{NamespacedName: gwKey}
		host1 := gatewayv1.Hostname("rep-v1.example.com")
		gw1 := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: ns},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(className),
				Listeners:        []gatewayv1.Listener{{Name: "http", Hostname: &host1, Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, gw1)).To(gomega.Succeed())
		_, err := f.reconciler.Reconcile(f.ctx, req)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		// Bump original Gateway to generation 2 and reconcile cleanly.
		gomega.Eventually(func() error {
			var cur gatewayv1.Gateway
			if err := f.direct.Get(f.ctx, gwKey, &cur); err != nil {
				return err
			}
			host2 := gatewayv1.Hostname("rep-v2.example.com")
			cur.Spec.Listeners[0].Hostname = &host2
			return f.direct.Update(f.ctx, &cur)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
		_, err = f.reconciler.Reconcile(f.ctx, req)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		var oldGen2 gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, gwKey, &oldGen2)).To(gomega.Succeed())
		gomega.Expect(oldGen2.Generation).To(gomega.Equal(int64(2)))
		oldUID := oldGen2.UID
		acceptedOld := meta.FindStatusCondition(oldGen2.Status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		gomega.Expect(acceptedOld).NotTo(gomega.BeNil())
		gomega.Expect(acceptedOld.Status).To(gomega.Equal(metav1.ConditionTrue))
		gomega.Expect(acceptedOld.ObservedGeneration).To(gomega.Equal(int64(2)))

		// Delete old Gateway and run deletion reconcile on the same reconciler.
		gomega.Expect(f.direct.Delete(f.ctx, &oldGen2)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, gwKey, &gatewayv1.Gateway{}))
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
		_, err = f.reconciler.Reconcile(f.ctx, req)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		// Clear old owned dataplane objects (no kube-controller-manager GC in envtest) and
		// reset publisher to observe replacement snapshot cleanly.
		for _, spec := range []struct {
			apiVersion, kind string
		}{
			{"apps/v1", "DeploymentList"},
			{"v1", "ConfigMapList"},
			{"v1", "ServiceList"},
			{"policy/v1", "PodDisruptionBudgetList"},
			{"networking.k8s.io/v1", "NetworkPolicyList"},
			{"v1", "SecretList"},
		} {
			list := &unstructured.UnstructuredList{}
			list.SetAPIVersion(spec.apiVersion)
			list.SetKind(spec.kind)
			gomega.Expect(f.direct.List(f.ctx, list, client.InNamespace(ns))).To(gomega.Succeed())
			for i := range list.Items {
				if owner := metav1.GetControllerOf(&list.Items[i]); owner != nil && owner.UID == oldUID {
					gomega.Expect(client.IgnoreNotFound(f.direct.Delete(f.ctx, &list.Items[i]))).To(gomega.Succeed())
				}
			}
		}
		f.snapshots.publisher = newFakeSnapshotPublisher()

		// Create replacement Gateway with the EXACT same namespace/name (generation 1, new UID).
		hostRep := gatewayv1.Hostname("rep-new.example.com")
		gw2 := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: ns},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: gatewayv1.ObjectName(className),
				Listeners:        []gatewayv1.Listener{{Name: "http", Hostname: &hostRep, Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, gw2)).To(gomega.Succeed())
		var repGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, gwKey, &repGW)).To(gomega.Succeed())
		gomega.Expect(repGW.UID).NotTo(gomega.Equal(oldUID))
		gomega.Expect(repGW.Generation).To(gomega.Equal(int64(1)))

		// Same reconciler MUST admit, publish xDS, and write Accepted=True/1 for replacement Gateway.
		res, err := f.reconciler.Reconcile(f.ctx, req)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).NotTo(gomega.Equal(time.Millisecond))

		f.snapshots.publisher.mu.RLock()
		repSnap := f.snapshots.publisher.snapshots[gwKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(repSnap).NotTo(gomega.BeNil(),
			"replacement same-name Gateway (gen 1, new UID) must publish xDS snapshot")

		gomega.Expect(f.direct.Get(f.ctx, gwKey, &repGW)).To(gomega.Succeed())
		acceptedNew := meta.FindStatusCondition(repGW.Status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		gomega.Expect(acceptedNew).NotTo(gomega.BeNil())
		gomega.Expect(acceptedNew.Status).To(gomega.Equal(metav1.ConditionTrue),
			"replacement same-name Gateway must commit Accepted=True at gen 1; got %#v", acceptedNew)
		gomega.Expect(acceptedNew.ObservedGeneration).To(gomega.Equal(int64(1)))

		// Retired old UID (gen 2) must STILL be rejected for both xDS publication and status writes.
		pubErr := f.reconciler.publishGatewaySnapshot(f.ctx, gwKey, &oldGen2, &ir.Gateway{Key: gwKey, UID: oldUID, Generation: 2, ConformanceMode: true}, nil, repSnap, 0)
		gomega.Expect(errors.Is(pubErr, errGatewayGenerationSuperseded)).To(gomega.BeTrue(),
			"retired old UID must never regain xDS authority over replacement; got %v", pubErr)
		statErr := f.reconciler.patchGatewayStatusForGeneration(f.ctx, gwKey, oldGen2.Generation, oldGen2.Status)
		gomega.Expect(errors.Is(statErr, errGatewayGenerationSuperseded)).To(gomega.BeTrue())
	})

	ginkgo.It("Finding 4D-26A: cached Direct-mode Tunnel read on same Gateway generation/UID never clears live Gateway-mode dataplane", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		var liveTunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &liveTunnel)).To(gomega.Succeed())
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		var dep appsv1.Deployment
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(dep.Spec.Replicas).NotTo(gomega.BeNil())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0))

		directCachedTunnel := liveTunnel.DeepCopy()
		directCachedTunnel.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeDirect
		baseClient := f.reconciler.Client
		f.reconciler.Client = &laggingTunnelGetClient{
			Client:    baseClient,
			tunnelKey: f.tunnelKey,
			stale:     directCachedTunnel,
		}
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		f.snapshots.publisher.mu.RLock()
		snapAfterCachedDirect := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snapAfterCachedDirect).NotTo(gomega.BeNil(),
			"cached Direct-mode Tunnel read must NOT clear live Gateway-mode xDS snapshot")
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0),
			"cached Direct-mode Tunnel read must NOT scale live Gateway Deployment to 0")
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		accCond := meta.FindStatusCondition(liveGW.Status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		gomega.Expect(accCond).NotTo(gomega.BeNil())
		gomega.Expect(accCond.Status).To(gomega.Equal(metav1.ConditionTrue))
	})

	ginkgo.It("Finding 4D-26B: late retractGatewayDataplane after clearSnapshotForGateway never scales down repaired newer generation", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		var dep appsv1.Deployment
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0))

		gomega.Eventually(func() error {
			var gw gatewayv1.Gateway
			if err := f.direct.Get(f.ctx, f.gatewayKey, &gw); err != nil {
				return err
			}
			// Make Gateway top-level invalid (gen 2) so Reconcile clears xDS and enters retraction.
			gw.Spec.Addresses = []gatewayv1.GatewaySpecAddress{{Type: new(gatewayv1.IPAddressType), Value: "192.0.2.99"}}
			return f.direct.Update(f.ctx, &gw)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		repairedDuringRetract := false
		baseClient := f.reconciler.Client
		baseReader := f.reconciler.APIReader
		pausedDepClient := &deploymentGetRaceClient{
			Client: baseClient,
			reader: baseReader,
			depKey: depKey,
			onFirstGet: func() {
				if repairedDuringRetract {
					return
				}
				repairedDuringRetract = true
				// Repair Gateway to valid gen 3 and converge it while gen-2 is paused at Deployment Get.
				f.reconciler.Client = baseClient
				f.reconciler.APIReader = baseReader
				gomega.Eventually(func() error {
					var gw gatewayv1.Gateway
					if err := f.direct.Get(f.ctx, f.gatewayKey, &gw); err != nil {
						return err
					}
					gw.Spec.Addresses = nil
					return f.direct.Update(f.ctx, &gw)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
				f.converge()
			},
		}
		f.reconciler.Client = pausedDepClient
		f.reconciler.APIReader = pausedDepClient
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		f.reconciler.APIReader = baseReader
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(repairedDuringRetract).To(gomega.BeTrue())

		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0),
			"superseded gen-2 retraction must NOT scale repaired gen-3 Deployment replicas to 0")
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionTrue))
		gomega.Expect(f.gatewayProgrammed().ObservedGeneration).To(gomega.Equal(int64(3)))
	})

	ginkgo.It("Finding 4D-26C: cached Gateway NotFound at Reconcile entry preserves live Tunnel AUDRevocations latches", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveTunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &liveTunnel)).To(gomega.Succeed())
		liveTunnel.Status.AUDRevocations = []v1alpha1.CloudflareAUDRevocationLatch{{
			Application: "app-a", ApplicationUID: "uid-a", Token: 1, LatchedAt: metav1.NewTime(f.clock),
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &liveTunnel)).To(gomega.Succeed())

		baseClient := f.reconciler.Client
		f.reconciler.Client = &cachedGatewayNotFoundClient{Client: baseClient, gatewayKey: f.gatewayKey}
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &liveTunnel)).To(gomega.Succeed())
		gomega.Expect(liveTunnel.Status.AUDRevocations).To(gomega.HaveLen(1),
			"cached Gateway NotFound must NOT wipe live Tunnel AUDRevocations latches")
		f.snapshots.publisher.mu.RLock()
		snapAfterCachedNotFound := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snapAfterCachedNotFound).NotTo(gomega.BeNil())
	})

	ginkgo.It("Finding 4D-27A: Tunnel switching Direct->Gateway between ClearSnapshot and Deployment scale-down aborts retraction without scaling Deployment to 0", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		var dep appsv1.Deployment
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0))

		// Switch live Tunnel to Direct mode so rejectDirectTunnelAttachment clears xDS cleanly.
		gomega.Eventually(func() error {
			var tun v1alpha1.CloudflareTunnel
			if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
				return err
			}
			tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeDirect
			tun.Spec.Configuration.Direct = &v1alpha1.CloudflareTunnelDirectConfiguration{
				Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
					Service: v1alpha1.CloudflareTunnelIngressService{
						HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404},
					},
				}},
			}
			return f.direct.Update(f.ctx, &tun)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		// Right on Deployment Get inside retractGatewayDataplane (AFTER ClearSnapshot ran),
		// restore Tunnel back to valid Gateway mode without modifying Gateway or Deployment RV.
		restoredMode := false
		baseClient := f.reconciler.Client
		baseReader := f.reconciler.APIReader
		hook := &deploymentGetRaceClient{
			Client: baseClient,
			reader: baseReader,
			depKey: depKey,
			onFirstGet: func() {
				if restoredMode {
					return
				}
				restoredMode = true
				gomega.Eventually(func() error {
					var tun v1alpha1.CloudflareTunnel
					if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
						return err
					}
					tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeGateway
					tun.Spec.Configuration.Direct = nil
					return f.direct.Update(f.ctx, &tun)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
			},
		}
		f.reconciler.Client = hook
		f.reconciler.APIReader = hook
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		f.reconciler.APIReader = baseReader
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(restoredMode).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"Tunnel mode restoring Gateway between ClearSnapshot and scale-down must requeue cleanly")

		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0),
			"stale Direct retraction must NOT scale Deployment to 0 once Tunnel returned to Gateway mode")
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		accCond := meta.FindStatusCondition(liveGW.Status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		gomega.Expect(accCond).NotTo(gomega.BeNil())
		gomega.Expect(accCond.Status).To(gomega.Equal(metav1.ConditionTrue),
			"stale Direct rejection must NOT overwrite Accepted=True once Tunnel returned to Gateway mode")
	})

	ginkgo.It("Finding 4D-27B: Tunnel block transitioning retractDataplane true->false aborts stale dataplane scale-down", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		var dep appsv1.Deployment
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0))

		// Set Tunnel to unverified owner (block.retractDataplane == true).
		var tun v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tun)).To(gomega.Succeed())
		tun.Status.OwnershipVerified = false
		gomega.Expect(f.direct.Status().Update(f.ctx, &tun)).To(gomega.Succeed())

		// Between resolveCloudflareContextWithOptions (1st APIReader Get) and
		// validateGatewayTunnelUnprogrammed (2nd APIReader Get), flip Tunnel to
		// OwnershipVerified=true with ConnectorTokenSecretRef=nil (retractDataplane == false).
		flippedBlock := false
		baseReader := f.reconciler.APIReader
		f.reconciler.APIReader = &raceTunnelAPIReader{
			Reader:    baseReader,
			tunnelKey: f.tunnelKey,
			onSecondGet: func() {
				if flippedBlock {
					return
				}
				flippedBlock = true
				gomega.Eventually(func() error {
					var cur v1alpha1.CloudflareTunnel
					if err := f.direct.Get(f.ctx, f.tunnelKey, &cur); err != nil {
						return err
					}
					cur.Status.OwnershipVerified = true
					cur.Status.ConnectorTokenSecretRef = nil
					return f.direct.Status().Update(f.ctx, &cur)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
			},
		}
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.APIReader = baseReader
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(flippedBlock).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond))

		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0),
			"live block with retractDataplane=false must NOT let stale retractDataplane=true scale Deployment to 0")
	})

	ginkgo.It("Finding 4D-27C: stale same-generation rejection after newer completion never overwrites Programmed=True when Deployment already at 0 replicas", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		gomega.Expect(liveGW.Generation).To(gomega.Equal(int64(1)))
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}

		// Scale Deployment to 0 replicas and switch Tunnel to Direct mode so the
		// older reconcile hits the 0-replica early return path in retractGatewayDataplane.
		gomega.Eventually(func() error {
			var dep appsv1.Deployment
			if err := f.direct.Get(f.ctx, depKey, &dep); err != nil {
				return err
			}
			zero := int32(0)
			dep.Spec.Replicas = &zero
			return f.direct.Update(f.ctx, &dep)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
		gomega.Eventually(func() error {
			var tun v1alpha1.CloudflareTunnel
			if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
				return err
			}
			tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeDirect
			tun.Spec.Configuration.Direct = &v1alpha1.CloudflareTunnelDirectConfiguration{
				Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
					Service: v1alpha1.CloudflareTunnelIngressService{
						HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404},
					},
				}},
			}
			return f.direct.Update(f.ctx, &tun)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		// Pause right when older pass reads 0-replica Deployment, restore Gateway mode,
		// and converge a newer same-generation (gen 1) reconcile to Programmed=True!
		convergedNewer := false
		baseClient := f.reconciler.Client
		baseReader := f.reconciler.APIReader
		hook := &deploymentGetRaceClient{
			Client: baseClient,
			reader: baseReader,
			depKey: depKey,
			onAfterFirstGet: func() {
				if convergedNewer {
					return
				}
				convergedNewer = true
				f.reconciler.Client = baseClient
				f.reconciler.APIReader = baseReader
				gomega.Eventually(func() error {
					var tun v1alpha1.CloudflareTunnel
					if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
						return err
					}
					tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeGateway
					tun.Spec.Configuration.Direct = nil
					return f.direct.Update(f.ctx, &tun)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
				f.converge()
			},
		}
		f.reconciler.Client = hook
		f.reconciler.APIReader = hook
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		f.reconciler.APIReader = baseReader
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(convergedNewer).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond))

		prog := f.gatewayProgrammed()
		gomega.Expect(prog.Status).To(gomega.Equal(metav1.ConditionTrue),
			"stale same-generation Direct rejection must NOT overwrite newer Programmed=True after 0-replica check; got %#v", prog)
		gomega.Expect(prog.ObservedGeneration).To(gomega.Equal(int64(1)))
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		accCond := meta.FindStatusCondition(liveGW.Status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		gomega.Expect(accCond.Status).To(gomega.Equal(metav1.ConditionTrue))
	})

	ginkgo.It("Finding 4D-27D: cached GatewayClass NotFound with live GatewayClass present preserves xDS snapshot and Deployment replicas", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		var dep appsv1.Deployment
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0))

		baseClient := f.reconciler.Client
		f.reconciler.Client = &cachedGatewayClassNotFoundClient{
			Client:    baseClient,
			className: string(liveGW.Spec.GatewayClassName),
		}
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"cached GatewayClass NotFound with live GatewayClass present must requeue cleanly without withdrawing")

		f.snapshots.publisher.mu.RLock()
		snapAfterCachedClassMiss := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snapAfterCachedClassMiss).NotTo(gomega.BeNil(),
			"cached GatewayClass NotFound must NOT clear live xDS snapshot")
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0),
			"cached GatewayClass NotFound must NOT scale live Deployment to 0")
	})

	ginkgo.It("Finding 4D-28A: same-retractDataplane Tunnel block change (ObserveOnly -> unverified Managed) aborts stale retraction/status and requeues 1ms", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		var dep appsv1.Deployment
		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0))

		// Set Tunnel to ObserveOnly (retractDataplane=true, terminal=true).
		gomega.Eventually(func() error {
			var tun v1alpha1.CloudflareTunnel
			if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
				return err
			}
			tun.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
			tun.Spec.Tunnel.ExternalRef = &v1alpha1.CloudflareTunnelExternalReference{TunnelID: tun.Status.TunnelID}
			return f.direct.Update(f.ctx, &tun)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		// Right on Deployment Get inside retractGatewayDataplane (AFTER ClearSnapshot ran),
		// flip Tunnel back to Managed with OwnershipVerified=false (still retractDataplane=true,
		// but terminal=false and message changed).
		flipped := false
		baseClient := f.reconciler.Client
		baseReader := f.reconciler.APIReader
		hook := &deploymentGetRaceClient{
			Client: baseClient,
			reader: baseReader,
			depKey: depKey,
			onFirstGet: func() {
				if flipped {
					return
				}
				flipped = true
				gomega.Eventually(func() error {
					var tun v1alpha1.CloudflareTunnel
					if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
						return err
					}
					tun.Spec.ManagementPolicy = v1alpha1.ManagementPolicyManaged
					tun.Spec.Tunnel.ExternalRef = nil
					return f.direct.Update(f.ctx, &tun)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
				gomega.Eventually(func() error {
					var tun v1alpha1.CloudflareTunnel
					if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
						return err
					}
					tun.Status.OwnershipVerified = false
					return f.direct.Status().Update(f.ctx, &tun)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
			},
		}
		f.reconciler.Client = hook
		f.reconciler.APIReader = hook
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		f.reconciler.APIReader = baseReader
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(flipped).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"live block transition from ObserveOnly to unverified Managed must abort and requeue 1ms")

		gomega.Expect(f.direct.Get(f.ctx, depKey, &dep)).To(gomega.Succeed())
		gomega.Expect(*dep.Spec.Replicas).To(gomega.BeNumerically(">", 0),
			"stale ObserveOnly retraction must NOT scale Deployment to 0 after block transitioned")
		prog := f.gatewayProgrammed()
		gomega.Expect(prog.Message).NotTo(gomega.ContainSubstring("ObserveOnly"),
			"stale ObserveOnly message must NOT be persisted after block changed to unverified Managed")
	})

	ginkgo.It("Finding 4D-28B: guarded Gateway status PATCH shares publishMu ordering with publishGatewaySnapshot and missing-GatewayClass clears", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		depKey := types.NamespacedName{Namespace: liveGW.Namespace, Name: dataplane.ResourceName(&ir.Gateway{Key: f.gatewayKey})}
		f.snapshots.publisher.mu.RLock()
		repSnap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(repSnap).NotTo(gomega.BeNil())

		// Put Deployment at 0 replicas and switch Tunnel to Direct mode so older rejector
		// reaches rejectGatewayAdmission -> patchGatewayStatusWithOptions -> Status().Patch.
		gomega.Eventually(func() error {
			var dep appsv1.Deployment
			if err := f.direct.Get(f.ctx, depKey, &dep); err != nil {
				return err
			}
			zero := int32(0)
			dep.Spec.Replicas = &zero
			return f.direct.Update(f.ctx, &dep)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
		gomega.Eventually(func() error {
			var tun v1alpha1.CloudflareTunnel
			if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
				return err
			}
			tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeDirect
			tun.Spec.Configuration.Direct = &v1alpha1.CloudflareTunnelDirectConfiguration{
				Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
					Service: v1alpha1.CloudflareTunnelIngressService{
						HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404},
					},
				}},
			}
			return f.direct.Update(f.ctx, &tun)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		// Part 1: Right when Gateway Status().Patch is about to execute, launch a concurrent
		// publishGatewaySnapshot advancing the fence watermark. Under strict publishMu exclusion
		// across the final status check + PATCH window, the concurrent publish MUST block until
		// the PATCH transaction releases publishMu rather than completing between check and PATCH.
		baseClient := f.reconciler.Client
		patchClient := &statusPatchRaceClient{
			Client:     baseClient,
			gatewayKey: f.gatewayKey,
			onGatewayPatch: func(waitFinished chan struct{}) {
				newerSeq := f.reconciler.gatewayFence(f.gatewayKey).nextPublishSeq()
				go func() {
					defer close(waitFinished)
					_ = f.reconciler.publishGatewaySnapshot(
						f.ctx,
						f.gatewayKey,
						&liveGW,
						&ir.Gateway{Key: f.gatewayKey, UID: liveGW.UID, Generation: liveGW.Generation, ConformanceMode: true},
						nil,
						repSnap,
						newerSeq,
					)
				}()
			},
		}
		f.reconciler.Client = patchClient
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		if patchClient.waitFinished != nil {
			<-patchClient.waitFinished
		}
		gomega.Expect(patchClient.sawPatch).To(gomega.BeTrue())
		gomega.Expect(patchClient.pubFinishedBeforePatch).To(gomega.BeFalse(),
			"publishGatewaySnapshot must NOT complete between final status check and Status().Patch")

		// Part 2 (production missing-GatewayClass interleave before PATCH window):
		// Re-converge on valid Gateway mode, switch to Direct, pause older Direct rejection
		// at withGatewayStatusWriteLock's Tunnel read (before publishMu PATCH window), restore
		// Gateway mode + delete GatewayClass + run newer production Reconcile advancing
		// lastPublishedSeq with unchanged Gateway RV, then resume older pass -> 0 stale PATCHes.
		gomega.Eventually(func() error {
			var tun v1alpha1.CloudflareTunnel
			if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
				return err
			}
			tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeGateway
			tun.Spec.Configuration.Direct = nil
			return f.direct.Update(f.ctx, &tun)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
		f.converge()
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		rvBeforeRace := liveGW.ResourceVersion

		gomega.Eventually(func() error {
			var dep appsv1.Deployment
			if err := f.direct.Get(f.ctx, depKey, &dep); err != nil {
				return err
			}
			zero := int32(0)
			dep.Spec.Replicas = &zero
			return f.direct.Update(f.ctx, &dep)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
		gomega.Eventually(func() error {
			var tun v1alpha1.CloudflareTunnel
			if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
				return err
			}
			tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeDirect
			tun.Spec.Configuration.Direct = &v1alpha1.CloudflareTunnelDirectConfiguration{
				Ingress: []v1alpha1.CloudflareTunnelIngressRule{{
					Service: v1alpha1.CloudflareTunnelIngressService{
						HTTPStatus: &v1alpha1.CloudflareTunnelHTTPStatusService{Code: 404},
					},
				}},
			}
			return f.direct.Update(f.ctx, &tun)
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())

		racedMissingClass := false
		baseReader := f.reconciler.APIReader
		tunnelHook := &raceTunnelAPIReader{
			Reader:    baseReader,
			tunnelKey: f.tunnelKey,
			onAfterThirdGet: func() {
				if racedMissingClass {
					return
				}
				racedMissingClass = true
				f.reconciler.APIReader = baseReader
				gomega.Eventually(func() error {
					var tun v1alpha1.CloudflareTunnel
					if err := f.direct.Get(f.ctx, f.tunnelKey, &tun); err != nil {
						return err
					}
					tun.Spec.Configuration.Mode = v1alpha1.CloudflareTunnelConfigurationModeGateway
					tun.Spec.Configuration.Direct = nil
					return f.direct.Update(f.ctx, &tun)
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.Succeed())
				var cls gatewayv1.GatewayClass
				gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &cls)).To(gomega.Succeed())
				gomega.Expect(f.direct.Delete(f.ctx, &cls)).To(gomega.Succeed())
				gomega.Eventually(func() bool {
					return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &cls))
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
				_, newerErr := f.reconciler.Reconcile(f.ctx, f.request)
				gomega.Expect(newerErr).NotTo(gomega.HaveOccurred())
			},
		}
		f.reconciler.APIReader = tunnelHook
		res2, err2 := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.APIReader = baseReader
		gomega.Expect(err2).NotTo(gomega.HaveOccurred())
		gomega.Expect(racedMissingClass).To(gomega.BeTrue())
		gomega.Expect(res2.RequeueAfter).To(gomega.Equal(time.Duration(0)))
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		gomega.Expect(liveGW.ResourceVersion).To(gomega.Equal(rvBeforeRace),
			"older Direct rejection must issue zero status PATCHes after newer missing-GatewayClass Reconcile advanced publication sequence")
		prog2 := f.gatewayProgrammed()
		gomega.Expect(prog2.Status).To(gomega.Equal(metav1.ConditionTrue))
	})

	ginkgo.It("Finding 4D-28C: live GatewayClassConfig deletion after admission read blocks xDS SetSnapshot and Cloudflare PUT", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		// Subcase A: delete GatewayClassConfig right after admission loadGatewayClassConfig read
		// (when collectInputs starts listing Namespaces), then translate changed hostname.
		f.setListenerHostname("edge-b.example.com")
		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		var cls gatewayv1.GatewayClass
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &cls)).To(gomega.Succeed())
		gomega.Expect(cls.Spec.ParametersRef).NotTo(gomega.BeNil())
		cfgName := cls.Spec.ParametersRef.Name

		snapRecorder := &recordingSnapshotPublisher{base: f.snapshots}
		baseSnaps := f.reconciler.Snapshots
		baseClient := f.reconciler.Client
		deletedAfterAdmission := false
		hook := &namespaceListRaceClient{
			Client: baseClient,
			onList: func() {
				if deletedAfterAdmission {
					return
				}
				deletedAfterAdmission = true
				var cfgObj v1alpha1.GatewayClassConfig
				if err := f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj); err == nil {
					gomega.Expect(f.direct.Delete(f.ctx, &cfgObj)).To(gomega.Succeed())
					gomega.Eventually(func() bool {
						return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj))
					}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
				}
			},
		}
		putsBeforeA := f.remote.updates
		f.reconciler.Client = hook
		f.reconciler.Snapshots = snapRecorder
		resA, errA := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		f.reconciler.Snapshots = baseSnaps
		gomega.Expect(errA).NotTo(gomega.HaveOccurred())
		gomega.Expect(deletedAfterAdmission).To(gomega.BeTrue())
		gomega.Expect(resA.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"GatewayClassConfig deleted after admission read must requeue cleanly without publishing")
		gomega.Expect(snapRecorder.countFor(f.gatewayKey.String())).To(gomega.Equal(0),
			"live GatewayClassConfig deletion must block xDS SetSnapshot")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeA),
			"live GatewayClassConfig deletion must block Cloudflare PUT")

		// Recreate GatewayClassConfig, re-converge, and test Subcase B:
		// delete GatewayClassConfig AFTER SetSnapshot, right when Applying demotion/tunnel read
		// fires inside WithTunnelLock before UpdateTunnelConfiguration -> 0 Cloudflare PUTs.
		recreatedCfg := &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: cfgName},
			Spec:       clsParametersAccountSpec(f.ctx, f.direct, f.tunnelKey),
		}
		gomega.Expect(f.direct.Create(f.ctx, recreatedCfg)).To(gomega.Succeed())
		f.converge()

		f.setListenerHostname("edge-a.example.com")
		putsBeforeB := f.remote.updates
		deletedPrePUT := false
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: f.tunnelKey.Name,
			failApply: func(statusMap map[string]any) error {
				if deletedPrePUT || statusMap == nil {
					return nil
				}
				if conditions, ok := statusMap["conditions"].([]any); ok {
					for _, rawCond := range conditions {
						if cond, ok := rawCond.(map[string]any); ok &&
							cond["type"] == v1alpha1.CloudflareTunnelConditionConfigApplied &&
							cond["reason"] == "Applying" {
							deletedPrePUT = true
							var cfgObj v1alpha1.GatewayClassConfig
							if err := f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj); err == nil {
								gomega.Expect(f.direct.Delete(f.ctx, &cfgObj)).To(gomega.Succeed())
								gomega.Eventually(func() bool {
									return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj))
								}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
							}
							return nil
						}
					}
				}
				return nil
			},
		}
		resB, errB := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(errB).NotTo(gomega.HaveOccurred())
		gomega.Expect(deletedPrePUT).To(gomega.BeTrue())
		gomega.Expect(resB.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"GatewayClassConfig deleted before UpdateTunnelConfiguration must abort PUT and requeue 1ms")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeB),
			"live GatewayClassConfig deletion inside WithTunnelLock must emit 0 Cloudflare PUTs")
	})

	ginkgo.It("Finding 4D-29A: GatewayClassConfig deleted during Tunnel read inside publishGatewaySnapshot blocks xDS SetSnapshot and provider PUT", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.converge()

		f.setListenerHostname("edge-b.example.com")
		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		var cls gatewayv1.GatewayClass
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &cls)).To(gomega.Succeed())
		gomega.Expect(cls.Spec.ParametersRef).NotTo(gomega.BeNil())
		cfgName := cls.Spec.ParametersRef.Name

		armed := false
		deletedDuringTunnelRead := false
		baseClient := f.reconciler.Client
		baseReader := f.reconciler.APIReader
		baseSnaps := f.reconciler.Snapshots
		snapRecorder := &recordingSnapshotPublisher{base: f.snapshots}
		putsBefore := f.remote.updates

		f.reconciler.Client = &xdsSecretRaceClient{
			Client: baseClient,
			onCertGet: func() {
				armed = true
			},
		}
		f.reconciler.APIReader = &tunnelGetTriggerReader{
			Reader:    baseReader,
			tunnelKey: f.tunnelKey,
			shouldFire: func() bool {
				return armed && !deletedDuringTunnelRead
			},
			onGet: func() {
				deletedDuringTunnelRead = true
				var cfgObj v1alpha1.GatewayClassConfig
				if err := f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj); err == nil {
					gomega.Expect(f.direct.Delete(f.ctx, &cfgObj)).To(gomega.Succeed())
					gomega.Eventually(func() bool {
						return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj))
					}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
				}
			},
		}
		f.reconciler.Snapshots = snapRecorder
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		f.reconciler.APIReader = baseReader
		f.reconciler.Snapshots = baseSnaps
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(deletedDuringTunnelRead).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"GatewayClassConfig deleted during Tunnel read inside publishGatewaySnapshot must requeue 1ms")
		gomega.Expect(snapRecorder.countFor(f.gatewayKey.String())).To(gomega.Equal(0),
			"GatewayClassConfig deleted during Tunnel read must block SetSnapshot")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBefore),
			"GatewayClassConfig deleted during Tunnel read must emit 0 provider PUTs")
	})

	ginkgo.It("Finding 4D-29B: GatewayClassConfig deleted after SetSnapshot on open freshness path blocks ConfigApplied=True and Programmed=True promotion", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.reconciler.Freshness = freshness.DefaultPolicy()
		f.reconciler.Invalidator = freshness.NewLatch()
		f.converge()

		// Issue a fresh PUT with stale pod version so Gateway/Tunnel stay at
		// Programmed=False / ConfigApplied=False while desiredHash freshness is open.
		f.setListenerHostname("edge-b.example.com")
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse))

		// Supply matching ACK and connector version, then delete GatewayClassConfig right
		// after xDS SetSnapshot on the open desired-hash path.
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		f.prober.version = f.remote.remoteVersion
		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		var cls gatewayv1.GatewayClass
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &cls)).To(gomega.Succeed())
		cfgName := cls.Spec.ParametersRef.Name

		deletedAfterSet := false
		baseSnaps := f.reconciler.Snapshots
		f.reconciler.Snapshots = &setSnapshotHookPublisher{
			SnapshotPublisher: baseSnaps,
			onAfterSet: func() {
				if deletedAfterSet {
					return
				}
				deletedAfterSet = true
				var cfgObj v1alpha1.GatewayClassConfig
				if err := f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj); err == nil {
					gomega.Expect(f.direct.Delete(f.ctx, &cfgObj)).To(gomega.Succeed())
					gomega.Eventually(func() bool {
						return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj))
					}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
				}
			},
		}
		locksBefore := f.remote.locks
		putsBefore := f.remote.updates
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Snapshots = baseSnaps
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(deletedAfterSet).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"GatewayClassConfig deleted on open freshness path must abort promotion and requeue 1ms")
		gomega.Expect(f.remote.locks).To(gomega.Equal(locksBefore),
			"open freshness fast path must perform 0 provider lock acquisitions")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBefore))
		gomega.Expect(f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse),
			"ConfigApplied must remain False after GatewayClassConfig deletion on open freshness path")
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse),
			"Programmed must remain False after GatewayClassConfig deletion on open freshness path")
	})

	ginkgo.It("Finding 4D-29C: GatewayClassConfig deleted during locked matching remote read blocks ConfigApplied=True and Programmed=True promotion", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.reconciler.Freshness = freshness.DefaultPolicy()
		f.reconciler.Invalidator = freshness.NewLatch()
		f.converge()

		// Issue a fresh PUT with stale pod version so Gateway/Tunnel stay unpromoted.
		f.setListenerHostname("edge-b.example.com")
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse))

		// Advance clock past freshness TTL and supply matching ACK and connector version so
		// reconcile enters WithTunnelLock and hits the matching remote configuration branch.
		f.clock = f.clock.Add(10 * time.Minute)
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		f.prober.version = f.remote.remoteVersion
		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		var cls gatewayv1.GatewayClass
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &cls)).To(gomega.Succeed())
		cfgName := cls.Spec.ParametersRef.Name

		deletedInLockedRead := false
		f.remote.onGetConfig = func() {
			if deletedInLockedRead {
				return
			}
			deletedInLockedRead = true
			var cfgObj v1alpha1.GatewayClassConfig
			if err := f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj); err == nil {
				gomega.Expect(f.direct.Delete(f.ctx, &cfgObj)).To(gomega.Succeed())
				gomega.Eventually(func() bool {
					return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj))
				}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
			}
		}
		locksBefore := f.remote.locks
		putsBefore := f.remote.updates
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.remote.onGetConfig = nil
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(deletedInLockedRead).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"GatewayClassConfig deleted inside locked matching remote read must abort promotion and requeue 1ms")
		gomega.Expect(f.remote.locks).To(gomega.Equal(locksBefore+1),
			"expired freshness path must acquire 1 provider lock")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBefore),
			"locked matching read must perform 0 provider PUTs")
		gomega.Expect(f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse),
			"ConfigApplied must remain False after GatewayClassConfig deletion in locked matching read")
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse),
			"Programmed must remain False after GatewayClassConfig deletion in locked matching read")
	})

	ginkgo.It("Finding 4D-30: GatewayClassConfig deleted during inner ConfigVersion probe blocks ConfigApplied=True commit and requeues 1ms", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		f.reconciler.Freshness = freshness.DefaultPolicy()
		f.reconciler.Invalidator = freshness.NewLatch()
		f.converge()

		// Stage Desired/remote version 2 vs Applied 1 (ConfigApplied=False, Programmed=False).
		f.setListenerHostname("edge-b.example.com")
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse))

		// Supply matching Envoy ACK and connector version; delete GatewayClassConfig during
		// the second ConfigVersion connector probe (inside Step B condition promotionGuard).
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		f.prober.version = f.remote.remoteVersion
		var liveGW gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &liveGW)).To(gomega.Succeed())
		var cls gatewayv1.GatewayClass
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: string(liveGW.Spec.GatewayClassName)}, &cls)).To(gomega.Succeed())
		cfgName := cls.Spec.ParametersRef.Name

		configVersionCalls := 0
		deletedInInnerProbe := false
		f.prober.onConfigVersion = func() {
			configVersionCalls++
			if configVersionCalls == 2 && !deletedInInnerProbe {
				deletedInInnerProbe = true
				var cfgObj v1alpha1.GatewayClassConfig
				if err := f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj); err == nil {
					gomega.Expect(f.direct.Delete(f.ctx, &cfgObj)).To(gomega.Succeed())
					gomega.Eventually(func() bool {
						return apierrors.IsNotFound(f.direct.Get(f.ctx, types.NamespacedName{Name: cfgName}, &cfgObj))
					}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
				}
			}
		}
		locksBefore := f.remote.locks
		putsBefore := f.remote.updates
		res, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.prober.onConfigVersion = nil
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(deletedInInnerProbe).To(gomega.BeTrue())
		gomega.Expect(res.RequeueAfter).To(gomega.Equal(time.Millisecond),
			"GatewayClassConfig deleted during inner ConfigVersion probe must requeue 1ms")
		gomega.Expect(f.remote.locks).To(gomega.Equal(locksBefore+1),
			"unconverged Tunnel closes freshness gate and performs 1 locked matching-version confirmation read")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBefore))
		gomega.Expect(f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied).Status).To(gomega.Equal(metav1.ConditionFalse),
			"ConfigApplied must NOT commit True after GatewayClassConfig deletion during inner connector probe")
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse),
			"Programmed must remain False after GatewayClassConfig deletion during inner connector probe")
	})

	ginkgo.It("Finding PRRT-3: CRD schema allows 269-char disambiguated ProtectionDomain in LegacyCarveOuts", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		maxProtectionDomain := strings.Repeat("a", 253) + "-public-01234567"
		gomega.Expect(maxProtectionDomain).To(gomega.HaveLen(269))
		tunnel.Status.LegacyCarveOuts = []v1alpha1.CloudflareTunnelLegacyCarveOutStatus{{
			Hostname:         "app.example.com",
			Listener:         gatewayv1.SectionName(strings.Repeat("a", 253)),
			ProtectionDomain: maxProtectionDomain,
			EnvoyPort:        18080,
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, &tunnel)).To(gomega.Succeed(),
			"CloudflareTunnel status.legacyCarveOuts[].protectionDomain must accept 269 chars")
	})

	ginkgo.It("Finding PRRT-1: pre-PUT shadow guard aborts UpdateTunnelConfiguration when Envoy ACK invalidates or terminating Pod appears mid-lock", func() {
		f, _, _ := setupWildcardLegacyUpgrade(false)
		assertPreEnvoyACKShadowHold(f)

		baseClient := f.reconciler.Client
		// Subcase A: Envoy ACK drops right after Applying demotion before UpdateTunnelConfiguration.
		droppedACK := false
		putsBeforeA := f.remote.updates
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: f.tunnelKey.Name,
			failApply: func(statusMap map[string]any) error {
				if droppedACK || statusMap == nil {
					return nil
				}
				if conditions, ok := statusMap["conditions"].([]any); ok {
					for _, rawCond := range conditions {
						if cond, ok := rawCond.(map[string]any); ok &&
							cond["type"] == v1alpha1.CloudflareTunnelConditionConfigApplied &&
							cond["reason"] == "Applying" {
							droppedACK = true
							f.snapshots.publisher.mu.Lock()
							delete(f.snapshots.publisher.acked, f.gatewayKey.String())
							f.snapshots.publisher.mu.Unlock()
							return nil
						}
					}
				}
				return nil
			},
		}
		resA, errA := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(errA).NotTo(gomega.HaveOccurred())
		gomega.Expect(droppedACK).To(gomega.BeTrue())
		gomega.Expect(resA.RequeueAfter).To(gomega.Equal(programmedRequeue),
			"pre-PUT shadow ACK revocation must hold and requeue cleanly")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeA),
			"pre-PUT shadow ACK revocation must emit 0 Cloudflare PUTs")
		cfgA := f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgA.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgA.Reason).To(gomega.Equal("Pending"))
		gomega.Expect(cfgA.Message).To(gomega.ContainSubstring("Waiting for Envoy dataplane to acknowledge xDS snapshot"))
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse))

		// Subcase B: Re-ACK snapshot, then create a live terminating Pod right at Applying demotion.
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		injectedTerminating := false
		putsBeforeB := f.remote.updates
		termPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "dataplane-terminating",
				Namespace:  f.gatewayKey.Namespace,
				Labels:     map[string]string{dataplane.StandardGatewayLabelKey: f.gatewayKey.Name},
				Finalizers: []string{"test.flareway.bhyoo.com/hold"},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "envoy", Image: "example.invalid/envoy:latest"}}},
		}
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:     baseClient,
			tunnelName: f.tunnelKey.Name,
			failApply: func(statusMap map[string]any) error {
				if injectedTerminating || statusMap == nil {
					return nil
				}
				if conditions, ok := statusMap["conditions"].([]any); ok {
					for _, rawCond := range conditions {
						if cond, ok := rawCond.(map[string]any); ok &&
							cond["type"] == v1alpha1.CloudflareTunnelConditionConfigApplied &&
							cond["reason"] == "Applying" {
							injectedTerminating = true
							gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
							termPod.Status.Phase = corev1.PodRunning
							gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
							gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())
							return nil
						}
					}
				}
				return nil
			},
		}
		resB, errB := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(errB).NotTo(gomega.HaveOccurred())
		gomega.Expect(injectedTerminating).To(gomega.BeTrue())
		gomega.Expect(resB.RequeueAfter).To(gomega.Equal(programmedRequeue),
			"pre-PUT live terminating dataplane Pod must hold and requeue cleanly")
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeB),
			"pre-PUT live terminating dataplane Pod must emit 0 Cloudflare PUTs")
		cfgB := f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgB.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgB.Reason).To(gomega.Equal("Pending"))
		gomega.Expect(cfgB.Message).To(gomega.ContainSubstring("Waiting for terminating dataplane Pods"))
		gomega.Expect(f.gatewayProgrammed().Status).To(gomega.Equal(metav1.ConditionFalse))

		// Finish draining terminating Pod and ACK -> PUT succeeds on next pass.
		var curPod corev1.Pod
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &curPod)).To(gomega.Succeed())
		curPod.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, &curPod)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &curPod))
		}, 10*time.Second, 25*time.Millisecond).Should(gomega.BeTrue())
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, errC := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(errC).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeB + 1))
	})

	ginkgo.It("Finding PRRT-1B: pre-PUT shadow guard observes live uncached Pods via APIReader when cached Client lags", func() {
		f, _, _ := setupWildcardLegacyUpgrade(false)
		assertPreEnvoyACKShadowHold(f)

		// Snapshot the current cached Pod list (dataplane-0 only) so Client stays frozen
		// at pre-lock informer state while APIReader (f.direct) sees newly created/terminating Pods.
		var frozenPods corev1.PodList
		gomega.Expect(f.direct.List(f.ctx, &frozenPods, client.InNamespace(f.gatewayKey.Namespace))).To(gomega.Succeed())
		gomega.Expect(frozenPods.Items).To(gomega.HaveLen(1))

		baseClient := f.reconciler.Client
		baseReader := f.reconciler.APIReader
		gomega.Expect(baseReader).NotTo(gomega.BeNil())

		// Subcase A: terminating Pod created & deleted in Applying hook on f.direct (hidden from frozen Client).
		injectedTerm := false
		putsBeforeA := f.remote.updates
		termPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "dataplane-lagging-term",
				Namespace:  f.gatewayKey.Namespace,
				Labels:     map[string]string{dataplane.StandardGatewayLabelKey: f.gatewayKey.Name},
				Finalizers: []string{"test.flareway.bhyoo.com/hold"},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "envoy", Image: "example.invalid/envoy:latest"}}},
		}
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:        baseClient,
			tunnelName:    f.tunnelKey.Name,
			frozenPodList: &frozenPods,
			failApply: func(statusMap map[string]any) error {
				if injectedTerm || statusMap == nil {
					return nil
				}
				if conditions, ok := statusMap["conditions"].([]any); ok {
					for _, rawCond := range conditions {
						if cond, ok := rawCond.(map[string]any); ok &&
							cond["type"] == v1alpha1.CloudflareTunnelConditionConfigApplied &&
							cond["reason"] == "Applying" {
							injectedTerm = true
							gomega.Expect(f.direct.Create(f.ctx, termPod)).To(gomega.Succeed())
							termPod.Status.Phase = corev1.PodRunning
							gomega.Expect(f.direct.Status().Update(f.ctx, termPod)).To(gomega.Succeed())
							gomega.Expect(f.direct.Delete(f.ctx, termPod)).To(gomega.Succeed())
							return nil
						}
					}
				}
				return nil
			},
		}
		resA, errA := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		gomega.Expect(errA).NotTo(gomega.HaveOccurred())
		gomega.Expect(injectedTerm).To(gomega.BeTrue())
		gomega.Expect(resA.RequeueAfter).To(gomega.Equal(programmedRequeue))
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeA),
			"live terminating Pod visible only via APIReader must block UpdateTunnelConfiguration (0 PUTs)")
		cfgA := f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgA.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgA.Reason).To(gomega.Equal("Pending"))
		gomega.Expect(cfgA.Message).To(gomega.ContainSubstring("dataplane-lagging-term"))

		// Drain termPod cleanly.
		var curTerm corev1.Pod
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &curTerm)).To(gomega.Succeed())
		curTerm.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, &curTerm)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, client.ObjectKeyFromObject(termPod), &curTerm))
		}, 10*time.Second, 10*time.Millisecond).Should(gomega.BeTrue())

		// Subcase B: Re-ACK dataplane-0, then join a brand-new Running unacked Pod in Applying hook on f.direct
		// (hidden from frozen Client). Note fake ACK map tracks nodeIDs when ACKed; make snapshots enforce nodeIDs.
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		f.reconciler.Snapshots = &nodeStrictSnapshotPublisher{
			base:       f.snapshots,
			ackedNodes: map[string]struct{}{dataplane.EnvoyNodeID(f.gatewayKey.Namespace, f.gatewayKey.Name, string(frozenPods.Items[0].UID)): {}},
		}
		injectedUnacked := false
		putsBeforeB := f.remote.updates
		newPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "dataplane-lagging-new",
				Namespace: f.gatewayKey.Namespace,
				Labels:    map[string]string{dataplane.StandardGatewayLabelKey: f.gatewayKey.Name},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "envoy", Image: "example.invalid/envoy:latest"}}},
		}
		f.reconciler.Client = &tunnelApplyHookClient{
			Client:        baseClient,
			tunnelName:    f.tunnelKey.Name,
			frozenPodList: &frozenPods,
			failApply: func(statusMap map[string]any) error {
				if injectedUnacked || statusMap == nil {
					return nil
				}
				if conditions, ok := statusMap["conditions"].([]any); ok {
					for _, rawCond := range conditions {
						if cond, ok := rawCond.(map[string]any); ok &&
							cond["type"] == v1alpha1.CloudflareTunnelConditionConfigApplied &&
							cond["reason"] == "Applying" {
							injectedUnacked = true
							gomega.Expect(f.direct.Create(f.ctx, newPod)).To(gomega.Succeed())
							newPod.Status.Phase = corev1.PodRunning
							newPod.Status.PodIP = "10.0.0.8"
							gomega.Expect(f.direct.Status().Update(f.ctx, newPod)).To(gomega.Succeed())
							return nil
						}
					}
				}
				return nil
			},
		}
		resB, errB := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.Client = baseClient
		f.reconciler.Snapshots = f.snapshots
		gomega.Expect(errB).NotTo(gomega.HaveOccurred())
		gomega.Expect(injectedUnacked).To(gomega.BeTrue())
		gomega.Expect(resB.RequeueAfter).To(gomega.Equal(programmedRequeue))
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeB),
			"newly joined unacked Pod visible only via APIReader must block UpdateTunnelConfiguration (0 PUTs)")
		cfgB := f.condition(v1alpha1.CloudflareTunnelConditionConfigApplied)
		gomega.Expect(cfgB.Status).To(gomega.Equal(metav1.ConditionFalse))
		gomega.Expect(cfgB.Reason).To(gomega.Equal("Pending"))
		gomega.Expect(cfgB.Message).To(gomega.ContainSubstring("Waiting for Envoy dataplane to acknowledge xDS snapshot"))

		// Positive control: once both Pods have ACKed, the next reconcile performs 1 PUT cleanly.
		gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
		_, errC := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(errC).NotTo(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeB + 1))
	})

	ginkgo.It("Finding PRRT-2: compile/limit failure after withdrawing a served listener or route stops serving the withdrawn target in xDS", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		withdrawnHost := gatewayv1.Hostname("withdrawn.example.com")
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
			Name: "withdrawn", Hostname: &withdrawnHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		})
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		svcPort := gatewayv1.PortNumber(8080)
		withdrawnSec := gatewayv1.SectionName("withdrawn")
		route := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "withdrawn-route", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
					Name: gatewayv1.ObjectName(gw.Name), SectionName: &withdrawnSec,
				}}},
				Hostnames: []gatewayv1.Hostname{"withdrawn.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
					}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, route)).To(gomega.Succeed())
		f.converge()

		// Confirm withdrawn.example.com is actively served in the converged snapshot.
		f.snapshots.publisher.mu.RLock()
		snapBefore := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snapBefore).NotTo(gomega.BeNil())
		gomega.Expect(snapBefore.GetResources(resourcev3.RouteType)).To(gomega.HaveKey("withdrawn"))

		// Withdraw "withdrawn" listener and route while triggering maxTunnelStatusHostnames (>256) compile failure.
		gomega.Expect(f.direct.Delete(f.ctx, route)).To(gomega.Succeed())
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		baseListener := gw.Spec.Listeners[0]
		baseListener.Hostname = &wildHost
		gw.Spec.Listeners = []gatewayv1.Listener{baseListener}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		httpSec := baseListener.Name
		for routeIdx := range 17 {
			hosts := make([]gatewayv1.Hostname, 0, 16)
			for hostIdx := range 16 {
				hosts = append(hosts, gatewayv1.Hostname(fmt.Sprintf("h-%02d-%02d.example.com", routeIdx, hostIdx)))
			}
			overflowRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("overflow-%02d", routeIdx), Namespace: ns},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
						Name: gatewayv1.ObjectName(gw.Name), SectionName: &httpSec,
					}}},
					Hostnames: hosts,
					Rules: []gatewayv1.HTTPRouteRule{{
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
						}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, overflowRoute)).To(gomega.Succeed())
		}

		putsBefore := f.remote.updates
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBefore))

		f.snapshots.publisher.mu.RLock()
		snapAfter := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		if snapAfter != nil {
			gomega.Expect(snapAfter.GetResources(resourcev3.RouteType)).NotTo(gomega.HaveKey("withdrawn"),
				"withdrawn listener routes must not continue forwarding in xDS after compile/limit failure")
			for _, res := range snapAfter.GetResources(resourcev3.RouteType) {
				rc := res.(*routev3.RouteConfiguration)
				for _, vh := range rc.GetVirtualHosts() {
					for _, r := range vh.GetRoutes() {
						gomega.Expect(r.GetRoute()).To(gomega.BeNil(),
							"fallback deny-only snapshot must contain zero forwarding routes, found %#v", r)
					}
				}
			}
		}
	})

	ginkgo.It("Finding PRRT-2B: compile/limit failure after deleting one route under a still-served host stops forwarding the withdrawn route in xDS", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		svcPort := gatewayv1.PortNumber(8080)
		withdrawnPrefix := gatewayv1.PathMatchPathPrefix
		withdrawnPath := "/withdrawn"
		keepPath := "/keep"
		withdrawnRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-withdrawn", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &withdrawnPrefix, Value: &withdrawnPath}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
					}}},
				}},
			},
		}
		keepRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-keep", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &withdrawnPrefix, Value: &keepPath}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
					}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, withdrawnRoute)).To(gomega.Succeed())
		gomega.Expect(f.direct.Create(f.ctx, keepRoute)).To(gomega.Succeed())
		f.converge()

		// Confirm both /withdrawn and /keep forwarding routes exist in published xDS output.
		hasForwardingPath := func(snap *cachev3.Snapshot, prefix string) bool {
			if snap == nil {
				return false
			}
			for _, res := range snap.GetResources(resourcev3.RouteType) {
				rc := res.(*routev3.RouteConfiguration)
				for _, vh := range rc.GetVirtualHosts() {
					for _, r := range vh.GetRoutes() {
						if r.GetRoute() == nil {
							continue
						}
						if r.GetMatch().GetPathSeparatedPrefix() == prefix || r.GetMatch().GetPrefix() == prefix {
							return true
						}
					}
				}
			}
			return false
		}
		f.snapshots.publisher.mu.RLock()
		snapBefore := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(hasForwardingPath(snapBefore, withdrawnPath)).To(gomega.BeTrue())
		gomega.Expect(hasForwardingPath(snapBefore, keepPath)).To(gomega.BeTrue())

		// Control: Trigger 256-row cap WITHOUT removing /withdrawn or /keep -> existing snapshot preserved.
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
			Name: "overflow", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		})
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
		overflowSec := gatewayv1.SectionName("overflow")
		for routeIdx := range 17 {
			hosts := make([]gatewayv1.Hostname, 0, 16)
			for hostIdx := range 16 {
				hosts = append(hosts, gatewayv1.Hostname(fmt.Sprintf("cap-%02d-%02d.example.com", routeIdx, hostIdx)))
			}
			overflowRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cap-overflow-%02d", routeIdx), Namespace: ns},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
						Name: gatewayv1.ObjectName(gw.Name), SectionName: &overflowSec,
					}}},
					Hostnames: hosts,
					Rules: []gatewayv1.HTTPRouteRule{{
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
						}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, overflowRoute)).To(gomega.Succeed())
		}

		putsBeforeControl := f.remote.updates
		_, errCtrl := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(errCtrl).To(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeControl))
		f.snapshots.publisher.mu.RLock()
		snapControl := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(hasForwardingPath(snapControl, withdrawnPath)).To(gomega.BeTrue(),
			"pure capacity cap error without route withdrawals must preserve prior xDS snapshot")
		gomega.Expect(hasForwardingPath(snapControl, keepPath)).To(gomega.BeTrue())

		// Now delete route-withdrawn while keeping route-keep on the exact same host & listener
		// under the active 256-row cap error -> xDS must stop forwarding /withdrawn.
		gomega.Expect(f.direct.Delete(f.ctx, withdrawnRoute)).To(gomega.Succeed())
		putsBeforeWithdrawn := f.remote.updates
		_, errWithdrawn := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(errWithdrawn).To(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeWithdrawn))
		f.snapshots.publisher.mu.RLock()
		snapAfter := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(hasForwardingPath(snapAfter, withdrawnPath)).To(gomega.BeFalse(),
			"deleting /withdrawn under a still-served host must stop forwarding /withdrawn even on 256-row cap failure")
		for _, res := range snapAfter.GetResources(resourcev3.RouteType) {
			rc := res.(*routev3.RouteConfiguration)
			for _, vh := range rc.GetVirtualHosts() {
				for _, r := range vh.GetRoutes() {
					gomega.Expect(r.GetRoute()).To(gomega.BeNil(),
						"fallback deny-only snapshot must contain zero forwarding routes, found %#v", r)
				}
			}
		}
	})

	ginkgo.It("Finding PRRT-2C: higher-priority redirect or direct-response ahead of catch-all forwarding stops stale forwarding under 256-row cap failure", func() {
		runPrecedenceCase := func(name, matchPath string, precedenceRule gatewayv1.HTTPRouteRule) {
			f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
			ns := f.gatewayKey.Namespace

			var tunnel v1alpha1.CloudflareTunnel
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			var acct v1alpha1.CloudflareAccount
			gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
			acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
			acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
			acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
				Namespaces: v1alpha1.BackendNamespaceSame,
				Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
			}
			gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
			}
			gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

			svcPort := gatewayv1.PortNumber(8080)
			prefixType := gatewayv1.PathMatchPathPrefix
			catchAllPath := "/"
			catchAllRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: "route-catch-all", Namespace: ns},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name)}}},
					Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
					Rules: []gatewayv1.HTTPRouteRule{{
						Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefixType, Value: &catchAllPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
						}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, catchAllRoute)).To(gomega.Succeed())
			f.converge()

			countForwarding := func(snap *cachev3.Snapshot) int {
				if snap == nil {
					return 0
				}
				n := 0
				for _, res := range snap.GetResources(resourcev3.RouteType) {
					rc := res.(*routev3.RouteConfiguration)
					for _, vh := range rc.GetVirtualHosts() {
						for _, r := range vh.GetRoutes() {
							if r.GetRoute() != nil {
								n++
							}
						}
					}
				}
				return n
			}
			f.snapshots.publisher.mu.RLock()
			snapBefore := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(countForwarding(snapBefore)).To(gomega.Equal(1), "%s: initial catch-all must forward", name)

			// Trigger 256-hostname cap on sibling overflow listener without touching edge-a.example.com.
			var gw gatewayv1.Gateway
			gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
			wildHost := gatewayv1.Hostname("*.example.com")
			gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
				Name: "overflow", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			})
			gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
			overflowSec := gatewayv1.SectionName("overflow")
			for routeIdx := range 17 {
				hosts := make([]gatewayv1.Hostname, 0, 16)
				for hostIdx := range 16 {
					hosts = append(hosts, gatewayv1.Hostname(fmt.Sprintf("prec-%02d-%02d.example.com", routeIdx, hostIdx)))
				}
				overflowRoute := &gatewayv1.HTTPRoute{
					ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("prec-overflow-%02d", routeIdx), Namespace: ns},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
							Name: gatewayv1.ObjectName(gw.Name), SectionName: &overflowSec,
						}}},
						Hostnames: hosts,
						Rules: []gatewayv1.HTTPRouteRule{{
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
							}}},
						}},
					},
				}
				gomega.Expect(f.direct.Create(f.ctx, overflowRoute)).To(gomega.Succeed())
			}

			putsBeforeCtrl := f.remote.updates
			_, errCtrl := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(errCtrl).To(gomega.HaveOccurred())
			gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeCtrl))
			f.snapshots.publisher.mu.RLock()
			snapCtrl := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(countForwarding(snapCtrl)).To(gomega.Equal(1),
				"%s: pure capacity cap error without route precedence change must preserve catch-all forwarding", name)

			// Add higher-priority route on exact same hostname & listener ahead of catch-all forwarding.
			exactType := gatewayv1.PathMatchExact
			precedenceRule.Matches = []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &exactType, Value: &matchPath}}}
			precedenceRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: "route-precedence", Namespace: ns},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name)}}},
					Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
					Rules:           []gatewayv1.HTTPRouteRule{precedenceRule},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, precedenceRoute)).To(gomega.Succeed())

			putsBeforePrec := f.remote.updates
			_, errPrec := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(errPrec).To(gomega.HaveOccurred())
			gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforePrec))
			f.snapshots.publisher.mu.RLock()
			snapAfter := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(countForwarding(snapAfter)).To(gomega.Equal(0),
				"%s: higher-priority route taking traffic from catch-all must publish fail-closed deny-only xDS even under 256-row cap error", name)
		}

		status302 := 302
		redirectHost := gatewayv1.PreciseHostname("login.example.com")
		runPrecedenceCase("redirect-precedence", "/login", gatewayv1.HTTPRouteRule{
			Filters: []gatewayv1.HTTPRouteFilter{{
				Type: gatewayv1.HTTPRouteFilterRequestRedirect,
				RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{
					Hostname:   &redirectHost,
					StatusCode: &status302,
				},
			}},
		})

		missingPort := gatewayv1.PortNumber(8080)
		runPrecedenceCase("direct-response-precedence", "/admin", gatewayv1.HTTPRouteRule{
			BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
				BackendObjectReference: gatewayv1.BackendObjectReference{Name: "missing-backend", Port: &missingPort},
			}}},
		})
	})

	ginkgo.It("Finding PRRT-2D: exact virtual host overriding an unprotected wildcard forwarding rule stops stale wildcard forwarding under 256-row cap failure", func() {
		runWildcardOverrideCase := func(name, exactHost string, overrideRule gatewayv1.HTTPRouteRule) {
			f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
			ns := f.gatewayKey.Namespace

			var tunnel v1alpha1.CloudflareTunnel
			gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
			var acct v1alpha1.CloudflareAccount
			gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
			acct.Spec.Grants[0].Hostnames = []string{"*.example.com", "*.app.example.com", "*.other.example.com"}
			acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "*.app.example.com", "*.other.example.com"}
			acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
				Namespaces: v1alpha1.BackendNamespaceSame,
				Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
			}
			gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
			}
			gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

			// Switch the default "http" listener to an unprotected wildcard *.app.example.com forwarding rule.
			var gw gatewayv1.Gateway
			gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
			wildHost := gatewayv1.Hostname("*.app.example.com")
			gw.Spec.Listeners[0].Hostname = &wildHost
			gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

			svcPort := gatewayv1.PortNumber(8080)
			prefixType := gatewayv1.PathMatchPathPrefix
			catchAllPath := "/"
			wildRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: "wildcard-forward", Namespace: ns},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
					Hostnames:       []gatewayv1.Hostname{"*.app.example.com"},
					Rules: []gatewayv1.HTTPRouteRule{{
						Matches: []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &prefixType, Value: &catchAllPath}}},
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
						}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, wildRoute)).To(gomega.Succeed())
			f.converge()

			countForwarding := func(snap *cachev3.Snapshot) int {
				if snap == nil {
					return 0
				}
				n := 0
				for _, res := range snap.GetResources(resourcev3.RouteType) {
					rc := res.(*routev3.RouteConfiguration)
					for _, vh := range rc.GetVirtualHosts() {
						for _, r := range vh.GetRoutes() {
							if r.GetRoute() != nil {
								n++
							}
						}
					}
				}
				return n
			}
			f.snapshots.publisher.mu.RLock()
			snapBefore := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(countForwarding(snapBefore)).To(gomega.Equal(1), "%s: wildcard listener must start forwarding", name)

			// Unrelated sibling listener overflow (>256 hostnames on *.other.example.com) ->
			// must preserve prior wildcard snapshot with 0 PUTs.
			gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
			overflowHost := gatewayv1.Hostname("*.other.example.com")
			gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
				Name: "overflow", Hostname: &overflowHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			})
			gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
			overflowSec := gatewayv1.SectionName("overflow")
			for routeIdx := range 17 {
				hosts := make([]gatewayv1.Hostname, 0, 16)
				for hostIdx := range 16 {
					hosts = append(hosts, gatewayv1.Hostname(fmt.Sprintf("ovr-%02d-%02d.other.example.com", routeIdx, hostIdx)))
				}
				overflowRoute := &gatewayv1.HTTPRoute{
					ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("vh-overflow-%02d", routeIdx), Namespace: ns},
					Spec: gatewayv1.HTTPRouteSpec{
						CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
							Name: gatewayv1.ObjectName(gw.Name), SectionName: &overflowSec,
						}}},
						Hostnames: hosts,
						Rules: []gatewayv1.HTTPRouteRule{{
							BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
							}}},
						}},
					},
				}
				gomega.Expect(f.direct.Create(f.ctx, overflowRoute)).To(gomega.Succeed())
			}

			putsBeforeCtrl := f.remote.updates
			_, errCtrl := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(errCtrl).To(gomega.HaveOccurred())
			gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeCtrl))
			f.snapshots.publisher.mu.RLock()
			snapCtrl := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(countForwarding(snapCtrl)).To(gomega.Equal(1),
				"%s: unrelated overflow on sibling socket must preserve prior wildcard snapshot", name)

			// Add an exact-hostname non-forwarding HTTPRoute (redirect-only or direct-response-only)
			// on the original "http" wildcard listener -> exact VirtualHost shadows *.example.com
			// in the same Envoy RouteConfiguration, so xDS must stop forwarding exactHost.
			httpSec := gatewayv1.SectionName("http")
			exactRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: "exact-override", Namespace: ns},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
						Name: gatewayv1.ObjectName(gw.Name), SectionName: &httpSec,
					}}},
					Hostnames: []gatewayv1.Hostname{gatewayv1.Hostname(exactHost)},
					Rules:     []gatewayv1.HTTPRouteRule{overrideRule},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, exactRoute)).To(gomega.Succeed())

			putsBeforeOverride := f.remote.updates
			_, errOverride := f.reconciler.Reconcile(f.ctx, f.request)
			gomega.Expect(errOverride).To(gomega.HaveOccurred())
			gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeOverride))
			f.snapshots.publisher.mu.RLock()
			snapAfter := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
			f.snapshots.publisher.mu.RUnlock()
			gomega.Expect(countForwarding(snapAfter)).To(gomega.Equal(0),
				"%s: exact virtual host overriding wildcard must publish fail-closed deny-only xDS even under 256-row cap error", name)
		}

		status302 := 302
		redirectHost := gatewayv1.PreciseHostname("login.example.com")
		runWildcardOverrideCase("exact-redirect-over-wildcard", "api.app.example.com", gatewayv1.HTTPRouteRule{
			Filters: []gatewayv1.HTTPRouteFilter{{
				Type: gatewayv1.HTTPRouteFilterRequestRedirect,
				RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{
					Hostname:   &redirectHost,
					StatusCode: &status302,
				},
			}},
		})

		missingPort := gatewayv1.PortNumber(8080)
		runWildcardOverrideCase("exact-direct-response-over-wildcard", "admin.app.example.com", gatewayv1.HTTPRouteRule{
			BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
				BackendObjectReference: gatewayv1.BackendObjectReference{Name: "missing-backend", Port: &missingPort},
			}}},
		})
	})

	ginkgo.It("Finding PRRT-2E: moving a Private HTTPS listener port during 256-row Public overflow withdraws stale port 443 forwarding in xDS", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{
			privateListener: true,
			beforeProvision: func(f *qa92Fixture) {
				var acct v1alpha1.CloudflareAccount
				gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: f.tunnel().Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
				acct.Spec.Grants[0].Hostnames = []string{"*.example.com", "private.internal.example"}
				acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com", "private.internal.example"}
				acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
					Namespaces: v1alpha1.BackendNamespaceSame,
					Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
				}
				gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())
			},
		})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "missing-vnet", Namespace: ns},
			Spec:       v1alpha1.VirtualNetworkSpec{Name: "missing-vnet", AccountRef: corev1.LocalObjectReference{Name: tunnel.Spec.AccountRef.Name}},
		}
		gomega.Expect(f.direct.Create(f.ctx, vnet)).To(gomega.Succeed())
		vnet.Status.VirtualNetworkID = "vnet-prrt2e"
		vnet.Status.ObservedGeneration = vnet.Generation
		vnet.Status.Conditions = []metav1.Condition{{
			Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue,
			Reason: "Accepted", ObservedGeneration: vnet.Generation, LastTransitionTime: metav1.Now(),
		}}
		gomega.Expect(f.direct.Status().Update(f.ctx, vnet)).To(gomega.Succeed())

		hr := &v1alpha1.HostnameRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "hr-private-prrt2e", Namespace: ns},
			Spec: v1alpha1.HostnameRouteSpec{
				AccountRef: corev1.LocalObjectReference{Name: tunnel.Spec.AccountRef.Name},
				Hostname:   "private.internal.example",
				TunnelRef:  v1alpha1.TunnelReference{Name: tunnel.Name},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, hr)).To(gomega.Succeed())
		hr.Status = v1alpha1.HostnameRouteStatus{
			RouteID:            "route-private-prrt2e",
			Hostname:           "private.internal.example",
			TunnelID:           tunnel.Status.TunnelID,
			ObservedGeneration: hr.Generation,
			Applied: v1alpha1.HostnameRouteAppliedStatus{
				Hostname:           "private.internal.example",
				TunnelID:           tunnel.Status.TunnelID,
				ObservedGeneration: hr.Generation,
			},
			Conditions: []metav1.Condition{{
				Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue,
				Reason: "Accepted", ObservedGeneration: hr.Generation, LastTransitionTime: metav1.Now(),
			}},
		}
		gomega.Expect(f.direct.Status().Update(f.ctx, hr)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		svcPort := gatewayv1.PortNumber(8080)
		privSec := gatewayv1.SectionName("private")
		privRoute := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "priv-route", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
					Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &privSec,
				}}},
				Hostnames: []gatewayv1.Hostname{"private.internal.example"},
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
					}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, privRoute)).To(gomega.Succeed())
		f.converge()

		hasForwardingListenerPort := func(snap *cachev3.Snapshot, port uint32) bool {
			if snap == nil {
				return false
			}
			routeMap := snap.GetResources(resourcev3.RouteType)
			for _, res := range snap.GetResources(resourcev3.ListenerType) {
				l := res.(*listenerv3.Listener)
				sa := l.GetAddress().GetSocketAddress()
				if sa == nil || sa.GetPortValue() != port {
					continue
				}
				chains := append([]*listenerv3.FilterChain(nil), l.GetFilterChains()...)
				if l.GetDefaultFilterChain() != nil {
					chains = append(chains, l.GetDefaultFilterChain())
				}
				for _, fc := range chains {
					if fc == nil {
						continue
					}
					for _, flt := range fc.GetFilters() {
						var hcm hcmv3.HttpConnectionManager
						if flt.GetTypedConfig() == nil || flt.GetTypedConfig().UnmarshalTo(&hcm) != nil {
							continue
						}
						rcName := hcm.GetRds().GetRouteConfigName()
						if rcRes, ok := routeMap[rcName]; ok {
							rc := rcRes.(*routev3.RouteConfiguration)
							for _, vh := range rc.GetVirtualHosts() {
								for _, r := range vh.GetRoutes() {
									if r.GetRoute() != nil {
										return true
									}
								}
							}
						}
					}
				}
			}
			return false
		}
		f.snapshots.publisher.mu.RLock()
		snapBefore := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(hasForwardingListenerPort(snapBefore, 443)).To(gomega.BeTrue(),
			"converged Private HTTPS listener must actively forward on port 443")

		// Add unrelated Public overflow listener (>256 hostnames) while keeping Private listener on port 443 ->
		// prior snapshot (including 443 forwarding) must be preserved with 0 PUTs.
		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		wildHost := gatewayv1.Hostname("*.example.com")
		gw.Spec.Listeners = append(gw.Spec.Listeners, gatewayv1.Listener{
			Name: "overflow", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
		})
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
		overflowSec := gatewayv1.SectionName("overflow")
		for routeIdx := range 17 {
			hosts := make([]gatewayv1.Hostname, 0, 16)
			for hostIdx := range 16 {
				hosts = append(hosts, gatewayv1.Hostname(fmt.Sprintf("p2e-%02d-%02d.example.com", routeIdx, hostIdx)))
			}
			overflowRoute := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("p2e-overflow-%02d", routeIdx), Namespace: ns},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{
						Name: gatewayv1.ObjectName(gw.Name), SectionName: &overflowSec,
					}}},
					Hostnames: hosts,
					Rules: []gatewayv1.HTTPRouteRule{{
						BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
						}}},
					}},
				},
			}
			gomega.Expect(f.direct.Create(f.ctx, overflowRoute)).To(gomega.Succeed())
		}

		putsBeforeCtrl := f.remote.updates
		_, errCtrl := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(errCtrl).To(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeCtrl))
		f.snapshots.publisher.mu.RLock()
		snapCtrl := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(hasForwardingListenerPort(snapCtrl, 443)).To(gomega.BeTrue(),
			"pure unrelated overflow without moving Private listener port must preserve port 443 forwarding")

		// Move Private HTTPS listener from port 443 -> 8443 under active 256-row cap error ->
		// stale port 443 forwarding must stop in xDS with 0 PUTs.
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		for i := range gw.Spec.Listeners {
			if gw.Spec.Listeners[i].Name == "private" {
				gw.Spec.Listeners[i].Port = 8443
			}
		}
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

		putsBeforeMove := f.remote.updates
		_, errMove := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(errMove).To(gomega.HaveOccurred())
		gomega.Expect(f.remote.updates).To(gomega.Equal(putsBeforeMove))
		f.snapshots.publisher.mu.RLock()
		snapAfter := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(hasForwardingListenerPort(snapAfter, 443)).To(gomega.BeFalse(),
			"moving Private listener from 443 to 8443 under capacity error must withdraw port 443 forwarding in xDS")
	})

	ginkgo.It("Finding PR1-fence-delete: confirmed Gateway NotFound deletion clears route checkpoint while preserving bounded retired UID", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		svcPort := gatewayv1.PortNumber(8080)
		route := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
					}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, route)).To(gomega.Succeed())
		f.converge()

		var gw gatewayv1.Gateway
		gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
		fence := f.reconciler.gatewayFence(f.gatewayKey)
		fence.publishMu.Lock()
		uidBefore := fence.lastPublishedRoutesUID
		routesBefore := len(fence.lastPublishedForwardingRoutes)
		fence.publishMu.Unlock()
		gomega.Expect(uidBefore).To(gomega.Equal(gw.UID))
		gomega.Expect(routesBefore).To(gomega.BeNumerically(">", 0))

		// Remove Gateway cleanly so Reconcile hits NotFound -> clearSnapshotIfNotFound.
		gw.Finalizers = nil
		gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())
		gomega.Expect(f.direct.Delete(f.ctx, &gw)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(f.direct.Get(f.ctx, f.gatewayKey, &gw))
		}, 10*time.Second, 10*time.Millisecond).Should(gomega.BeTrue())

		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		f.snapshots.publisher.mu.RLock()
		snapAfter := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snapAfter).To(gomega.BeNil())

		fence.publishMu.Lock()
		uidAfter := fence.lastPublishedRoutesUID
		routesAfter := len(fence.lastPublishedForwardingRoutes)
		_, uidRetired := fence.retiredPublishedUIDs[uidBefore]
		fence.publishMu.Unlock()
		gomega.Expect(uidAfter).To(gomega.BeEmpty(), "NotFound Gateway clear must discard lastPublishedRoutesUID")
		gomega.Expect(routesAfter).To(gomega.Equal(0), "NotFound Gateway clear must discard lastPublishedForwardingRoutes")
		gomega.Expect(uidRetired).To(gomega.BeTrue(), "NotFound Gateway clear must preserve bounded retired UID tracking")
	})

	ginkgo.It("Finding PRRT-5: idle reconcile skips uncached child Gets and Status.Patch for unchanged HTTPRoutes and BackendTLSPolicies", func() {
		f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
		ns := f.gatewayKey.Namespace

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
		var acct v1alpha1.CloudflareAccount
		gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
		acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
		acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
			Namespaces: v1alpha1.BackendNamespaceSame,
			Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
		}
		gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "https", Port: 8443}}},
		}
		gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())

		svcPort := gatewayv1.PortNumber(8443)
		route := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "app-route", Namespace: ns},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"edge-a.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &svcPort},
					}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, route)).To(gomega.Succeed())

		wellKnown := gatewayv1.WellKnownCACertificatesSystem
		tlsPolicy := &gatewayv1.BackendTLSPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "backend-tls", Namespace: ns},
			Spec: gatewayv1.BackendTLSPolicySpec{
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: "", Kind: "Service", Name: "backend"},
				}},
				Validation: gatewayv1.BackendTLSPolicyValidation{
					Hostname:                "backend.example.com",
					WellKnownCACertificates: &wellKnown,
				},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, tlsPolicy)).To(gomega.Succeed())

		f.converge()

		// Instrument uncached APIReader Gets and Status().Patch calls across an idle reconcile.
		baseReader := f.reconciler.APIReader
		baseClient := f.reconciler.Client
		counterReader := &childStatusCallCounterReader{Reader: baseReader}
		counterClient := &childStatusPatchCounterClient{Client: baseClient}
		f.reconciler.APIReader = counterReader
		f.reconciler.Client = counterClient
		_, err := f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.APIReader = baseReader
		f.reconciler.Client = baseClient
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(counterReader.httpRouteGets.Load()).To(gomega.Equal(int64(0)),
			"idle reconcile must perform 0 uncached HTTPRoute Gets")
		gomega.Expect(counterReader.backendTLSPolicyGets.Load()).To(gomega.Equal(int64(0)),
			"idle reconcile must perform 0 uncached BackendTLSPolicy Gets")
		gomega.Expect(counterClient.childPatches.Load()).To(gomega.Equal(int64(0)),
			"idle reconcile must perform 0 child Status.Patch calls")

		// Mutate HTTPRoute status externally -> next reconcile must read & patch HTTPRoute,
		// while leaving unchanged BackendTLSPolicy at 0 uncached Gets.
		gomega.Expect(f.direct.Get(f.ctx, client.ObjectKeyFromObject(route), route)).To(gomega.Succeed())
		gomega.Expect(route.Status.Parents).NotTo(gomega.BeEmpty())
		gomega.Expect(route.Status.Parents[0].Conditions).NotTo(gomega.BeEmpty())
		route.Status.Parents[0].Conditions[0].Message = "external-stale"
		gomega.Expect(f.direct.Status().Update(f.ctx, route)).To(gomega.Succeed())

		counterReader2 := &childStatusCallCounterReader{Reader: baseReader}
		counterClient2 := &childStatusPatchCounterClient{Client: baseClient}
		f.reconciler.APIReader = counterReader2
		f.reconciler.Client = counterClient2
		_, err = f.reconciler.Reconcile(f.ctx, f.request)
		f.reconciler.APIReader = baseReader
		f.reconciler.Client = baseClient
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(counterReader2.httpRouteGets.Load()).To(gomega.Equal(int64(1)))
		gomega.Expect(counterReader2.backendTLSPolicyGets.Load()).To(gomega.Equal(int64(0)))
		gomega.Expect(counterClient2.childPatches.Load()).To(gomega.Equal(int64(1)))
	})
})

type childStatusCallCounterReader struct {
	client.Reader
	httpRouteGets        atomic.Int64
	backendTLSPolicyGets atomic.Int64
}

func (r *childStatusCallCounterReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	switch obj.(type) {
	case *gatewayv1.HTTPRoute:
		r.httpRouteGets.Add(1)
	case *gatewayv1.BackendTLSPolicy:
		r.backendTLSPolicyGets.Add(1)
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

type childStatusPatchCounterClient struct {
	client.Client
	childPatches atomic.Int64
}

func (c *childStatusPatchCounterClient) Status() client.SubResourceWriter {
	return &childStatusPatchCounterWriter{writer: c.Client.Status(), counter: c}
}

type childStatusPatchCounterWriter struct {
	writer  client.SubResourceWriter
	counter *childStatusPatchCounterClient
}

func (w *childStatusPatchCounterWriter) Create(ctx context.Context, obj client.Object, subResource client.Object, opts ...client.SubResourceCreateOption) error {
	return w.writer.Create(ctx, obj, subResource, opts...)
}

func (w *childStatusPatchCounterWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	return w.writer.Update(ctx, obj, opts...)
}

func (w *childStatusPatchCounterWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	switch obj.(type) {
	case *gatewayv1.HTTPRoute, *gatewayv1.BackendTLSPolicy:
		w.counter.childPatches.Add(1)
	}
	return w.writer.Patch(ctx, obj, patch, opts...)
}

func (w *childStatusPatchCounterWriter) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	return w.writer.Apply(ctx, obj, opts...)
}

type laggingTunnelGetClient struct {
	client.Client
	tunnelKey types.NamespacedName
	stale     *v1alpha1.CloudflareTunnel
}

func (c *laggingTunnelGetClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if t, ok := obj.(*v1alpha1.CloudflareTunnel); ok && key == c.tunnelKey && c.stale != nil {
		*t = *c.stale.DeepCopy()
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

type raceTunnelAPIReader struct {
	client.Reader
	tunnelKey       types.NamespacedName
	gets            int
	onSecondGet     func()
	onThirdGet      func()
	onAfterThirdGet func()
}

func (r *raceTunnelAPIReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	runAfterThird := false
	if key == r.tunnelKey {
		r.gets++
		if r.gets == 2 && r.onSecondGet != nil {
			r.onSecondGet()
		}
		if r.gets == 3 && r.onThirdGet != nil {
			r.onThirdGet()
		}
		if r.gets == 3 && r.onAfterThirdGet != nil {
			runAfterThird = true
		}
	}
	err := r.Reader.Get(ctx, key, obj, opts...)
	if runAfterThird {
		r.onAfterThirdGet()
	}
	return err
}

type xdsSecretRaceClient struct {
	client.Client
	onCertGet func()
}

func (c *xdsSecretRaceClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok && key.Name == "flareway-xds-ca" && c.onCertGet != nil {
		c.onCertGet()
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

type recordingSnapshotPublisher struct {
	base   SnapshotPublisher
	mu     sync.Mutex
	counts map[string]int
}

func (p *recordingSnapshotPublisher) SetSnapshot(ctx context.Context, key string, snapshot *cachev3.Snapshot) error {
	p.mu.Lock()
	if p.counts == nil {
		p.counts = map[string]int{}
	}
	p.counts[key]++
	p.mu.Unlock()
	return p.base.SetSnapshot(ctx, key, snapshot)
}

func (p *recordingSnapshotPublisher) ClearSnapshot(key string) {
	p.base.ClearSnapshot(key)
}

func (p *recordingSnapshotPublisher) IsACKed(key, version string) bool {
	return p.base.IsACKed(key, version)
}

func (p *recordingSnapshotPublisher) IsACKedForNodes(key, version string, nodeIDs []string) bool {
	return p.base.IsACKedForNodes(key, version, nodeIDs)
}

func (p *recordingSnapshotPublisher) LastNACK(key string) (string, string, bool) {
	return p.base.LastNACK(key)
}

func (p *recordingSnapshotPublisher) countFor(key string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.counts[key]
}

type deploymentGetRaceClient struct {
	client.Client
	reader          client.Reader
	depKey          types.NamespacedName
	fired           bool
	onFirstGet      func()
	onAfterFirstGet func()
}

func (c *deploymentGetRaceClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	runAfter := false
	if _, ok := obj.(*appsv1.Deployment); ok && key == c.depKey && !c.fired {
		c.fired = true
		if c.onFirstGet != nil {
			c.onFirstGet()
		}
		if c.onAfterFirstGet != nil {
			runAfter = true
		}
	}
	var err error
	if c.reader != nil {
		err = c.reader.Get(ctx, key, obj, opts...)
	} else {
		err = c.Client.Get(ctx, key, obj, opts...)
	}
	if runAfter {
		c.onAfterFirstGet()
	}
	return err
}

type cachedGatewayNotFoundClient struct {
	client.Client
	gatewayKey types.NamespacedName
}

func (c *cachedGatewayNotFoundClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*gatewayv1.Gateway); ok && key == c.gatewayKey {
		return apierrors.NewNotFound(schema.GroupResource{Group: gatewayv1.GroupVersion.Group, Resource: "gateways"}, key.Name)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

type cachedGatewayClassNotFoundClient struct {
	client.Client
	className string
}

func (c *cachedGatewayClassNotFoundClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*gatewayv1.GatewayClass); ok && key.Name == c.className {
		return apierrors.NewNotFound(schema.GroupResource{Group: gatewayv1.GroupVersion.Group, Resource: "gatewayclasses"}, key.Name)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

type statusPatchRaceClient struct {
	client.Client
	gatewayKey             types.NamespacedName
	onGatewayPatch         func(waitFinished chan struct{})
	sawPatch               bool
	pubFinishedBeforePatch bool
	waitFinished           chan struct{}
}

func (c *statusPatchRaceClient) Status() client.SubResourceWriter {
	return &statusPatchRaceWriter{
		SubResourceWriter: c.Client.Status(),
		parent:            c,
	}
}

type statusPatchRaceWriter struct {
	client.SubResourceWriter
	parent *statusPatchRaceClient
}

func (w *statusPatchRaceWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	if gw, ok := obj.(*gatewayv1.Gateway); ok && client.ObjectKeyFromObject(gw) == w.parent.gatewayKey && !w.parent.sawPatch {
		w.parent.sawPatch = true
		if w.parent.onGatewayPatch != nil {
			w.parent.waitFinished = make(chan struct{})
			w.parent.onGatewayPatch(w.parent.waitFinished)
			select {
			case <-w.parent.waitFinished:
				w.parent.pubFinishedBeforePatch = true
			case <-time.After(75 * time.Millisecond):
			}
		}
	}
	return w.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}

type namespaceListRaceClient struct {
	client.Client
	onList func()
}

func (c *namespaceListRaceClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.NamespaceList); ok && c.onList != nil {
		c.onList()
	}
	return c.Client.List(ctx, list, opts...)
}

func clsParametersAccountSpec(ctx context.Context, direct client.Client, tunnelKey types.NamespacedName) v1alpha1.GatewayClassConfigSpec {
	var tun v1alpha1.CloudflareTunnel
	gomega.Expect(direct.Get(ctx, tunnelKey, &tun)).To(gomega.Succeed())
	return v1alpha1.GatewayClassConfigSpec{
		AccountRef: &corev1.LocalObjectReference{Name: tun.Spec.AccountRef.Name},
	}
}

type tunnelGetTriggerReader struct {
	client.Reader
	tunnelKey  types.NamespacedName
	shouldFire func() bool
	onGet      func()
}

func (r *tunnelGetTriggerReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*v1alpha1.CloudflareTunnel); ok && key == r.tunnelKey && r.shouldFire != nil && r.shouldFire() && r.onGet != nil {
		r.onGet()
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

type setSnapshotHookPublisher struct {
	SnapshotPublisher
	onAfterSet func()
}

func (p *setSnapshotHookPublisher) SetSnapshot(ctx context.Context, key string, snapshot *cachev3.Snapshot) error {
	err := p.SnapshotPublisher.SetSnapshot(ctx, key, snapshot)
	if err == nil && p.onAfterSet != nil {
		p.onAfterSet()
	}
	return err
}

func configAppliedVersion(cv map[string]any) int64 {
	switch v := cv["applied"].(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	default:
		return 0
	}
}

type tunnelApplyHookClient struct {
	client.Client
	tunnelName    string
	frozenPodList *corev1.PodList
	onPodList     func()
	failPodList   func() error
	onApplyData   func()
	failApply     func(statusMap map[string]any) error
}

func (c *tunnelApplyHookClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, isPodList := list.(*corev1.PodList); isPodList && c.failPodList != nil {
		if fErr := c.failPodList(); fErr != nil {
			return fErr
		}
	}
	if outPods, isPodList := list.(*corev1.PodList); isPodList && c.frozenPodList != nil {
		*outPods = *c.frozenPodList.DeepCopy()
		if c.onPodList != nil {
			c.onPodList()
		}
		return nil
	}
	err := c.Client.List(ctx, list, opts...)
	if err == nil {
		if _, isPodList := list.(*corev1.PodList); isPodList && c.onPodList != nil {
			c.onPodList()
		}
	}
	return err
}

type nodeStrictSnapshotPublisher struct {
	base       *qa92SnapshotPublisher
	ackedNodes map[string]struct{}
}

func (p *nodeStrictSnapshotPublisher) SetSnapshot(ctx context.Context, key string, snapshot *cachev3.Snapshot) error {
	return p.base.SetSnapshot(ctx, key, snapshot)
}

func (p *nodeStrictSnapshotPublisher) ClearSnapshot(key string) {
	p.base.ClearSnapshot(key)
}

func (p *nodeStrictSnapshotPublisher) IsACKed(key, version string) bool {
	return p.base.IsACKed(key, version)
}

func (p *nodeStrictSnapshotPublisher) IsACKedForNodes(key, version string, nodeIDs []string) bool {
	if !p.base.IsACKedForNodes(key, version, nodeIDs) {
		return false
	}
	for _, id := range nodeIDs {
		if _, ok := p.ackedNodes[id]; !ok {
			return false
		}
	}
	return true
}

func (p *nodeStrictSnapshotPublisher) LastNACK(key string) (string, string, bool) {
	return p.base.LastNACK(key)
}

func (c *tunnelApplyHookClient) Status() client.SubResourceWriter {
	return &tunnelApplyHookWriter{writer: c.Client.Status(), owner: c}
}

type tunnelApplyHookWriter struct {
	writer client.SubResourceWriter
	owner  *tunnelApplyHookClient
}

func (w *tunnelApplyHookWriter) Create(ctx context.Context, obj client.Object, subResource client.Object, opts ...client.SubResourceCreateOption) error {
	return w.writer.Create(ctx, obj, subResource, opts...)
}

func (w *tunnelApplyHookWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	return w.writer.Update(ctx, obj, opts...)
}

func (w *tunnelApplyHookWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	return w.writer.Patch(ctx, obj, patch, opts...)
}

func (w *tunnelApplyHookWriter) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
	if w.owner.failApply != nil {
		if u, ok := obj.(interface{ UnstructuredContent() map[string]any }); ok {
			content := u.UnstructuredContent()
			if metaMap, ok := content["metadata"].(map[string]any); ok && metaMap["name"] == w.owner.tunnelName {
				if statusMap, ok := content["status"].(map[string]any); ok {
					if fErr := w.owner.failApply(statusMap); fErr != nil {
						return fErr
					}
				}
			}
		}
	}
	err := w.writer.Apply(ctx, obj, opts...)
	if err != nil {
		return err
	}
	if w.owner.onApplyData != nil {
		if u, ok := obj.(interface{ UnstructuredContent() map[string]any }); ok {
			content := u.UnstructuredContent()
			if metaMap, ok := content["metadata"].(map[string]any); ok && metaMap["name"] == w.owner.tunnelName {
				if statusMap, ok := content["status"].(map[string]any); ok {
					if cv, hasCV := statusMap["configVersion"].(map[string]any); hasCV {
						switch v := cv["applied"].(type) {
						case int64:
							if v == 2 {
								w.owner.onApplyData()
							}
						case float64:
							if v == 2 {
								w.owner.onApplyData()
							}
						}
					}
				}
			}
		}
	}
	return nil
}

func setupWildcardLegacyUpgrade(caseB bool) (*qa92Fixture, v1alpha1.CloudflareTunnel, func() (bool, bool)) {
	f := newQA92Fixture(ginkgo.GinkgoT(), qa92FixtureOptions{})
	ns := f.gatewayKey.Namespace

	var tunnel v1alpha1.CloudflareTunnel
	gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
	var acct v1alpha1.CloudflareAccount
	gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: tunnel.Spec.AccountRef.Name}, &acct)).To(gomega.Succeed())
	acct.Spec.Grants[0].Hostnames = []string{"*.example.com"}
	acct.Spec.Grants[0].UnprotectedHostnames = []string{"*.example.com"}
	acct.Spec.Grants[0].Exposures = []v1alpha1.Exposure{v1alpha1.ExposurePublic}
	acct.Spec.Grants[0].Backends = &v1alpha1.CloudflareBackendGrant{
		Namespaces: v1alpha1.BackendNamespaceSame,
		Kinds:      []v1alpha1.BackendKind{v1alpha1.BackendKindService},
	}
	gomega.Expect(f.direct.Update(f.ctx, &acct)).To(gomega.Succeed())

	var gw gatewayv1.Gateway
	gomega.Expect(f.direct.Get(f.ctx, f.gatewayKey, &gw)).To(gomega.Succeed())
	wildHost := gatewayv1.Hostname("*.example.com")
	gw.Spec.Listeners = []gatewayv1.Listener{{
		Name: "web", Hostname: &wildHost, Port: 80, Protocol: gatewayv1.HTTPProtocolType,
	}}
	gomega.Expect(f.direct.Update(f.ctx, &gw)).To(gomega.Succeed())

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: ns},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
	}
	gomega.Expect(f.direct.Create(f.ctx, svc)).To(gomega.Succeed())
	pathType := gatewayv1.PathMatchPathPrefix
	adminRule := gatewayv1.SectionName("admin")
	healthRule := gatewayv1.SectionName("health")
	homeRule := gatewayv1.SectionName("home")
	port := gatewayv1.PortNumber(8080)
	routeA := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "route-a", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
			Hostnames:       []gatewayv1.Hostname{"app.example.com"},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					Name:        &adminRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/admin")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				},
				{
					Name:        &healthRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/health")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				},
			},
		},
	}
	gomega.Expect(f.direct.Create(f.ctx, routeA)).To(gomega.Succeed())
	if !caseB {
		routeB := &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route-b", Namespace: ns, CreationTimestamp: metav1.NewTime(time.Unix(2, 0))},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(gw.Name)}}},
				Hostnames:       []gatewayv1.Hostname{"other.example.com"},
				Rules: []gatewayv1.HTTPRouteRule{{
					Name:        &homeRule,
					Matches:     []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: &pathType, Value: new("/")}}},
					BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}},
				}},
			},
		}
		gomega.Expect(f.direct.Create(f.ctx, routeB)).To(gomega.Succeed())
	}

	app := &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "app-a", Namespace: ns},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: acct.Name},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
				LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Group: gatewayv1.GroupName, Kind: "HTTPRoute", Name: "route-a"},
				SectionName:                &adminRule,
			}},
			Policies:    []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
			Application: v1alpha1.AccessApplicationSettings{Name: "app-a", SessionDuration: "1h"},
		},
	}
	gomega.Expect(f.direct.Create(f.ctx, app)).To(gomega.Succeed())

	indexedClient := handoffIndexedClient{Client: f.direct}
	accessReconciler := &AccessApplicationReconciler{
		Client:              indexedClient,
		APIReader:           indexedClient,
		Scheme:              f.direct.Scheme(),
		NewCloudflareClient: newFakeAccessApplicationCloudflare().Client,
		OperatorNamespace:   accessApplicationAUDNamespace,
		Now:                 func() time.Time { return f.clock },
	}
	for range 2 {
		_, err := accessReconciler.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
	}

	gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{Name: acct.Name}, &acct)).To(gomega.Succeed())
	var audSecret corev1.Secret
	gomega.Expect(f.direct.Get(f.ctx, types.NamespacedName{
		Namespace: accessApplicationAUDNamespace,
		Name:      accessAUDSecretName(app, f.gatewayKey),
	}, &audSecret)).To(gomega.Succeed())
	appDigest := accessBindingDigest(ir.ProtectionDomain{
		AccessApplication: ns + "/app-a",
		Protected:         true,
		Access: &ir.AccessGuard{
			AUDs:       []string{string(audSecret.Data["aud"])},
			TeamName:   acct.Status.Verified.TeamName,
			AuthDomain: acct.Status.Verified.AuthDomain,
		},
	})
	appHash := sha256.Sum256([]byte(ns + "/app-a\x00app.example.com"))
	appPD := "web-access-" + ns + "-app-a-" + hex.EncodeToString(appHash[:4])
	f.remote.remoteVersion = 1
	f.prober.version = 1
	gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tunnel)).To(gomega.Succeed())
	seedWriter := &GatewayReconciler{Client: f.direct, APIReader: f.direct, Scheme: f.direct.Scheme()}
	seedIR := &ir.Gateway{Key: f.gatewayKey, UID: gw.UID}

	seedHostnames := []v1alpha1.CloudflareTunnelHostnameStatus{
		{Hostname: "app.example.com", ProtectionDomain: "web-public", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1},
		{Hostname: "app.example.com", ProtectionDomain: appPD, AccessApplication: ns + "/app-a", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1, AccessBinding: appDigest},
	}
	seedPDs := []v1alpha1.CloudflareProtectionDomainStatus{
		{Name: "web-public", EnvoyPort: 18080},
	}
	if !caseB {
		seedHostnames = append(seedHostnames, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname: "other.example.com", ProtectionDomain: "web", Guard: v1alpha1.HostnameGuardUnprotected, AppliedVersion: 1,
		})
		seedPDs = append([]v1alpha1.CloudflareProtectionDomainStatus{{Name: "web", EnvoyPort: 18080}}, seedPDs...)
	}
	gomega.Expect(seedWriter.patchTunnelGatewayData(
		f.ctx, seedIR, &tunnel,
		v1alpha1.CloudflareTunnelConfigVersion{Desired: 1, DesiredHash: "v05-upgrade-hash", Applied: 1, Remote: 1},
		seedHostnames,
		[]v1alpha1.CloudflareTunnelListenerStatus{{
			Name:              "web",
			Exposure:          v1alpha1.ExposurePublic,
			ProtectionDomains: seedPDs,
		}},
		nil,
	)).To(gomega.Succeed())

	inspectPort18080 := func() (hasHealthRoute bool, has403Block bool) {
		f.snapshots.publisher.mu.RLock()
		snap := f.snapshots.publisher.snapshots[f.gatewayKey.String()]
		f.snapshots.publisher.mu.RUnlock()
		gomega.Expect(snap).NotTo(gomega.BeNil())
		for _, res := range snap.GetResources(resourcev3.ListenerType) {
			l := res.(*listenerv3.Listener)
			if l.GetAddress().GetSocketAddress().GetPortValue() != 18080 {
				continue
			}
			for _, fc := range l.GetFilterChains() {
				for _, filter := range fc.GetFilters() {
					if filter.Name != "envoy.filters.network.http_connection_manager" {
						continue
					}
					var hcm hcmv3.HttpConnectionManager
					if err := filter.GetTypedConfig().UnmarshalTo(&hcm); err == nil {
						if rdsName := hcm.GetRds().GetRouteConfigName(); rdsName != "" {
							rc := snap.GetResources(resourcev3.RouteType)[rdsName].(*routev3.RouteConfiguration)
							for _, vh := range rc.GetVirtualHosts() {
								if !slices.Contains(vh.GetDomains(), "app.example.com") {
									continue
								}
								for _, route := range vh.GetRoutes() {
									if route.GetDirectResponse() != nil && route.GetDirectResponse().GetStatus() == 403 {
										has403Block = true
									}
									if route.GetMatch().GetPathSeparatedPrefix() == "/health" && route.GetRoute() != nil {
										hasHealthRoute = true
									}
								}
							}
						}
					}
				}
			}
		}
		return hasHealthRoute, has403Block
	}
	return f, tunnel, inspectPort18080
}

func assertPreEnvoyACKShadowHold(f *qa92Fixture) {
	res, err := f.reconciler.Reconcile(f.ctx, f.request)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	gomega.Expect(res.RequeueAfter).To(gomega.Equal(programmedRequeue))
	gomega.Expect(f.remote.updates).To(gomega.Equal(0), "ShadowOnly migration must emit 0 Cloudflare PUTs before Envoy ACKs xDS snapshot")
	var tObj v1alpha1.CloudflareTunnel
	gomega.Expect(f.direct.Get(f.ctx, f.tunnelKey, &tObj)).To(gomega.Succeed())
	cfgCond := meta.FindStatusCondition(tObj.Status.Conditions, v1alpha1.CloudflareTunnelConditionConfigApplied)
	gomega.Expect(cfgCond).NotTo(gomega.BeNil())
	gomega.Expect(cfgCond.Status).To(gomega.Equal(metav1.ConditionFalse))
	gomega.Expect(cfgCond.Reason).To(gomega.Equal("Pending"))
	gomega.Expect(cfgCond.Message).To(gomega.ContainSubstring("Waiting for Envoy dataplane to acknowledge xDS snapshot before updating Cloudflare Tunnel ingress"))
	gomega.Expect(f.snapshots.ACK(f.gatewayKey.String())).To(gomega.Succeed())
}

// QA-1-REG-5 (controller): Mixed PodIP + Loopback and All-PodIP active Private
// listeners report PrivateListenerDegraded=True (PodIPFallback), while
// All-Loopback reports False (Loopback).
func TestPR1MixedBindingsKeepPrivateListenerDegradedTrue(t *testing.T) {
	mixed := &ir.Gateway{
		Listeners: []ir.Listener{
			{Name: "a", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
			{Name: "b", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		},
	}
	state := privatePrerequisiteResult{Listeners: map[string]string{}}
	state.Degraded = privateActiveUsesPodIPBinding(mixed, state.Listeners)
	if !state.Degraded {
		t.Fatal("mixed active PodIP + Loopback listeners must report Degraded=true")
	}
	cond := privateListenerCondition(mixed, state, metav1.Now())
	if cond.Status != metav1.ConditionTrue || cond.Reason != "PodIPFallback" {
		t.Fatalf("mixed condition = %#v, want True/PodIPFallback", cond)
	}

	allPodIP := &ir.Gateway{
		Listeners: []ir.Listener{
			{Name: "a", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
			{Name: "b", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingPodIP},
		},
	}
	podIPState := privatePrerequisiteResult{Listeners: map[string]string{}}
	podIPState.Degraded = privateActiveUsesPodIPBinding(allPodIP, podIPState.Listeners)
	if !podIPState.Degraded {
		t.Fatal("all-PodIP listeners must report Degraded=true")
	}
	podIPCond := privateListenerCondition(allPodIP, podIPState, metav1.Now())
	if podIPCond.Status != metav1.ConditionTrue || podIPCond.Reason != "PodIPFallback" {
		t.Fatalf("all-PodIP condition = %#v, want True/PodIPFallback", podIPCond)
	}

	loopbackOnly := &ir.Gateway{
		Listeners: []ir.Listener{
			{Name: "a", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
			{Name: "b", Exposure: ir.ExposurePrivate, Binding: ir.ListenerBindingLoopback},
		},
	}
	loopState := privatePrerequisiteResult{Listeners: map[string]string{}}
	loopState.Degraded = privateActiveUsesPodIPBinding(loopbackOnly, loopState.Listeners)
	loopCond := privateListenerCondition(loopbackOnly, loopState, metav1.Now())
	if loopCond.Status != metav1.ConditionFalse || loopCond.Reason != "Loopback" {
		t.Fatalf("all-loopback condition = %#v, want False/Loopback", loopCond)
	}
}

func TestValidateDesiredTunnelStatusLimitsShadowRecoverability(t *testing.T) {
	makeCaseB := func(protectedCount, unprotectedCount int, withShadow, useHashPorts bool) *ir.Gateway {
		domains := make([]ir.ProtectionDomain, 0, protectedCount+unprotectedCount+1)
		for i := range protectedCount {
			domains = append(domains, ir.ProtectionDomain{
				Name:         fmt.Sprintf("web-access-%03d", i),
				ListenerName: "web",
				Exposure:     ir.ExposurePublic,
				EnvoyPort:    int32(20000 + i),
				Protected:    true,
			})
		}
		for i := range unprotectedCount {
			pdName := fmt.Sprintf("web-public-%03d", i)
			port := int32(30000 + i)
			if useHashPorts {
				port = gatewayapi.PublicDomainHashPort("web", pdName)
			}
			domains = append(domains, ir.ProtectionDomain{
				Name:         pdName,
				ListenerName: "web",
				Exposure:     ir.ExposurePublic,
				EnvoyPort:    port,
				Protected:    false,
			})
		}
		if withShadow {
			domains = append(domains, ir.ProtectionDomain{
				Name:         "web-public",
				ListenerName: "web",
				Exposure:     ir.ExposurePublic,
				EnvoyPort:    18080,
				ShadowOnly:   true,
			})
		}
		return &ir.Gateway{
			Listeners: []ir.Listener{{Name: "web", Exposure: ir.ExposurePublic}},
			Domains:   domains,
		}
	}

	// 255 Protected + 1 unapplied reconstructible unprotected carve-out + 1 ShadowOnly -> validates & retains shadow.
	gwOK := makeCaseB(255, 1, true, true)
	if err := validateDesiredTunnelStatusLimits(gwOK, nil); err != nil {
		t.Fatalf("255 protected + 1 reconstructible unprotected + 1 shadow must validate, got: %v", err)
	}
	statusOK := desiredTunnelListeners(gwOK, nil)[0]
	if len(statusOK.ProtectionDomains) != maxTunnelListenerProtectionDomains {
		t.Fatalf("ProtectionDomains len = %d, want %d", len(statusOK.ProtectionDomains), maxTunnelListenerProtectionDomains)
	}
	if last := statusOK.ProtectionDomains[len(statusOK.ProtectionDomains)-1]; last.Name != "web-public" || last.EnvoyPort != 18080 {
		t.Fatalf("last retained PD = %#v, want web-public:18080", last)
	}

	// Pre-partition takeBase port conflict: unprotected carve-out holding PublicDomainHashPort("web", "web")
	// cannot be deferred because Pass 2 translateListeners takeBase("web") would steal that port.
	gwBaseConflict := makeCaseB(255, 1, true, true)
	baseConflictPort := gatewayapi.PublicDomainHashPort("web", "web")
	gwBaseConflict.Domains[255].EnvoyPort = baseConflictPort
	if err := validateDesiredTunnelStatusLimits(gwBaseConflict, nil); err == nil || !strings.Contains(err.Error(), "cannot retain legacy shadow domain") {
		t.Fatalf("expected unrecoverable shadow error on takeBase conflict, got: %v", err)
	}

	// Sibling-listener port reservation: sibling listener "api" holds web-public-000's hash port,
	// forcing web-public-000 onto hash+1; gateway-wide replay keeps "api" in projected and validates cleanly.
	gwSibling := makeCaseB(255, 1, true, true)
	siblingHoldPort := gatewayapi.PublicDomainHashPort("web", "web-public-000")
	gwSibling.Listeners = append(gwSibling.Listeners, ir.Listener{Name: "api", Exposure: ir.ExposurePublic})
	gwSibling.Domains = append(gwSibling.Domains, ir.ProtectionDomain{
		Name:         "api",
		ListenerName: "api",
		Exposure:     ir.ExposurePublic,
		EnvoyPort:    siblingHoldPort,
	})
	gwSibling.Domains[255].EnvoyPort = siblingHoldPort + 1
	if err := validateDesiredTunnelStatusLimits(gwSibling, nil); err != nil {
		t.Fatalf("sibling-listener reservation should allow deferring web-public-000 at hash+1, got: %v", err)
	}
	siblingListeners := desiredTunnelListeners(gwSibling, nil)
	if len(siblingListeners) != 2 || len(siblingListeners[0].ProtectionDomains) != maxTunnelListenerProtectionDomains {
		t.Fatalf("unexpected sibling listener statuses: %#v", siblingListeners)
	}

	// deficit=2 backtracking over 3 hash-colliding candidates (A: H+1, B: H+2, C: H):
	// tail-first greedy would drop C:H and fail on A/B; backtracking keeps C:H and defers (A, B).
	pubPDForHost := func(h string) string {
		sum := sha256.Sum256([]byte("public\x00" + h))
		return "web-public-" + hex.EncodeToString(sum[:4])
	}
	pdA := pubPDForHost("tb9y.example.com")
	pdB := pubPDForHost("tclb.example.com")
	pdC := pubPDForHost("tcqx.example.com")
	hPort := gatewayapi.PublicDomainHashPort("web", pdC)
	gwBacktrack := makeCaseB(253, 0, true, true)
	gwBacktrack.Domains = append(gwBacktrack.Domains,
		ir.ProtectionDomain{Name: pdA, ListenerName: "web", Exposure: ir.ExposurePublic, EnvoyPort: hPort + 1},
		ir.ProtectionDomain{Name: pdB, ListenerName: "web", Exposure: ir.ExposurePublic, EnvoyPort: hPort + 2},
		ir.ProtectionDomain{Name: pdC, ListenerName: "web", Exposure: ir.ExposurePublic, EnvoyPort: hPort},
		ir.ProtectionDomain{Name: "web-public-4b5e57f6", ListenerName: "web", Exposure: ir.ExposurePublic, EnvoyPort: 18081, ShadowOnly: true},
	)
	if err := validateDesiredTunnelStatusLimits(gwBacktrack, nil); err != nil {
		t.Fatalf("deficit=2 backtracking should find (pdA, pdB), got: %v", err)
	}
	backtrackStatus := desiredTunnelListeners(gwBacktrack, nil)[0]
	if len(backtrackStatus.ProtectionDomains) != maxTunnelListenerProtectionDomains {
		t.Fatalf("backtrack ProtectionDomains len = %d, want %d", len(backtrackStatus.ProtectionDomains), maxTunnelListenerProtectionDomains)
	}
	sawC := false
	for _, pd := range backtrackStatus.ProtectionDomains {
		if pd.Name == pdC && pd.EnvoyPort == hPort {
			sawC = true
		}
		if pd.Name == pdA || pd.Name == pdB {
			t.Fatalf("expected %s to be deferred while keeping %s", pd.Name, pdC)
		}
	}
	if !sawC {
		t.Fatalf("expected %s:%d to remain retained", pdC, hPort)
	}

	// Applied carve-out in tunnel.Status.Hostnames cannot be deferred.
	pinnedTunnel := &v1alpha1.CloudflareTunnel{
		Status: v1alpha1.CloudflareTunnelStatus{
			Hostnames: []v1alpha1.CloudflareTunnelHostnameStatus{{
				Hostname: "s000.example.com", ProtectionDomain: "web-public-000", Guard: v1alpha1.HostnameGuardUnprotected,
			}},
		},
	}
	if err := validateDesiredTunnelStatusLimits(gwOK, pinnedTunnel); err == nil || !strings.Contains(err.Error(), "cannot retain legacy shadow domain") {
		t.Fatalf("expected unrecoverable shadow error when unprotected carve-out is applied, got: %v", err)
	}

	// Non-reconstructible port on unprotected carve-out (e.g. shifted by retired reservation) cannot be deferred.
	gwNonHash := makeCaseB(255, 1, true, false)
	if err := validateDesiredTunnelStatusLimits(gwNonHash, nil); err == nil || !strings.Contains(err.Error(), "cannot retain legacy shadow domain") {
		t.Fatalf("expected unrecoverable shadow error for non-hash unprotected port, got: %v", err)
	}

	// 256 Protected + 0 unprotected + 1 ShadowOnly -> cannot defer Protected domains, fails pre-PUT representability guard.
	gwUnrecoverable := makeCaseB(256, 0, true, true)
	if err := validateDesiredTunnelStatusLimits(gwUnrecoverable, nil); err == nil || !strings.Contains(err.Error(), "cannot retain legacy shadow domain") {
		t.Fatalf("expected unrecoverable shadow error, got: %v", err)
	}

	// 257 live domains (even with unprotected carve-outs) never defer and always fail pre-PUT representability guard.
	gwOverflow := makeCaseB(255, 2, true, true)
	if err := validateDesiredTunnelStatusLimits(gwOverflow, nil); err == nil || !strings.Contains(err.Error(), "exceeds maximum 256") {
		t.Fatalf("expected >256 live domains error, got: %v", err)
	}
}
