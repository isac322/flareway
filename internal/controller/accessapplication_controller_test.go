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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	ginkgo "github.com/onsi/ginkgo/v2"
	gomega "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/gatewayapi"
)

var accessFixtureCounter atomic.Uint64

var _ = ginkgo.Describe("AccessApplication reconciler", ginkgo.Ordered, func() {
	ginkgo.BeforeAll(func() {
		ensureSystemNamespace("kube-system")
		ensureSystemNamespace(accessApplicationAUDNamespace)
	})

	ginkgo.BeforeEach(func() {
		testAccessCloudflare.Reset()
		testTunnelCloudflare.Reset()
		testAccountCloudflare.reset()
	})

	ginkgo.It("uses injective child names and only accepts a settled pre-applied Blocked version", func() {
		gomega.Expect(bypassChildApplicationName("parent", "a.b.example.test", "/a/b")).
			NotTo(gomega.Equal(bypassChildApplicationName("parent", "a-b.example.test", "/a-b")))
		tunnel := &v1alpha1.CloudflareTunnel{Status: v1alpha1.CloudflareTunnelStatus{
			ConfigVersion: v1alpha1.CloudflareTunnelConfigVersion{Desired: 7, Applied: 7},
		}}
		blocked := v1alpha1.CloudflareTunnelHostnameStatus{Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 7}
		gomega.Expect(revocationBaseline(blocked, tunnel)).To(gomega.Equal(int64(6)))
		tunnel.Status.ConfigVersion.Desired = 8
		gomega.Expect(revocationBaseline(blocked, tunnel)).To(gomega.Equal(int64(7)))
	})

	ginkgo.It("bounds internal tag names to Cloudflare's 35-character limit with distinct digests", func() {
		ownerOne := accessDigestTag(accessOwnerTagPrefix, "owner-one")
		ownerTwo := accessDigestTag(accessOwnerTagPrefix, "owner-two")
		gomega.Expect(ownerOne).To(gomega.HaveLen(accessTagNameMaxLength))
		gomega.Expect(ownerTwo).To(gomega.HaveLen(accessTagNameMaxLength))
		gomega.Expect(ownerOne).NotTo(gomega.Equal(ownerTwo))
		gomega.Expect(validInternalDigestTag(ownerOne, accessOwnerTagPrefix)).To(gomega.BeTrue())

		bypassOne := accessBypassTag(ownerOne, "tenant/parent/bypass/one")
		bypassTwo := accessBypassTag(ownerOne, "tenant/parent/bypass/two")
		gomega.Expect(bypassOne).To(gomega.HaveLen(accessTagNameMaxLength))
		gomega.Expect(bypassTwo).To(gomega.HaveLen(accessTagNameMaxLength))
		gomega.Expect(bypassOne).NotTo(gomega.Equal(bypassTwo))
		gomega.Expect(validInternalDigestTag(bypassOne, accessBypassTagPrefix)).To(gomega.BeTrue())
	})

	ginkgo.It("deletes only the intended legacy AUD Secrets when namespaced-name labels collide", func() {
		fixtureID := accessFixtureCounter.Add(1)
		left := &v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{
			Namespace: "a--b", Name: "c", UID: types.UID(fmt.Sprintf("left-%d", fixtureID)),
		}}
		right := &v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{
			Namespace: "a", Name: "b--c", UID: types.UID(fmt.Sprintf("right-%d", fixtureID)),
		}}
		legacyLabel := left.Namespace + "--" + left.Name
		gomega.Expect(legacyLabel).To(gomega.Equal(right.Namespace + "--" + right.Name))
		leftSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: accessApplicationAUDNamespace,
			Name:      "aud-" + string(left.UID) + "-legacy",
			Labels: map[string]string{
				v1alpha1.AccessApplicationAUDSecretLabel:  legacyLabel,
				v1alpha1.AccessApplicationGatewayAUDLabel: "unrelated",
			},
		}}
		rightSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: accessApplicationAUDNamespace,
			Name:      "aud-" + string(right.UID) + "-legacy",
			Labels: map[string]string{
				v1alpha1.AccessApplicationAUDSecretLabel:  legacyLabel,
				v1alpha1.AccessApplicationGatewayAUDLabel: "unrelated",
			},
		}}
		gomega.Expect(testClient.Create(testContext, leftSecret)).To(gomega.Succeed())
		gomega.Expect(testClient.Create(testContext, rightSecret)).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			gomega.Expect(client.IgnoreNotFound(testClient.Delete(context.Background(), leftSecret))).To(gomega.Succeed())
			gomega.Expect(client.IgnoreNotFound(testClient.Delete(context.Background(), rightSecret))).To(gomega.Succeed())
		})

		reconciler := &AccessApplicationReconciler{Client: testClient}
		gomega.Eventually(func(g gomega.Gomega) {
			secrets, err := reconciler.listApplicationAUDSecrets(testContext, left)
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(secrets).To(gomega.HaveLen(2))
		}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(reconciler.deleteAUDSecrets(testContext, left)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(testClient.Get(testContext, client.ObjectKeyFromObject(leftSecret), &corev1.Secret{}))
		}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		gomega.Eventually(func() error {
			return testClient.Get(testContext, client.ObjectKeyFromObject(rightSecret), &corev1.Secret{})
		}).WithTimeout(5 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("converts observed Access CORS headers without losing fields", func() {
		allowAllHeaders := true
		allowAllMethods := false
		allowAllOrigins := true
		allowCredentials := false
		maxAge := int64(600)
		observed := flarecloudflare.AccessApplication{CORSHeaders: &flarecloudflare.AccessApplicationCORSHeaders{
			AllowAllHeaders: &allowAllHeaders, AllowAllMethods: &allowAllMethods,
			AllowAllOrigins: &allowAllOrigins, AllowCredentials: &allowCredentials,
			AllowedHeaders: []string{"Authorization", "Content-Type"},
			AllowedMethods: []v1alpha1.AccessCORSMethod{"GET", "POST"},
			AllowedOrigins: []string{"https://one.example", "https://two.example"},
			MaxAge:         &maxAge,
		}}

		input := accessApplicationInputFromObserved(observed)
		gomega.Expect(input.CORSHeaders).To(gomega.Equal(&v1alpha1.AccessCORSHeaders{
			AllowAllHeaders: &allowAllHeaders, AllowAllMethods: &allowAllMethods,
			AllowAllOrigins: &allowAllOrigins, AllowCredentials: &allowCredentials,
			AllowedHeaders: []string{"Authorization", "Content-Type"},
			AllowedMethods: []v1alpha1.AccessCORSMethod{"GET", "POST"},
			AllowedOrigins: []string{"https://one.example", "https://two.example"},
			MaxAge:         &maxAge,
		}))
		observed.CORSHeaders.AllowedHeaders[0] = "mutated"
		gomega.Expect(input.CORSHeaders.AllowedHeaders).To(gomega.Equal([]string{"Authorization", "Content-Type"}))

		roundTripped := fakeAccessApplicationFromInput(flarecloudflare.AccessApplication{}, input)
		gomega.Expect(roundTripped.CORSHeaders).To(gomega.Equal(&flarecloudflare.AccessApplicationCORSHeaders{
			AllowAllHeaders: &allowAllHeaders, AllowAllMethods: &allowAllMethods,
			AllowAllOrigins: &allowAllOrigins, AllowCredentials: &allowCredentials,
			AllowedHeaders: []string{"Authorization", "Content-Type"},
			AllowedMethods: []v1alpha1.AccessCORSMethod{"GET", "POST"},
			AllowedOrigins: []string{"https://one.example", "https://two.example"},
			MaxAge:         &maxAge,
		}))
	})

	ginkgo.It("requires the exact bypass child name for recovery and deletion", func() {
		remote := newFakeAccessApplicationCloudflare()
		ownerTag := accessDigestTag(accessOwnerTagPrefix, "owner")
		parentName := "tenant/parent"
		expectedName := bypassChildApplicationName(parentName, "api.example.test", "/public")
		bypassTag := accessBypassTag(ownerTag, expectedName)
		wrongChild := flarecloudflare.AccessApplication{
			ID: "wrong-child", Name: parentName + "/bypass/wrong-name",
			Tags: []string{accessManagedTag, ownerTag, bypassTag},
		}
		remote.Put(wrongChild)

		recovered, found, err := findOwnedBypassApplication(testContext, remote, flarecloudflare.AccessScope{}, []string{ownerTag}, []string{bypassTag}, expectedName)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(found).To(gomega.BeFalse())
		gomega.Expect(recovered.ID).To(gomega.BeEmpty())
		gomega.Expect(remote.Calls()).NotTo(gomega.ContainElement("Update:wrong-child"))

		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "parent", Namespace: "tenant"},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"}, Type: v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: parentName},
			},
		}
		wrongParent := flarecloudflare.AccessApplication{
			ID: "wrong-parent", Name: "other/parent",
			Tags: []string{accessManagedTag, ownerTag},
		}
		parentIDs, childIDs, tagNames, err := accessApplicationDeletionTargets(application, []string{ownerTag}, nil, []flarecloudflare.AccessApplication{wrongParent, wrongChild})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(parentIDs).To(gomega.BeEmpty())
		gomega.Expect(childIDs).To(gomega.BeEmpty())
		gomega.Expect(tagNames).To(gomega.BeEmpty())
	})

	ginkgo.It("recovers a completed AdoptById rename after status loss", func() {
		remote := newFakeAccessApplicationCloudflare()
		ownerTag := accessDigestTag(accessOwnerTagPrefix, "owner")
		for _, tagName := range []string{accessManagedTag, ownerTag} {
			remote.PutTag(tagName)
		}
		remote.Put(flarecloudflare.AccessApplication{
			ID: "external-adopted", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Name: "tenant/desired", Domain: "tenant.example",
			Tags: []string{accessManagedTag, ownerTag},
		})
		application := &v1alpha1.AccessApplication{
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"}, Type: v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: "tenant/desired"},
				ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "external-adopted"},
				Adoption: v1alpha1.AdoptionSpec{
					Mode:   v1alpha1.AdoptionModeAdoptByID,
					Expect: v1alpha1.AdoptionExpect{Name: "initial-name"},
				},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			},
		}
		observed, err := (&AccessApplicationReconciler{}).reconcileRemoteApplication(
			testContext,
			remote,
			testProxyAccountID,
			flarecloudflare.AccessScope{},
			application,
			flarecloudflare.AccessApplicationInput{
				Type: flarecloudflare.AccessApplicationTypeSelfHosted,
				Name: "tenant/desired", Domain: "tenant.example",
				Tags: []string{accessManagedTag, ownerTag},
			},
			ownerTag,
		)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(observed.ID).To(gomega.Equal("external-adopted"))
		gomega.Expect(remote.Calls()).NotTo(gomega.ContainElement("Update:external-adopted"))
	})

	ginkgo.It("checks adoption domain before any parent update", func() {
		remote := newFakeAccessApplicationCloudflare()
		remote.Put(flarecloudflare.AccessApplication{
			ID: "wrong-domain", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Name: "tenant/app", Domain: "other.example",
		})
		application := &v1alpha1.AccessApplication{Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted, SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			Application: v1alpha1.AccessApplicationSettings{Name: "tenant/app"},
			ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "wrong-domain"},
			Adoption: v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{
				Name: "tenant/app", Domain: "expected.example",
			}},
		}}
		_, err := (&AccessApplicationReconciler{}).reconcileRemoteApplication(
			testContext, remote, testProxyAccountID, flarecloudflare.AccessScope{}, application,
			flarecloudflare.AccessApplicationInput{
				Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: "tenant/app", Domain: "expected.example",
			},
			accessDigestTag(accessOwnerTagPrefix, "owner"),
		)
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("domain")))
		gomega.Expect(remote.Calls()).NotTo(gomega.ContainElement("Update:wrong-domain"))
	})

	ginkgo.It("observes declared bypass children without Cloudflare writes", func() {
		remote := newFakeAccessApplicationCloudflare()
		remote.Put(flarecloudflare.AccessApplication{
			ID: "external-child", Type: flarecloudflare.AccessApplicationTypeSelfHosted,
			Name: "example-operation-api-public", Domain: "api.example.test/public",
			Policies: []flarecloudflare.AccessApplicationPolicy{{ID: "bypass-policy", Precedence: 1}},
		})
		application := &v1alpha1.AccessApplication{Spec: v1alpha1.AccessApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "account"},
			Type:       v1alpha1.AccessApplicationTypeSelfHosted, SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
			ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
			Bypass: v1alpha1.AccessBypassSpec{Children: []v1alpha1.AccessBypassChildSpec{{
				Hostname: "api.example.test", Path: "/public", Name: "example-operation-api-public",
				ExternalRef: &v1alpha1.AccessApplicationExternalReference{ApplicationID: "external-child"},
				Adoption: v1alpha1.AdoptionSpec{Expect: v1alpha1.AdoptionExpect{
					Name: "example-operation-api-public", Domain: "api.example.test/public",
				}},
			}}},
		}}
		children, _, err := (&AccessApplicationReconciler{}).reconcileBypassApplications(
			testContext, remote, flarecloudflare.AccessScope{}, application,
			[]gatewayapi.AccessBypass{{Hostname: "api.example.test", Path: "/public"}},
			accessDigestTag(accessOwnerTagPrefix, "owner"), "cluster",
		)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(children).To(gomega.HaveLen(1))
		gomega.Expect(children[0].ApplicationID).To(gomega.Equal("external-child"))
		gomega.Expect(remote.Calls()).To(gomega.Equal([]string{"Get:external-child"}))
	})

	ginkgo.It("removes an obsolete remote bypass even when its Kubernetes status was lost", func() {
		remote := newFakeAccessApplicationCloudflare()
		ownerTag := accessDigestTag(accessOwnerTagPrefix, "owner")
		parentName := "tenant/parent"
		childName := bypassChildApplicationName(parentName, "api.example.test", "/public")
		bypassTag := accessBypassTag(ownerTag, childName)
		for _, tagName := range []string{accessManagedTag, ownerTag, bypassTag} {
			remote.PutTag(tagName)
		}
		createdResult, err := remote.CreateAccessApplication(testContext, flarecloudflare.AccessScope{}, flarecloudflare.AccessApplicationInput{
			Type: flarecloudflare.AccessApplicationTypeSelfHosted, Name: childName, Domain: "api.example.test",
			Tags: []string{accessManagedTag, ownerTag, bypassTag},
		})
		created := createdResult.Application
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "parent", Namespace: "tenant"},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"}, Type: v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: parentName},
			},
			Status: v1alpha1.AccessApplicationStatus{ApplicationID: "parent-id"},
		}
		children, _, err := (&AccessApplicationReconciler{}).reconcileBypassApplications(
			testContext,
			remote,
			flarecloudflare.AccessScope{},
			application,
			nil,
			ownerTag,
			"cluster-id",
		)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(children).To(gomega.BeEmpty())
		gomega.Expect(remote.Has(created.ID)).To(gomega.BeFalse())
		gomega.Expect(remote.Tags()).To(gomega.ConsistOf(accessManagedTag, ownerTag))
		calls := remote.Calls()
		gomega.Expect(indexOfAccessCall(calls, "Delete:"+created.ID)).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "DeleteTag:"+bypassTag)))
	})
	ginkgo.It("treats deleting and stale-generation private routes as target loss", func() {
		accepted := metav1.Condition{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue}
		route := v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "route", Namespace: "tenant", Generation: 2, Labels: map[string]string{"route": "allowed"}},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef:        corev1.LocalObjectReference{Name: "account"},
				Network:           "10.96.0.0/16",
				AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame},
			},
			Status: v1alpha1.NetworkRouteStatus{ObservedGeneration: 1, Conditions: []metav1.Condition{accepted}},
		}
		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant"},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Type:       v1alpha1.AccessApplicationTypeSelfHosted, SelfHosted: &v1alpha1.AccessSelfHostedApplicationSpec{},
				Destinations: []v1alpha1.AccessApplicationDestinationSpec{privateApplicationDestination(v1alpha1.AccessPrivateDestinationSpec{
					NetworkRouteRef: &corev1.LocalObjectReference{Name: route.Name}, PortRange: "443",
				})},
			},
		}
		inputs := gatewayapi.Inputs{
			CloudflareAccount: &v1alpha1.CloudflareAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "account"},
				Spec: v1alpha1.CloudflareAccountSpec{Grants: []v1alpha1.CloudflareAccountGrant{{
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "tenant"}},
					Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePrivate},
					PrivateRoutes:     &v1alpha1.CloudflarePrivateRouteGrant{NetworkRouteSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"route": "allowed"}}},
				}}},
			},
			Namespaces:    []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "tenant"}}}},
			NetworkRoutes: []v1alpha1.NetworkRoute{route},
		}
		failure := gatewayapi.CompilePrivateDestinations(inputs, application)
		gomega.Expect(failure.Accepted).To(gomega.BeFalse())
		gomega.Expect(failure.Reason).To(gomega.Equal("Pending"))
		gomega.Expect(failure.TargetLoss).To(gomega.Equal(gatewayapi.AccessTargetLossNone))

		deletingRoute := route
		deletingRoute.Status.ObservedGeneration = deletingRoute.Generation
		now := metav1.Now()
		deletingRoute.DeletionTimestamp = &now
		inputs.NetworkRoutes = []v1alpha1.NetworkRoute{deletingRoute}
		failure = gatewayapi.CompilePrivateDestinations(inputs, application)
		gomega.Expect(failure.Accepted).To(gomega.BeFalse())
		gomega.Expect(failure.Message).To(gomega.ContainSubstring("is deleting"))
		gomega.Expect(failure.Reason).To(gomega.Equal("TargetNotFound"))
		gomega.Expect(failure.TargetLoss).To(gomega.Equal(gatewayapi.AccessTargetLossNetworkRoute))
	})

	ginkgo.It("keeps Tunnel teardown blocked by the private-tunnel ledger until Managed+Delete cleanup completes", func() {
		application := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": v1alpha1.GroupVersion.String(),
			"kind":       "AccessApplication",
			"metadata":   map[string]any{"name": "private", "namespace": "tenant"},
			"spec":       map[string]any{"managementPolicy": "Managed", "deletionPolicy": "Delete"},
			"status": map[string]any{
				"applicationId": "remote-app",
				"conditions":    []any{map[string]any{"type": "Programmed", "status": "False", "reason": "TargetNotFound"}},
			},
		}}
		targets, err := accessApplicationTargets(application, []string{"tenant/tunnel"}, "tenant/tunnel", "tenant", "", nil, nil, nil)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(targets).To(gomega.BeTrue())
		gomega.Expect(accessApplicationCleanupComplete(application.Object)).To(gomega.BeFalse())
		gomega.Expect(unstructured.SetNestedField(application.Object, "", "status", "applicationId")).To(gomega.Succeed())
		gomega.Expect(accessApplicationCleanupComplete(application.Object)).To(gomega.BeTrue())

		application.SetAnnotations(map[string]string{"tenant-controlled": "not-json"})
		targets, err = accessApplicationTargets(application, nil, "tenant/tunnel", "tenant", "", nil, nil, nil)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(targets).To(gomega.BeFalse())
		_, err = parsePrivateTunnelKeys([]byte("not-json"))
		gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("decode private tunnel ledger")))
	})

	ginkgo.It("creates the remote application, private AUD Secret, and policy ancestors without exposing the AUD", func() {
		fixture := newAccessFixture("create", false, false)
		testAccessCloudflare.PutTag("customer-existing")
		fixture.application.Spec.Application.Tags = []string{"customer-existing"}
		fixture.create()

		var application v1alpha1.AccessApplication
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
			g.Expect(application.Status.Destinations).To(gomega.ContainElement(v1alpha1.AccessApplicationDestinationStatus{Type: v1alpha1.AccessApplicationDestinationPublic, URI: fixture.hostname}))
			g.Expect(application.Status.Ancestors).To(gomega.HaveLen(1))
			g.Expect(application.Status.Ancestors[0].ControllerName).To(gomega.Equal(gatewayapi.ControllerName))
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		var gateway gatewayv1.Gateway
		gomega.Expect(testClient.Get(testContext, fixture.gatewayKey, &gateway)).To(gomega.Succeed())
		var secret corev1.Secret
		gomega.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)).To(gomega.Succeed())
		gomega.Expect(secret.Data[v1alpha1.AccessApplicationAUDSecretKey]).To(gomega.Equal([]byte("aud-" + application.Status.ApplicationID)))
		gomega.Expect(secret.Labels[v1alpha1.AccessApplicationAUDSecretLabel]).To(gomega.Equal(applicationAUDIdentityLabel(&application)))
		gomega.Expect(secret.Labels[v1alpha1.AccessApplicationGatewayAUDLabel]).To(gomega.Equal(gatewayAUDIdentityLabel(&gateway)))
		gomega.Expect(string(secret.Data[v1alpha1.AccessApplicationIDSecretKey])).To(gomega.Equal(application.Status.ApplicationID))
		gomega.Expect(string(secret.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey])).To(gomega.Equal(fixture.applicationKey.String()))
		gomega.Expect(string(secret.Data[v1alpha1.AccessApplicationUIDSecretKey])).To(gomega.Equal(string(application.UID)))
		gomega.Expect(string(secret.Data[v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey])).To(gomega.Equal(fixture.gatewayKey.String()))
		gomega.Expect(string(secret.Data[v1alpha1.AccessApplicationGatewayUIDSecretKey])).To(gomega.Equal(string(gateway.UID)))
		statusJSON, err := json.Marshal(application.Status)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(string(statusJSON)).NotTo(gomega.ContainSubstring("aud-"))
		parentInput := testAccessCloudflare.Input(application.Status.ApplicationID)
		gomega.Expect(parentInput.Tags).To(gomega.ContainElements("customer-existing", accessManagedTag))
		var ownerTags []string
		for _, tag := range parentInput.Tags {
			if validInternalDigestTag(tag, accessOwnerTagPrefix) {
				ownerTags = append(ownerTags, tag)
			}
			gomega.Expect(tag).NotTo(gomega.ContainSubstring("="))
		}
		gomega.Expect(ownerTags).NotTo(gomega.BeEmpty())
		calls := testAccessCloudflare.Calls()
		gomega.Expect(calls).NotTo(gomega.ContainElements("GetTag:customer-existing", "CreateTag:customer-existing"))
		gomega.Expect(indexOfAccessCall(calls, "CreateTag:"+accessManagedTag)).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "Create:"+fixture.remoteName())))
		for _, ownerTag := range ownerTags {
			gomega.Expect(indexOfAccessCall(calls, "CreateTag:"+ownerTag)).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "Create:"+fixture.remoteName())))
		}
		gomega.Expect(testAccessCloudflare.Calls()).To(gomega.ContainElement("Create:" + fixture.remoteName()))
	})

	ginkgo.It("reports OwnershipVerified for a managed application carrying the signed owner marker", func() {
		fixture := newAccessFixture("verified-signed-owner", false, false)
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
			g.Expect(application.Status.OwnershipVerified).To(gomega.BeTrue())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		var application v1alpha1.AccessApplication
		gomega.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
		ownerTags := tagsWithPrefix(testAccessCloudflare.Input(application.Status.ApplicationID).Tags, accessOwnerTagPrefix)
		gomega.Expect(ownerTags).To(gomega.HaveLen(1))
	})

	ginkgo.It("rejects a missing policy reference before any remote write", func() {
		fixture := newAccessFixture("missing-policy", false, false)
		fixture.application.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "missing"}}}
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(accepted.Message).To(gomega.ContainSubstring("AccessPolicy"))
			g.Expect(application.Status.ApplicationID).To(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElement("Create:" + fixture.remoteName()))

		// Resolution failed before any Cloudflare write, so losing the grant
		// must not strand deletion behind the grant-gated remote cleanup.
		fixture.setGrantedNamespace("revoked-" + fixture.namespace)
		var application v1alpha1.AccessApplication
		gomega.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
		gomega.Expect(testClient.Delete(testContext, &application)).To(gomega.Succeed())
		awaitRevocationLatchAndBlock(fixture, &application)
		gomega.Eventually(func() bool {
			return apierrors.IsNotFound(testClient.Get(testContext, fixture.applicationKey, &application))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
	})
	ginkgo.It("resolves a route-authorized private destination without publishing an AUD Secret", func() {
		fixture := newAccessFixture("private-route", false, false)
		fixture.application.Spec.TargetRefs = nil
		fixture.application.Spec.Destinations = []v1alpha1.AccessApplicationDestinationSpec{privateApplicationDestination(v1alpha1.AccessPrivateDestinationSpec{
			NetworkRouteRef: &corev1.LocalObjectReference{Name: "private-route"},
			CIDR:            "10.96.12.34/32",
			PortRange:       "5432",
			L4Protocol:      new(v1alpha1.AccessL4ProtocolTCP),
		})}
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var account v1alpha1.CloudflareAccount
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
			before := account.DeepCopy()
			selector := metav1.LabelSelector{MatchLabels: map[string]string{"private-route": "allowed"}}
			account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{NetworkRouteSelector: &selector}
			account.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
			account.Spec.Grants[0].Exposures = append(account.Spec.Grants[0].Exposures, v1alpha1.ExposurePrivate)
			g.Expect(testClient.Patch(testContext, &account, client.MergeFrom(before))).To(gomega.Succeed())
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		vnet := &v1alpha1.VirtualNetwork{
			ObjectMeta: metav1.ObjectMeta{Name: "private-vnet", Namespace: fixture.namespace},
			Spec: v1alpha1.VirtualNetworkSpec{
				AccountRef: corev1.LocalObjectReference{Name: fixture.account},
				Name:       "private-vnet",
			},
		}
		gomega.Expect(testClient.Create(testContext, vnet)).To(gomega.Succeed())
		route := &v1alpha1.NetworkRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "private-route", Namespace: fixture.namespace, Labels: map[string]string{"private-route": "allowed"}},
			Spec: v1alpha1.NetworkRouteSpec{
				AccountRef:        corev1.LocalObjectReference{Name: fixture.account},
				Network:           "10.96.0.0/16",
				TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: fixture.tunnelKey.Name},
				VirtualNetworkRef: &corev1.LocalObjectReference{Name: vnet.Name},
				AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame},
			},
		}
		gomega.Expect(testClient.Create(testContext, route)).To(gomega.Succeed())

		var application v1alpha1.AccessApplication
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
			g.Expect(application.Status.Destinations).To(gomega.HaveLen(1))
			g.Expect(application.Status.Destinations[0].Type).To(gomega.Equal(v1alpha1.AccessApplicationDestinationPrivate))
			g.Expect(application.Status.Destinations[0].CIDR).To(gomega.Equal("10.96.12.34/32"))
			g.Expect(application.Status.Destinations[0].PortRange).To(gomega.Equal("5432"))
			g.Expect(application.Status.Ancestors).To(gomega.HaveLen(1))
			g.Expect(application.Status.Ancestors[0].AncestorRef.Kind).NotTo(gomega.BeNil())
			g.Expect(string(*application.Status.Ancestors[0].AncestorRef.Kind)).To(gomega.Equal("NetworkRoute"))
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			origin := findCondition(application.Status.Conditions, v1alpha1.AccessApplicationConditionOriginJWTEnforced)
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(origin.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(origin.Reason).To(gomega.Equal("NotApplicable"))
		}).WithTimeout(30 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		var secret corev1.Secret
		err := testClient.Get(testContext, types.NamespacedName{
			Namespace: accessApplicationAUDNamespace,
			Name:      accessAUDSecretName(&application, fixture.gatewayKey),
		}, &secret)
		gomega.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue())
		var ledger corev1.Secret
		gomega.Expect(testClient.Get(testContext, types.NamespacedName{
			Namespace: accessApplicationAUDNamespace, Name: privateTunnelLedgerSecretName(application.UID),
		}, &ledger)).To(gomega.Succeed())
		keys, err := parsePrivateTunnelKeys(ledger.Data[accessApplicationPrivateTunnelsKey])
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(keys).To(gomega.Equal([]string{fixture.tunnelKey.String()}))
	})
	ginkgo.It("cleans up a Managed+Delete Access application when its private route is deleted", func() {
		fixture := newAccessFixture("private-route-delete", false, false)
		application, route := preparePrivateNetworkRouteAccess(fixture)
		parentID := application.Status.ApplicationID
		gomega.Expect(testClient.Delete(testContext, route)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.BeEmpty())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(programmed.Reason).To(gomega.Equal("TargetNotFound"))
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeFalse())
			var ledger corev1.Secret
			err := testClient.Get(testContext, types.NamespacedName{
				Namespace: accessApplicationAUDNamespace, Name: privateTunnelLedgerSecretName(application.UID),
			}, &ledger)
			g.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue())
		}).WithTimeout(25 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("revokes but orphans the remote Access application when its private route is deleted", func() {
		fixture := newAccessFixture("private-route-orphan", false, false)
		fixture.application.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
		application, route := preparePrivateNetworkRouteAccess(fixture)
		parentID := application.Status.ApplicationID
		gomega.Expect(testClient.Delete(testContext, route)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.Equal(parentID))
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(programmed.Reason).To(gomega.Equal("TargetNotFound"))
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
			var ledger corev1.Secret
			g.Expect(testClient.Get(testContext, types.NamespacedName{
				Namespace: accessApplicationAUDNamespace, Name: privateTunnelLedgerSecretName(application.UID),
			}, &ledger)).To(gomega.Succeed())
		}).WithTimeout(25 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("allows a reusable external bypass policy without changing route authorization", func() {
		fixture := newAccessFixture("external-bypass", false, false)
		fixture.application.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
			ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "external-bypass"},
		}}
		testAccessCloudflare.SetPolicy(flarecloudflare.AccessPolicy{ID: "external-bypass", Name: "foreign-bypass", Decision: "Bypass"})
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(testAccessCloudflare.Input(application.Status.ApplicationID).Policies).To(gomega.Equal(
				[]flarecloudflare.AccessApplicationPolicyAttachment{{ID: "external-bypass", Precedence: 1}},
			))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("recovers ambiguous parent and child creates by ownership tags without duplicates", func() {
		fixture := newAccessFixture("ambiguous-create", true, true)
		testAccessCloudflare.AmbiguousCreates(2)
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
			g.Expect(application.Status.BypassApplications).To(gomega.HaveLen(1))
			g.Expect(testAccessCloudflare.ApplicationCount()).To(gomega.Equal(2))
			childInput := testAccessCloudflare.Input(application.Status.BypassApplications[0].ApplicationID)
			bypassTags := tagsWithPrefix(childInput.Tags, accessBypassTagPrefix)
			g.Expect(bypassTags).To(gomega.HaveLen(1))
			g.Expect(validInternalDigestTag(bypassTags[0], accessBypassTagPrefix)).To(gomega.BeTrue())
			ownerTags := tagsWithPrefix(testAccessCloudflare.Input(application.Status.ApplicationID).Tags, accessOwnerTagPrefix)
			g.Expect(ownerTags).NotTo(gomega.BeEmpty())
			derived := make([]string, 0, len(ownerTags))
			for _, ownerTag := range ownerTags {
				derived = append(derived, accessBypassTag(ownerTag, childInput.Name))
			}
			g.Expect(derived).To(gomega.ContainElement(bypassTags[0]))
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("confirms a racing Access tag create before creating the application", func() {
		fixture := newAccessFixture("tag-race", false, false)
		testAccessCloudflare.TagCreateConflict(accessManagedTag, 1)
		fixture.create()

		var application v1alpha1.AccessApplication
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		calls := testAccessCloudflare.Calls()
		listIndex := indexOfAccessCall(calls, "ListTags")
		createTagIndex := indexOfAccessCall(calls, "CreateTag:"+accessManagedTag)
		confirmTagIndex := indexOfAccessCall(calls, "GetTag:"+accessManagedTag)
		createApplicationIndex := indexOfAccessCall(calls, "Create:"+fixture.remoteName())
		confirmationCalls := accessCallsWithPrefix(calls, "GetTag:")
		gomega.Expect(confirmationCalls).To(gomega.HaveEach(gomega.Equal("GetTag:" + accessManagedTag)))
		gomega.Expect(len(confirmationCalls)).To(gomega.BeNumerically(">=", 1))
		gomega.Expect(listIndex).To(gomega.BeNumerically("<", createTagIndex))
		gomega.Expect(createTagIndex).To(gomega.BeNumerically("<", confirmTagIndex))
		gomega.Expect(confirmTagIndex).To(gomega.BeNumerically("<", createApplicationIndex))
	})

	ginkgo.It("does not accept a tag create conflict until a follow-up get confirms the tag", func() {
		fixture := newAccessFixture("tag-conflict-unconfirmed", false, false)
		testAccessCloudflare.Fail("CreateTag:"+accessManagedTag, &cloudflaresdk.Error{StatusCode: http.StatusConflict})
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(accepted.Message).To(gomega.ContainSubstring("confirm Access tag"))
			g.Expect(application.Status.ApplicationID).To(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		calls := testAccessCloudflare.Calls()
		listIndex := indexOfAccessCall(calls, "ListTags")
		createTagIndex := indexOfAccessCall(calls, "CreateTag:"+accessManagedTag)
		confirmTagIndex := indexOfAccessCall(calls, "GetTag:"+accessManagedTag)
		confirmationCalls := accessCallsWithPrefix(calls, "GetTag:")
		gomega.Expect(confirmationCalls).To(gomega.HaveEach(gomega.Equal("GetTag:" + accessManagedTag)))
		gomega.Expect(len(confirmationCalls)).To(gomega.BeNumerically(">=", 1))
		gomega.Expect(listIndex).To(gomega.BeNumerically("<", createTagIndex))
		gomega.Expect(createTagIndex).To(gomega.BeNumerically("<", confirmTagIndex))
		gomega.Expect(accessCallsWithPrefix(calls, "Create:")).To(gomega.BeEmpty())
	})

	ginkgo.It("observes an external application without creating or updating it", func() {
		fixture := newAccessFixture("observe", false, false)
		fixture.application.Spec.ManagementPolicy = v1alpha1.ManagementPolicyObserveOnly
		fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "external-observed"}
		testAccessCloudflare.Put(flarecloudflare.AccessApplication{ID: "external-observed", AUD: "aud-external-observed", Name: "external-app", Domain: fixture.hostname, Type: flarecloudflare.AccessApplicationTypeSelfHosted})
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.Equal("external-observed"))
			var secret corev1.Secret
			g.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)).To(gomega.Succeed())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testAccessCloudflare.Calls()).To(gomega.ContainElement("Get:external-observed"))
		gomega.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElements("Create:"+fixture.remoteName(), "Update:external-observed"))
	})

	ginkgo.It("adopts the explicitly named remote application before managing it", func() {
		fixture := newAccessFixture("adopt", false, false)
		fixture.application.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "external-adopted"}
		fixture.application.Spec.Adoption = v1alpha1.AdoptionSpec{Mode: v1alpha1.AdoptionModeAdoptByID, Expect: v1alpha1.AdoptionExpect{
			Name: "existing-app", Domain: fixture.hostname,
		}}
		testAccessCloudflare.Put(flarecloudflare.AccessApplication{ID: "external-adopted", AUD: "aud-external-adopted", Name: "existing-app", Domain: fixture.hostname, Type: flarecloudflare.AccessApplicationTypeSelfHosted})
		fixture.create()

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.Equal("external-adopted"))
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
			input := testAccessCloudflare.Input("external-adopted")
			g.Expect(input.Name).To(gomega.Equal(fixture.remoteName()))
			g.Expect(input.Domain).To(gomega.Equal(fixture.hostname))
			var secret corev1.Secret
			g.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)).To(gomega.Succeed())
			g.Expect(secret.Data[v1alpha1.AccessApplicationAUDSecretKey]).To(gomega.Equal([]byte("aud-external-adopted")))
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		calls := testAccessCloudflare.Calls()
		getIndex := indexOfAccessCall(calls, "Get:external-adopted")
		tagCheckIndex := indexOfAccessCall(calls, "ListTags")
		updateIndex := indexOfAccessCall(calls, "Update:external-adopted")
		gomega.Expect(calls).To(gomega.ContainElement("Get:external-adopted"))
		gomega.Expect(accessCallsWithPrefix(calls, "Update:")).To(gomega.Equal([]string{"Update:external-adopted"}))
		gomega.Expect(getIndex).To(gomega.BeNumerically("<", tagCheckIndex))
		gomega.Expect(tagCheckIndex).To(gomega.BeNumerically("<", updateIndex))
		gomega.Expect(accessCallsWithPrefix(calls, "Create:")).To(gomega.BeEmpty())
		gomega.Expect(testAccessCloudflare.Has("external-adopted")).To(gomega.BeTrue())
		gomega.Expect(testAccessCloudflare.ApplicationCount()).To(gomega.Equal(1))
	})

	ginkgo.It("gives the older application collision precedence", func() {
		fixture := newAccessFixture("collision", false, false)
		fixture.create()
		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		newer := fixture.application.DeepCopy()
		newer.ResourceVersion = ""
		newer.UID = ""
		newer.Name = "access-newer"
		newer.Spec.Application.Name = fixture.remoteName() + "-newer"
		gomega.Expect(testClient.Create(testContext, newer)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(newer), &application)).To(gomega.Succeed())
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(accepted.Reason).To(gomega.Equal("Conflicted"))
			g.Expect(application.Status.ApplicationID).To(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElement("Create:" + newer.Spec.Application.Name))
	})
	ginkgo.It("fans the AUD handoff and data-plane status out to every target Gateway", func() {
		fixture := newAccessFixture("multi-target", false, false)
		fixture.create()
		secondGateway, secondTunnel := fixture.createAdditionalGateway("gateway-two", "tunnel-two", "multi-target-two.example.test")

		var application v1alpha1.AccessApplication
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		before := application.DeepCopy()
		section := gatewayv1.SectionName("public")
		application.Spec.TargetRefs = append(application.Spec.TargetRefs, gatewayv1.LocalPolicyTargetReferenceWithSectionName{
			Group: gatewayv1.Group("gateway.networking.k8s.io"), Kind: gatewayv1.Kind("Gateway"),
			Name: gatewayv1.ObjectName(secondGateway.Name), SectionName: &section,
		})
		gomega.Expect(testClient.Patch(testContext, &application, client.MergeFrom(before))).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.DataPlanes).To(gomega.HaveLen(2))
			for _, gateway := range []types.NamespacedName{fixture.gatewayKey, client.ObjectKeyFromObject(secondGateway)} {
				var secret corev1.Secret
				g.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, gateway)}, &secret)).To(gomega.Succeed())
				g.Expect(string(secret.Data[accessApplicationAUDReadyKey])).To(gomega.Equal("true"))
			}
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(secondTunnel.Name).To(gomega.Equal("tunnel-two"))
	})

	ginkgo.It("preserves LKG on #272 policyRef typo and revokes/latches a security grant deprivation until a fresh Blocked version, then recovers", func() {
		fixture := newAccessFixture("policy-revocation", false, false)
		fixture.create()
		var account v1alpha1.CloudflareAccount
		gomega.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			var tunnel v1alpha1.CloudflareTunnel
			g.Expect(testClient.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
			g.Expect(tunnel.Status.OwnershipVerified).To(gomega.BeTrue())
			g.Expect(tunnel.Status.AccountID).To(gomega.Equal(account.Spec.AccountID))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		parentID := application.Status.ApplicationID

		// #272: a post-convergence policyRef typo must preserve the active AUD Secret and LKG.
		before := application.DeepCopy()
		application.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: "missing-after-programming"}}}
		gomega.Expect(testClient.Patch(testContext, &application, client.MergeFrom(before))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(accepted.Reason).To(gomega.Equal("TargetNotFound"))
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).To(gomega.BeEmpty())
			var secret corev1.Secret
			g.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)).To(gomega.Succeed())
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		// Fixing the policyRef typo restores Accepted=True and Programmed=True once the Gateway acknowledges the new generation.
		before = application.DeepCopy()
		application.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}}
		gomega.Expect(testClient.Patch(testContext, &application, client.MergeFrom(before))).To(gomega.Succeed())
		programAccessFixture(fixture, &application, 2)

		// B2: narrowing the CloudflareAccount grant revokes and latches until Blocked is acknowledged.
		gomega.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
		beforeAccount := account.DeepCopy()
		account.Spec.Grants[0].Hostnames = []string{"other.example.test"}
		gomega.Expect(testClient.Patch(testContext, &account, client.MergeFrom(beforeAccount))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).NotTo(gomega.BeEmpty())
			g.Expect(application.Status.DataPlanes).To(gomega.HaveLen(1))
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
			var secret corev1.Secret
			err := testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)
			g.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		applyBlockedAfterLatch(fixture, &application)
		gomega.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
		beforeAccount = account.DeepCopy()
		account.Spec.Grants[0].Hostnames = []string{"*.example.test"}
		gomega.Expect(testClient.Patch(testContext, &account, client.MergeFrom(beforeAccount))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).To(gomega.BeEmpty())
			var secret corev1.Secret
			g.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)).To(gomega.Succeed())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("latches a missing AUD handoff and refuses to recreate it before Blocked is acknowledged", func() {
		fixture := newAccessFixture("missing-aud", false, false)
		fixture.create()
		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey),
		}}
		gomega.Expect(testClient.Delete(testContext, secret)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).NotTo(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Consistently(func() bool {
			return apierrors.IsNotFound(testClient.Get(testContext, client.ObjectKeyFromObject(secret), &corev1.Secret{}))
		}).WithTimeout(time.Second).WithPolling(100 * time.Millisecond).Should(gomega.BeTrue())
		applyBlockedAfterLatch(fixture, &application)
		gomega.Eventually(func() error {
			return testClient.Get(testContext, client.ObjectKeyFromObject(secret), &corev1.Secret{})
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})
	ginkgo.It("revokes and deletes managed remote applications when the target disappears", func() {
		fixture := newAccessFixture("target-teardown", true, true)
		fixture.create()
		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		parentID := application.Status.ApplicationID
		childID := application.Status.BypassApplications[0].ApplicationID
		gomega.Expect(testClient.Delete(testContext, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: fixture.gatewayKey.Name, Namespace: fixture.namespace}})).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).NotTo(gomega.BeEmpty())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		applyBlockedAfterLatch(fixture, &application)
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.BeEmpty())
			g.Expect(application.Status.BypassApplications).To(gomega.BeEmpty())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(programmed.Reason).To(gomega.Equal("TargetNotFound"))
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeFalse())
			g.Expect(testAccessCloudflare.Has(childID)).To(gomega.BeFalse())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("maps GatewayClass and GatewayClassConfig events to the target applications", func() {
		fixture := newAccessFixture("class-map", false, false)
		fixture.create()
		reconciler := &AccessApplicationReconciler{Client: testClient}
		expected := reconcile.Request{NamespacedName: fixture.applicationKey}

		gomega.Eventually(func(g gomega.Gomega) {
			var gatewayClass gatewayv1.GatewayClass
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.gatewayClass}, &gatewayClass)).To(gomega.Succeed())
			g.Expect(reconciler.mapGatewayClassToApplications(testContext, &gatewayClass)).To(gomega.ContainElement(expected))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			var config v1alpha1.GatewayClassConfig
			g.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.config}, &config)).To(gomega.Succeed())
			g.Expect(reconciler.mapGatewayClassConfigToApplications(testContext, &config)).To(gomega.ContainElement(expected))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("preserves LKG when GatewayClassConfig disappears and revokes without deleting remote app on grant deprivation", func() {
		fixture := newAccessFixture("config-loss", false, false)
		fixture.create()
		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		parentID := application.Status.ApplicationID

		// Missing GatewayClassConfig (InvalidParameters) is non-security and preserves active LKG.
		gomega.Expect(testClient.Delete(testContext, &v1alpha1.GatewayClassConfig{ObjectMeta: metav1.ObjectMeta{Name: fixture.config}})).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).To(gomega.BeEmpty())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(programmed.Reason).To(gomega.Equal("InvalidParameters"))
			var secret corev1.Secret
			g.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)).To(gomega.Succeed())
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		// Recreate GatewayClassConfig and verify Programmed recovers to True.
		gomega.Expect(testClient.Create(testContext, &v1alpha1.GatewayClassConfig{
			ObjectMeta: metav1.ObjectMeta{Name: fixture.config},
			Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: fixture.account}},
		})).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionTrue))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		// Security-boundary grant deprivation (B2) revokes AUD handoff and tokens without deleting the remote app.
		fixture.setGrantedNamespace("denied")
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).NotTo(gomega.BeEmpty())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(programmed.Reason).To(gomega.Equal("RefNotPermitted"))
			var secret corev1.Secret
			err := testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)
			g.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		applyBlockedAfterLatch(fixture, &application)
		// TokensRevoked is persisted only after every claim acknowledges a fresh
		// Blocked version, so it proves the reconciler consumed the handshake and
		// ran the post-ack delete-vs-block decision.
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			var latch accessRevocationLatch
			g.Expect(json.Unmarshal([]byte(application.Annotations[accessApplicationRevocationAnnotation]), &latch)).To(gomega.Succeed())
			g.Expect(latch.TokensRevoked).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Calls()).To(gomega.ContainElement("Revoke:" + parentID))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		// The acknowledged pass requeues after accessApplicationRequeue; spanning two
		// cycles observes that pass and the next one deciding to keep the parent.
		gomega.Consistently(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.Equal(parentID))
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElement("Delete:" + parentID))
		}).WithTimeout(2 * accessApplicationRequeue).WithPolling(200 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("deletes the AUD first, waits for Blocked, then deletes child applications before the parent", func() {
		fixture := newAccessFixture("carveout-delete", true, true)
		testAccessCloudflare.PutTag("customer-retained")
		fixture.application.Spec.Application.Tags = []string{"customer-retained"}
		fixture.create()

		var application v1alpha1.AccessApplication
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
			g.Expect(application.Status.DataPlanes).To(gomega.HaveLen(1))
			g.Expect(application.Status.BypassApplications).To(gomega.HaveLen(1))
			g.Expect(application.Status.BypassApplications[0].Hostname).To(gomega.Equal(fixture.hostname))
			g.Expect(application.Status.BypassApplications[0].Path).To(gomega.Equal("/v1"))
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		parentID := application.Status.ApplicationID
		childID := application.Status.BypassApplications[0].ApplicationID
		parentInput := testAccessCloudflare.Input(parentID)
		ownerTags := tagsWithPrefix(parentInput.Tags, accessOwnerTagPrefix)
		gomega.Expect(ownerTags).NotTo(gomega.BeEmpty())
		for _, ownerTag := range ownerTags {
			gomega.Expect(validInternalDigestTag(ownerTag, accessOwnerTagPrefix)).To(gomega.BeTrue())
		}
		childInput := testAccessCloudflare.Input(childID)
		bypassTags := tagsWithPrefix(childInput.Tags, accessBypassTagPrefix)
		gomega.Expect(bypassTags).To(gomega.HaveLen(1))
		bypassTag := bypassTags[0]
		gomega.Expect(validInternalDigestTag(bypassTag, accessBypassTagPrefix)).To(gomega.BeTrue())
		derived := make([]string, 0, len(ownerTags))
		for _, ownerTag := range ownerTags {
			derived = append(derived, accessBypassTag(ownerTag, childInput.Name))
		}
		gomega.Expect(derived).To(gomega.ContainElement(bypassTag))
		gomega.Expect(childInput.Tags).To(gomega.ContainElements(accessManagedTag, bypassTag))
		gomega.Expect(tagsWithPrefix(childInput.Tags, accessOwnerTagPrefix)).NotTo(gomega.BeEmpty())
		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(testClient.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(applyAccessTunnelHandshake(&tunnel, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname: fixture.hostname, ProtectionDomain: application.Status.DataPlanes[0].ProtectionDomain,
			AccessApplication: fixture.namespace + "/access", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			AccessApplicationGeneration: application.Generation,
		}, 1)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionTrue))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testClient.Delete(testContext, &application)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			var secret corev1.Secret
			return apierrors.IsNotFound(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		gomega.Consistently(func() bool { return testAccessCloudflare.Has(parentID) }).WithTimeout(750 * time.Millisecond).WithPolling(100 * time.Millisecond).Should(gomega.BeTrue())

		gomega.Expect(testClient.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(applyAccessTunnelHandshake(&tunnel, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname: fixture.hostname, ProtectionDomain: application.Status.DataPlanes[0].ProtectionDomain,
			AccessApplication: fixture.namespace + "/access", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 2,
		}, 2)).To(gomega.Succeed())

		gomega.Eventually(func() bool {
			var current v1alpha1.AccessApplication
			return apierrors.IsNotFound(testClient.Get(testContext, fixture.applicationKey, &current))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		calls := testAccessCloudflare.Calls()
		gomega.Expect(indexOfAccessCall(calls, "Delete:"+childID)).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "Delete:"+parentID)))
		gomega.Expect(indexOfAccessCall(calls, "Delete:"+parentID)).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "DeleteTag:"+bypassTag)))
		for _, ownerTag := range ownerTags {
			gomega.Expect(indexOfAccessCall(calls, "Delete:"+parentID)).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "DeleteTag:"+ownerTag)))
		}
		gomega.Expect(testAccessCloudflare.Tags()).To(gomega.ConsistOf(accessManagedTag, "customer-retained"))
	})

	ginkgo.It("keeps the finalizer and never deletes the parent when child deletion fails", func() {
		fixture := newAccessFixture("delete-fault", true, true)
		fixture.create()

		var application v1alpha1.AccessApplication
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.DataPlanes).To(gomega.HaveLen(1))
			g.Expect(application.Status.BypassApplications).To(gomega.HaveLen(1))
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		parentID := application.Status.ApplicationID
		childID := application.Status.BypassApplications[0].ApplicationID
		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(testClient.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(applyAccessTunnelHandshake(&tunnel, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname: fixture.hostname, ProtectionDomain: application.Status.DataPlanes[0].ProtectionDomain,
			AccessApplication: fixture.namespace + "/access", Guard: v1alpha1.HostnameGuardForwarding, AppliedVersion: 1,
			AccessApplicationGeneration: application.Generation,
		}, 1)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionTrue))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		testAccessCloudflare.Fail("Delete:"+childID, errors.New("injected child delete failure"))
		gomega.Expect(testClient.Delete(testContext, &application)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			var secret corev1.Secret
			return apierrors.IsNotFound(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		gomega.Expect(testClient.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(applyAccessTunnelHandshake(&tunnel, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname: fixture.hostname, ProtectionDomain: application.Status.DataPlanes[0].ProtectionDomain,
			AccessApplication: fixture.namespace + "/access", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 2,
		}, 2)).To(gomega.Succeed())

		gomega.Consistently(func(g gomega.Gomega) {
			var current v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &current)).To(gomega.Succeed())
			g.Expect(current.Finalizers).To(gomega.ContainElement(v1alpha1.AccessApplicationFinalizer))
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElement("Delete:" + parentID))
		}).WithTimeout(time.Second).WithPolling(100 * time.Millisecond).Should(gomega.Succeed())

		testAccessCloudflare.ClearFailure("Delete:" + childID)
		gomega.Eventually(func() bool {
			var current v1alpha1.AccessApplication
			return apierrors.IsNotFound(testClient.Get(testContext, fixture.applicationKey, &current))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
	})

	ginkgo.It("finalizes an application whose namespace the account never granted", func() {
		fixture := newAccessFixture("ungranted", false, false)
		fixture.create()
		deniedNamespace := fixture.namespace + "-denied"
		gomega.Expect(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: deniedNamespace}})).To(gomega.Succeed())
		ginkgo.DeferCleanup(forceDeleteAccessNamespace, deniedNamespace)
		denied := fixture.application.DeepCopy()
		denied.ObjectMeta = metav1.ObjectMeta{Name: "access", Namespace: deniedNamespace}
		denied.Spec.Application.Name = deniedNamespace + "/access"
		gomega.Expect(testClient.Create(testContext, denied)).To(gomega.Succeed())
		deniedKey := client.ObjectKeyFromObject(denied)

		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, deniedKey, &application)).To(gomega.Succeed())
			g.Expect(application.Finalizers).To(gomega.ContainElement(v1alpha1.AccessApplicationFinalizer))
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionFalse))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testClient.Delete(testContext, denied)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			var application v1alpha1.AccessApplication
			return apierrors.IsNotFound(testClient.Get(testContext, deniedKey, &application))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		gomega.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElement("Create:" + denied.Spec.Application.Name))
	})

	ginkgo.It("keeps grant-gated recovery for a failed create after the grant is revoked", func() {
		fixture := newAccessFixture("attempt-revoked", false, false)
		testAccessCloudflare.Fail("Create:"+fixture.remoteName(), errors.New("injected create failure"))
		fixture.create()
		// ensureAccessTags runs before the create, so the failed attempt leaves
		// owner tags behind that only grant-gated deletion recovery removes.
		var ownerTags []string
		gomega.Eventually(func(g gomega.Gomega) {
			var application v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.BeEmpty())
			g.Expect(testAccessCloudflare.Calls()).To(gomega.ContainElement("Create:" + fixture.remoteName()))
			ownerTags = slices.DeleteFunc(testAccessCloudflare.Tags(), func(tag string) bool { return tag == accessManagedTag })
			g.Expect(ownerTags).NotTo(gomega.BeEmpty())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		fixture.setGrantedNamespace("revoked-" + fixture.namespace)
		var application v1alpha1.AccessApplication
		gomega.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
		gomega.Expect(testClient.Delete(testContext, &application)).To(gomega.Succeed())
		awaitRevocationLatchAndBlock(fixture, &application)
		gomega.Eventually(func(g gomega.Gomega) {
			var current v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &current)).To(gomega.Succeed())
			blocked := findCondition(current.Status.Conditions, accessApplicationConditionCleanupBlocked)
			g.Expect(blocked).NotTo(gomega.BeNil())
			g.Expect(blocked.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(blocked.Message).To(gomega.ContainSubstring("RefNotPermitted"))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Consistently(func(g gomega.Gomega) {
			var current v1alpha1.AccessApplication
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &current)).To(gomega.Succeed())
			g.Expect(testAccessCloudflare.Tags()).To(gomega.ContainElements(ownerTags))
		}).WithTimeout(time.Second).WithPolling(100 * time.Millisecond).Should(gomega.Succeed())

		fixture.setGrantedNamespace(fixture.namespace)
		gomega.Eventually(func() bool {
			var current v1alpha1.AccessApplication
			return apierrors.IsNotFound(testClient.Get(testContext, fixture.applicationKey, &current))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		gomega.Expect(testAccessCloudflare.Tags()).NotTo(gomega.ContainElement(gomega.BeElementOf(ownerTags)))
	})

	ginkgo.It("maps AUD handoff Secrets and Namespaces back to their applications", func() {
		fixture := newAccessFixture("watch-map", false, false)
		fixture.create()
		var application v1alpha1.AccessApplication
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		reconciler := &AccessApplicationReconciler{Client: testClient}
		expected := reconcile.Request{NamespacedName: fixture.applicationKey}
		var handoff corev1.Secret
		handoffKey := types.NamespacedName{
			Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey),
		}
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, handoffKey, &handoff)).To(gomega.Succeed())
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		gomega.Expect(reconciler.mapHandoffSecretToApplications(testContext, &handoff)).To(gomega.Equal([]reconcile.Request{expected}))

		foreign := handoff.DeepCopy()
		foreign.Name = "aud-foreign"
		foreign.Data[v1alpha1.AccessApplicationNamespacedNameSecretKey] = []byte("other/foreign")
		gomega.Expect(reconciler.mapHandoffSecretToApplications(testContext, foreign)).To(gomega.BeEmpty())
		gomega.Expect(reconciler.mapHandoffSecretToApplications(testContext, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: accessApplicationAUDNamespace, Name: "unrelated",
		}})).To(gomega.BeEmpty())

		gomega.Expect(reconciler.mapNamespaceToApplications(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fixture.namespace}})).To(gomega.Equal([]reconcile.Request{expected}))
		gomega.Expect(reconciler.mapNamespaceToApplications(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}})).To(gomega.BeEmpty())
	})

	ginkgo.It("garbage-collects a leaked AUD handoff whose application no longer exists", func() {
		fixture := newAccessFixture("orphan-aud", false, false)
		fixture.create()
		liveKey := waitForAUDHandoff(fixture)
		leaked := createLeakedAUDSecret(fixture, types.NamespacedName{Namespace: fixture.namespace, Name: "gone"}, "gone-uid")

		gomega.Eventually(func() error {
			return testClient.Get(testContext, leaked, &corev1.Secret{})
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Satisfy(apierrors.IsNotFound))
		gomega.Expect(testClient.Get(testContext, liveKey, &corev1.Secret{})).To(gomega.Succeed())
	})

	ginkgo.It("garbage-collects a leaked AUD handoff left by a previous incarnation of a live application", func() {
		fixture := newAccessFixture("orphan-aud-recreate", false, false)
		fixture.create()
		liveKey := waitForAUDHandoff(fixture)
		leaked := createLeakedAUDSecret(fixture, fixture.applicationKey, "previous-uid")

		gomega.Eventually(func() error {
			return testClient.Get(testContext, leaked, &corev1.Secret{})
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Satisfy(apierrors.IsNotFound))
		gomega.Consistently(func() error {
			return testClient.Get(testContext, liveKey, &corev1.Secret{})
		}).WithTimeout(2 * time.Second).WithPolling(200 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("revokes and retains the remote application when its AccessPolicy is deleted", func() {
		fixture := newAccessFixture("policy-loss", false, false)
		fixture.create()
		var account v1alpha1.CloudflareAccount
		gomega.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
		beforeAccount := account.DeepCopy()
		account.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
		gomega.Expect(testClient.Patch(testContext, &account, client.MergeFrom(beforeAccount))).To(gomega.Succeed())
		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		parentID := application.Status.ApplicationID

		policy := &v1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "managed-allow", Namespace: fixture.namespace},
			Spec: v1alpha1.AccessPolicySpec{
				AccountRef: corev1.LocalObjectReference{Name: fixture.account},
				Name:       "managed-allow", Decision: v1alpha1.AccessPolicyDecisionAllow,
				Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
			},
		}
		gomega.Expect(testClient.Create(testContext, policy)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, client.ObjectKeyFromObject(policy), policy)).To(gomega.Succeed())
			g.Expect(policy.Status.PolicyID).NotTo(gomega.BeEmpty())
			accepted := findCondition(policy.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		before := application.DeepCopy()
		application.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{PolicyRef: &v1alpha1.NamespacedLocalObjectReference{Name: policy.Name}}}
		gomega.Expect(testClient.Patch(testContext, &application, client.MergeFrom(before))).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testAccessCloudflare.Input(parentID).Policies).To(gomega.Equal(
				[]flarecloudflare.AccessApplicationPolicyAttachment{{ID: policy.Status.PolicyID, Precedence: 1}},
			))
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ObservedGeneration).To(gomega.Equal(application.Generation))
			accepted := findCondition(application.Status.Conditions, accessApplicationConditionAccepted)
			g.Expect(accepted).NotTo(gomega.BeNil())
			g.Expect(accepted.Status).To(gomega.Equal(metav1.ConditionTrue))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		gomega.Expect(testClient.Delete(testContext, policy)).To(gomega.Succeed())
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).NotTo(gomega.BeEmpty())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionFalse))
			g.Expect(programmed.Message).To(gomega.ContainSubstring("AccessPolicy"))
			var secret corev1.Secret
			err := testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret)
			g.Expect(apierrors.IsNotFound(err)).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())

		applyBlockedAfterLatch(fixture, &application)
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			var latch accessRevocationLatch
			g.Expect(json.Unmarshal([]byte(application.Annotations[accessApplicationRevocationAnnotation]), &latch)).To(gomega.Succeed())
			g.Expect(latch.TokensRevoked).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Calls()).To(gomega.ContainElement("Revoke:" + parentID))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		// Policy loss is not target loss: the acknowledged pass must keep the
		// remote application instead of deleting it.
		gomega.Consistently(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.ApplicationID).To(gomega.Equal(parentID))
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Calls()).NotTo(gomega.ContainElement("Delete:" + parentID))
		}).WithTimeout(2 * accessApplicationRequeue).WithPolling(200 * time.Millisecond).Should(gomega.Succeed())
	})

	ginkgo.It("prunes the bypass child when its HTTPRoute carve-out rule is removed", func() {
		fixture := newAccessFixture("carveout-prune", true, true)
		fixture.create()
		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		parentID := application.Status.ApplicationID
		childID := application.Status.BypassApplications[0].ApplicationID
		bypassTags := tagsWithPrefix(testAccessCloudflare.Input(childID).Tags, accessBypassTagPrefix)
		gomega.Expect(bypassTags).To(gomega.HaveLen(1))
		bypassTag := bypassTags[0]

		var route gatewayv1.HTTPRoute
		gomega.Expect(testClient.Get(testContext, types.NamespacedName{Namespace: fixture.namespace, Name: "routes"}, &route)).To(gomega.Succeed())
		base := client.MergeFrom(route.DeepCopy())
		route.Spec.Rules = route.Spec.Rules[:1]
		gomega.Expect(testClient.Patch(testContext, &route, base)).To(gomega.Succeed())

		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
			g.Expect(application.Status.BypassApplications).To(gomega.BeEmpty())
			programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
			g.Expect(programmed).NotTo(gomega.BeNil())
			g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionTrue))
			g.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
			g.Expect(testAccessCloudflare.Has(childID)).To(gomega.BeFalse())
		}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
		calls := testAccessCloudflare.Calls()
		gomega.Expect(indexOfAccessCall(calls, "Delete:"+childID)).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "DeleteTag:"+bypassTag)))
		gomega.Expect(testAccessCloudflare.Tags()).To(gomega.ContainElement(accessManagedTag))
	})

	ginkgo.It("orphans a declared bypass child instead of deleting it when pruned", func() {
		remote := newFakeAccessApplicationCloudflare()
		ownerTag := accessDigestTag(accessOwnerTagPrefix, "owner")
		parentName := "tenant/parent"
		orphanName := bypassChildApplicationName(parentName, "api.example.test", "/orphan")
		deleteName := bypassChildApplicationName(parentName, "api.example.test", "/delete")
		orphanTag := accessBypassTag(ownerTag, orphanName)
		deleteTag := accessBypassTag(ownerTag, deleteName)
		for _, tagName := range []string{accessManagedTag, ownerTag, orphanTag, deleteTag} {
			remote.PutTag(tagName)
		}
		remote.Put(flarecloudflare.AccessApplication{ID: "orphan-child", Name: orphanName, Tags: []string{accessManagedTag, ownerTag, orphanTag}})
		remote.Put(flarecloudflare.AccessApplication{ID: "delete-child", Name: deleteName, Tags: []string{accessManagedTag, ownerTag, deleteTag}})

		application := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "parent", Namespace: "tenant"},
			Spec: v1alpha1.AccessApplicationSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"}, Type: v1alpha1.AccessApplicationTypeSelfHosted,
				SelfHosted:  &v1alpha1.AccessSelfHostedApplicationSpec{},
				Application: v1alpha1.AccessApplicationSettings{Name: parentName},
			},
			Status: v1alpha1.AccessApplicationStatus{
				ApplicationID: "parent-id",
				BypassApplications: []v1alpha1.AccessBypassApplicationStatus{
					{Hostname: "api.example.test", Path: "/orphan", ApplicationID: "orphan-child", Name: orphanName, DeletionPolicy: v1alpha1.DeletionPolicyOrphan},
					{Hostname: "api.example.test", Path: "/delete", ApplicationID: "delete-child", Name: deleteName, DeletionPolicy: v1alpha1.DeletionPolicyDelete},
				},
			},
		}
		children, _, err := (&AccessApplicationReconciler{}).reconcileBypassApplications(
			testContext, remote, flarecloudflare.AccessScope{}, application, nil, ownerTag, "cluster-id",
		)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
		gomega.Expect(children).To(gomega.BeEmpty())
		gomega.Expect(remote.Has("orphan-child")).To(gomega.BeTrue())
		gomega.Expect(remote.Has("delete-child")).To(gomega.BeFalse())
		gomega.Expect(remote.Input("orphan-child").Tags).To(gomega.BeEmpty())
		calls := remote.Calls()
		gomega.Expect(calls).NotTo(gomega.ContainElement("Delete:orphan-child"))
		gomega.Expect(indexOfAccessCall(calls, "Update:orphan-child")).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "DeleteTag:"+orphanTag)))
		gomega.Expect(indexOfAccessCall(calls, "Delete:delete-child")).To(gomega.BeNumerically("<", indexOfAccessCall(calls, "DeleteTag:"+deleteTag)))
	})

	ginkgo.It("revokes tokens and orphans every remote application on deletion under DeletionPolicy Orphan", func() {
		fixture := newAccessFixture("carveout-orphan", true, true)
		fixture.application.Spec.DeletionPolicy = v1alpha1.DeletionPolicyOrphan
		fixture.create()
		var application v1alpha1.AccessApplication
		programAccessFixture(fixture, &application, 1)
		parentID := application.Status.ApplicationID
		childID := application.Status.BypassApplications[0].ApplicationID

		gomega.Expect(testClient.Delete(testContext, &application)).To(gomega.Succeed())
		gomega.Eventually(func() bool {
			var secret corev1.Secret
			return apierrors.IsNotFound(testClient.Get(testContext, types.NamespacedName{Namespace: accessApplicationAUDNamespace, Name: accessAUDSecretName(&application, fixture.gatewayKey)}, &secret))
		}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())

		var tunnel v1alpha1.CloudflareTunnel
		gomega.Expect(testClient.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
		gomega.Expect(applyAccessTunnelHandshake(&tunnel, v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname: fixture.hostname, ProtectionDomain: application.Status.DataPlanes[0].ProtectionDomain,
			AccessApplication: fixture.namespace + "/access", Guard: v1alpha1.HostnameGuardBlocked, AppliedVersion: 2,
		}, 2)).To(gomega.Succeed())

		gomega.Eventually(func() bool {
			var current v1alpha1.AccessApplication
			return apierrors.IsNotFound(testClient.Get(testContext, fixture.applicationKey, &current))
		}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.BeTrue())
		calls := testAccessCloudflare.Calls()
		gomega.Expect(calls).To(gomega.ContainElements("Revoke:"+parentID, "Revoke:"+childID))
		gomega.Expect(accessCallsWithPrefix(calls, "Delete:")).To(gomega.BeEmpty())
		gomega.Expect(accessCallsWithPrefix(calls, "DeleteTag:")).To(gomega.BeEmpty())
		gomega.Expect(testAccessCloudflare.Has(parentID)).To(gomega.BeTrue())
		gomega.Expect(testAccessCloudflare.Has(childID)).To(gomega.BeTrue())
	})
})

type accessFixture struct {
	namespace      string
	account        string
	credential     types.NamespacedName
	gatewayClass   string
	config         string
	gatewayKey     types.NamespacedName
	tunnelKey      types.NamespacedName
	applicationKey types.NamespacedName
	hostname       string
	unprotected    bool
	carveout       bool
	application    *v1alpha1.AccessApplication
}

func newAccessFixture(prefix string, unprotected, carveout bool) *accessFixture {
	id := accessFixtureCounter.Add(1)
	namespace := fmt.Sprintf("access-%s-%d", prefix, id)
	hostname := fmt.Sprintf("%s-%d.example.test", prefix, id)
	fixture := &accessFixture{
		namespace: namespace, account: fmt.Sprintf("access-account-%d", id),
		credential:   types.NamespacedName{Namespace: namespace, Name: "cloudflare-token"},
		gatewayClass: fmt.Sprintf("access-class-%d", id), config: fmt.Sprintf("access-config-%d", id),
		gatewayKey:     types.NamespacedName{Namespace: namespace, Name: "gateway"},
		tunnelKey:      types.NamespacedName{Namespace: namespace, Name: "tunnel"},
		applicationKey: types.NamespacedName{Namespace: namespace, Name: "access"},
		hostname:       hostname, unprotected: unprotected, carveout: carveout,
	}
	targetKind := gatewayv1.Kind("Gateway")
	targetName := gatewayv1.ObjectName(fixture.gatewayKey.Name)
	section := gatewayv1.SectionName("public")
	if carveout {
		targetKind = gatewayv1.Kind("HTTPRoute")
		targetName = "routes"
		section = "dashboard"
	}
	fixture.application = &v1alpha1.AccessApplication{
		ObjectMeta: metav1.ObjectMeta{Name: fixture.applicationKey.Name, Namespace: fixture.applicationKey.Namespace},
		Spec: v1alpha1.AccessApplicationSpec{
			AccountRef:       corev1.LocalObjectReference{Name: fixture.account},
			Type:             v1alpha1.AccessApplicationTypeSelfHosted,
			SelfHosted:       &v1alpha1.AccessSelfHostedApplicationSpec{},
			TargetRefs:       []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{Group: gatewayv1.Group("gateway.networking.k8s.io"), Kind: targetKind, Name: targetName, SectionName: &section}},
			Application:      v1alpha1.AccessApplicationSettings{Name: fixture.remoteName(), SessionDuration: "1h"},
			Policies:         []v1alpha1.AccessApplicationPolicyReference{{ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "policy-allow"}}},
			OriginJWT:        v1alpha1.AccessOriginJWTSpec{Mode: v1alpha1.AccessOriginJWTModeRequired},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
			DeletionPolicy:   v1alpha1.DeletionPolicyDelete,
		},
	}
	return fixture
}

func (f *accessFixture) remoteName() string { return f.namespace + "/access" }

func (f *accessFixture) create() {
	gomega.Expect(testClient.Create(testContext, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: f.namespace, Labels: map[string]string{"flareway.bhyoo.com/tenant": f.namespace},
	}})).To(gomega.Succeed())
	ginkgo.DeferCleanup(forceDeleteAccessNamespace, f.namespace)
	gomega.Expect(testClient.Create(testContext, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: f.credential.Name, Namespace: f.credential.Namespace}, Data: map[string][]byte{"token": []byte("api-token")}})).To(gomega.Succeed())

	testAccountCloudflare.mu.Lock()
	testAccountCloudflare.verifyErr = nil
	testAccountCloudflare.verification = flarecloudflare.TokenVerification{ID: "test-token", Status: "active"}
	testAccountCloudflare.zones = []flarecloudflare.Zone{{ID: "zone-example", Name: "example.test"}}
	testAccountCloudflare.organization = flarecloudflare.Organization{AuthDomain: "team.cloudflareaccess.com", Name: "team"}
	testAccountCloudflare.mu.Unlock()
	grant := v1alpha1.CloudflareAccountGrant{
		NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"flareway.bhyoo.com/tenant": f.namespace}},
		Hostnames:         []string{"*.example.test"}, Zones: []string{"example.test"}, Exposures: []v1alpha1.Exposure{v1alpha1.ExposurePublic},
		AccessPolicyRefs: v1alpha1.GrantPermissionAllowed,
		PlatformObjects:  v1alpha1.GrantPermissionAllowed,
	}
	if f.unprotected {
		grant.UnprotectedHostnames = []string{f.hostname}
	}
	account := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: f.account},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID:   fmt.Sprintf("%032x", accessFixtureCounter.Load()),
			Credentials: v1alpha1.CloudflareAccountCredentials{APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Name: f.credential.Name, Namespace: f.credential.Namespace, Key: "token"}},
			Grants:      []v1alpha1.CloudflareAccountGrant{grant},
		},
	}
	gomega.Expect(testClient.Create(testContext, account)).To(gomega.Succeed())
	ginkgo.DeferCleanup(forceDeleteAccount, account.Name)
	waitForCloudflareAccountReady(testContext, f.account)

	config := &v1alpha1.GatewayClassConfig{ObjectMeta: metav1.ObjectMeta{Name: f.config}, Spec: v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: f.account}}}
	gomega.Expect(testClient.Create(testContext, config)).To(gomega.Succeed())
	ginkgo.DeferCleanup(func() { _ = testClient.Delete(context.Background(), config) })
	group := gatewayv1.Group(v1alpha1.Group)
	kind := gatewayv1.Kind("GatewayClassConfig")
	gatewayClass := &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: f.gatewayClass}, Spec: gatewayv1.GatewayClassSpec{
		ControllerName: gatewayapi.ControllerName,
		ParametersRef:  &gatewayv1.ParametersReference{Group: group, Kind: kind, Name: f.config},
	}}
	gomega.Expect(testClient.Create(testContext, gatewayClass)).To(gomega.Succeed())
	ginkgo.DeferCleanup(func() { _ = testClient.Delete(context.Background(), gatewayClass) })

	hostname := gatewayv1.Hostname(f.hostname)
	gateway := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: f.gatewayKey.Name, Namespace: f.gatewayKey.Namespace}, Spec: gatewayv1.GatewaySpec{
		GatewayClassName: gatewayv1.ObjectName(f.gatewayClass),
		Listeners:        []gatewayv1.Listener{{Name: "public", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &hostname}},
		Infrastructure:   &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{Group: group, Kind: "CloudflareTunnel", Name: f.tunnelKey.Name}},
	}}
	gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())
	tunnel := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: f.tunnelKey.Name, Namespace: f.tunnelKey.Namespace}, Spec: v1alpha1.CloudflareTunnelSpec{
		AccountRef: corev1.LocalObjectReference{Name: f.account}, Tunnel: v1alpha1.CloudflareTunnelRemoteSpec{Name: "remote-" + f.namespace},
		ManagementPolicy: v1alpha1.ManagementPolicyManaged, DeletionPolicy: v1alpha1.DeletionPolicyDelete, DNS: v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
	}}
	gomega.Expect(testClient.Create(testContext, tunnel)).To(gomega.Succeed())

	if f.carveout {
		gomega.Expect(testClient.Create(testContext, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "backend", Namespace: f.namespace}, Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}, Selector: map[string]string{"app": "backend"},
		}})).To(gomega.Succeed())
		pathRoot := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/")}
		pathV1 := gatewayv1.HTTPPathMatch{Type: new(gatewayv1.PathMatchPathPrefix), Value: new("/v1")}
		port := gatewayv1.PortNumber(8080)
		parentSection := gatewayv1.SectionName("public")
		backend := gatewayv1.HTTPBackendRef{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend", Port: &port}}}
		route := &gatewayv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Name: "routes", Namespace: f.namespace}, Spec: gatewayv1.HTTPRouteSpec{CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: gatewayv1.ObjectName(f.gatewayKey.Name), SectionName: &parentSection}}}, Rules: []gatewayv1.HTTPRouteRule{
			{Name: new(gatewayv1.SectionName("dashboard")), Matches: []gatewayv1.HTTPRouteMatch{{Path: &pathRoot}}, BackendRefs: []gatewayv1.HTTPBackendRef{backend}},
			{Name: new(gatewayv1.SectionName("public")), Matches: []gatewayv1.HTTPRouteMatch{{Path: &pathV1}}, BackendRefs: []gatewayv1.HTTPBackendRef{backend}},
		}}}
		gomega.Expect(testClient.Create(testContext, route)).To(gomega.Succeed())
	}
	gomega.Expect(testClient.Create(testContext, f.application)).To(gomega.Succeed())
}

// setGrantedNamespace points the fixture account's only grant at the
// namespace carrying the given tenant label value, revoking or restoring the
// grant for the fixture namespace.
func (f *accessFixture) setGrantedNamespace(tenant string) {
	gomega.Eventually(func(g gomega.Gomega) {
		var account v1alpha1.CloudflareAccount
		g.Expect(testClient.Get(testContext, types.NamespacedName{Name: f.account}, &account)).To(gomega.Succeed())
		before := account.DeepCopy()
		account.Spec.Grants[0].NamespaceSelector = metav1.LabelSelector{MatchLabels: map[string]string{"flareway.bhyoo.com/tenant": tenant}}
		g.Expect(testClient.Patch(testContext, &account, client.MergeFrom(before))).To(gomega.Succeed())
	}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
}

func (f *accessFixture) createAdditionalGateway(gatewayName, tunnelName, hostnameValue string) (*gatewayv1.Gateway, *v1alpha1.CloudflareTunnel) {
	group := gatewayv1.Group(v1alpha1.Group)
	hostname := gatewayv1.Hostname(hostnameValue)
	gateway := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: gatewayName, Namespace: f.namespace}, Spec: gatewayv1.GatewaySpec{
		GatewayClassName: gatewayv1.ObjectName(f.gatewayClass),

		Listeners: []gatewayv1.Listener{{Name: "public", Protocol: gatewayv1.HTTPProtocolType, Port: 80, Hostname: &hostname}},
		Infrastructure: &gatewayv1.GatewayInfrastructure{ParametersRef: &gatewayv1.LocalParametersReference{
			Group: group, Kind: "CloudflareTunnel", Name: tunnelName,
		}},
	}}
	tunnel := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: tunnelName, Namespace: f.namespace}, Spec: v1alpha1.CloudflareTunnelSpec{
		AccountRef:       corev1.LocalObjectReference{Name: f.account},
		Tunnel:           v1alpha1.CloudflareTunnelRemoteSpec{Name: "remote-" + f.namespace + "-" + tunnelName},
		ManagementPolicy: v1alpha1.ManagementPolicyManaged, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
		DNS: v1alpha1.CloudflareTunnelDNSConfig{Mode: v1alpha1.DNSModeExternal},
	}}
	gomega.Expect(testClient.Create(testContext, gateway)).To(gomega.Succeed())
	gomega.Expect(testClient.Create(testContext, tunnel)).To(gomega.Succeed())
	return gateway, tunnel
}
func privateApplicationDestination(spec v1alpha1.AccessPrivateDestinationSpec) v1alpha1.AccessApplicationDestinationSpec {
	return v1alpha1.AccessApplicationDestinationSpec{
		Type: v1alpha1.AccessApplicationDestinationPrivate, Private: &spec,
	}
}

func preparePrivateNetworkRouteAccess(fixture *accessFixture) (*v1alpha1.AccessApplication, *v1alpha1.NetworkRoute) {
	fixture.application.Spec.TargetRefs = nil
	fixture.application.Spec.Destinations = []v1alpha1.AccessApplicationDestinationSpec{privateApplicationDestination(v1alpha1.AccessPrivateDestinationSpec{
		NetworkRouteRef: &corev1.LocalObjectReference{Name: "private-route"},
		CIDR:            "10.96.12.34/32", PortRange: "5432", L4Protocol: new(v1alpha1.AccessL4ProtocolTCP),
	})}
	fixture.create()
	gomega.Eventually(func(g gomega.Gomega) {
		var account v1alpha1.CloudflareAccount
		g.Expect(testClient.Get(testContext, types.NamespacedName{Name: fixture.account}, &account)).To(gomega.Succeed())
		before := account.DeepCopy()
		selector := metav1.LabelSelector{MatchLabels: map[string]string{"private-route": "allowed"}}
		account.Spec.Grants[0].PrivateRoutes = &v1alpha1.CloudflarePrivateRouteGrant{NetworkRouteSelector: &selector}
		account.Spec.Grants[0].PlatformObjects = v1alpha1.GrantPermissionAllowed
		account.Spec.Grants[0].Exposures = append(account.Spec.Grants[0].Exposures, v1alpha1.ExposurePrivate)
		g.Expect(testClient.Patch(testContext, &account, client.MergeFrom(before))).To(gomega.Succeed())
	}).WithTimeout(10 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	vnet := &v1alpha1.VirtualNetwork{
		ObjectMeta: metav1.ObjectMeta{Name: "private-vnet", Namespace: fixture.namespace},
		Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: fixture.account}, Name: "private-vnet"},
	}
	gomega.Expect(testClient.Create(testContext, vnet)).To(gomega.Succeed())
	route := &v1alpha1.NetworkRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "private-route", Namespace: fixture.namespace, Labels: map[string]string{"private-route": "allowed"}},
		Spec: v1alpha1.NetworkRouteSpec{
			AccountRef: corev1.LocalObjectReference{Name: fixture.account}, Network: "10.96.0.0/16",
			TunnelRef:         v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Name: fixture.tunnelKey.Name},
			VirtualNetworkRef: &corev1.LocalObjectReference{Name: vnet.Name},
			AllowedNamespaces: v1alpha1.AllowedNamespaces{From: v1alpha1.AllowedNamespaceFromSame},
		},
	}
	gomega.Expect(testClient.Create(testContext, route)).To(gomega.Succeed())
	application := new(v1alpha1.AccessApplication)
	gomega.Eventually(func(g gomega.Gomega) {
		g.Expect(testClient.Get(testContext, fixture.applicationKey, application)).To(gomega.Succeed())
		g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
		g.Expect(application.Status.Destinations).To(gomega.HaveLen(1))
		g.Expect(application.Status.Destinations[0].Type).To(gomega.Equal(v1alpha1.AccessApplicationDestinationPrivate))
		programmed := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
		g.Expect(programmed).NotTo(gomega.BeNil())
		g.Expect(programmed.Status).To(gomega.Equal(metav1.ConditionTrue))
	}).WithTimeout(30 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	return application, route
}

// waitForAUDHandoff waits until the fixture's live application has published
// its AUD handoff Secret and returns that Secret's key.
func waitForAUDHandoff(fixture *accessFixture) types.NamespacedName {
	var key types.NamespacedName
	gomega.Eventually(func(g gomega.Gomega) {
		var application v1alpha1.AccessApplication
		g.Expect(testClient.Get(testContext, fixture.applicationKey, &application)).To(gomega.Succeed())
		g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
		key = accessAUDSecretKey(accessApplicationAUDNamespace, &application, fixture.gatewayKey)
		var secret corev1.Secret
		g.Expect(testClient.Get(testContext, key, &secret)).To(gomega.Succeed())
		g.Expect(string(secret.Data[v1alpha1.AccessApplicationUIDSecretKey])).To(gomega.Equal(string(application.UID)))
	}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	return key
}

// createLeakedAUDSecret writes the exact handoff Secret an application with
// the given key and UID would have published for the fixture Gateway, as left
// behind when that application disappeared without finalization.
func createLeakedAUDSecret(fixture *accessFixture, applicationKey types.NamespacedName, uid types.UID) types.NamespacedName {
	var gateway gatewayv1.Gateway
	gomega.Expect(testClient.Get(testContext, fixture.gatewayKey, &gateway)).To(gomega.Succeed())
	dead := &v1alpha1.AccessApplication{ObjectMeta: metav1.ObjectMeta{Namespace: applicationKey.Namespace, Name: applicationKey.Name, UID: uid}}
	key := accessAUDSecretKey(accessApplicationAUDNamespace, dead, fixture.gatewayKey)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, Labels: map[string]string{
			v1alpha1.AccessApplicationAUDSecretLabel:  applicationAUDIdentityLabel(dead),
			v1alpha1.AccessApplicationGatewayAUDLabel: gatewayAUDIdentityLabel(&gateway),
		}},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			v1alpha1.AccessApplicationAUDSecretKey:                   []byte("aud-dead"),
			v1alpha1.AccessApplicationIDSecretKey:                    []byte("dead-application"),
			v1alpha1.AccessApplicationNamespacedNameSecretKey:        []byte(applicationKey.String()),
			v1alpha1.AccessApplicationUIDSecretKey:                   []byte(uid),
			v1alpha1.AccessApplicationGatewayNamespacedNameSecretKey: []byte(fixture.gatewayKey.String()),
			v1alpha1.AccessApplicationGatewayUIDSecretKey:            []byte(gateway.UID),
			accessApplicationAUDReadyKey:                             []byte("true"),
		},
	}
	gomega.Expect(testClient.Create(testContext, secret)).To(gomega.Succeed())
	ginkgo.DeferCleanup(func() { _ = testClient.Delete(context.Background(), secret) })
	return key
}

func programAccessFixture(fixture *accessFixture, application *v1alpha1.AccessApplication, version int64) {
	gomega.Eventually(func(g gomega.Gomega) {
		g.Expect(testAPIReader.Get(testContext, fixture.applicationKey, application)).To(gomega.Succeed())
		g.Expect(application.Status.ApplicationID).NotTo(gomega.BeEmpty())
		g.Expect(application.Status.DataPlanes).To(gomega.HaveLen(1))
	}).WithTimeout(20 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	expectedEntry := v1alpha1.CloudflareTunnelHostnameStatus{
		Hostname:                    fixture.hostname,
		ProtectionDomain:            application.Status.DataPlanes[0].ProtectionDomain,
		AccessApplication:           fixture.namespace + "/access",
		Guard:                       v1alpha1.HostnameGuardForwarding,
		AppliedVersion:              version,
		AccessApplicationGeneration: application.Generation,
	}
	var tunnel v1alpha1.CloudflareTunnel
	gomega.Expect(testAPIReader.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
	gomega.Expect(applyAccessTunnelHandshake(&tunnel, expectedEntry, version)).To(gomega.Succeed())
	gomega.Eventually(func(g gomega.Gomega) {
		g.Expect(testAPIReader.Get(testContext, fixture.applicationKey, application)).To(gomega.Succeed())
		expectedEntry.AccessApplicationGeneration = application.Generation
		var liveTunnel v1alpha1.CloudflareTunnel
		g.Expect(testAPIReader.Get(testContext, fixture.tunnelKey, &liveTunnel)).To(gomega.Succeed())
		acknowledged := liveTunnel.Status.ConfigVersion.Applied == version
		if acknowledged {
			acknowledged = false
			for _, entry := range liveTunnel.Status.Hostnames {
				if entry.Hostname == expectedEntry.Hostname &&
					entry.ProtectionDomain == expectedEntry.ProtectionDomain &&
					entry.AccessApplication == expectedEntry.AccessApplication &&
					entry.Guard == v1alpha1.HostnameGuardForwarding &&
					entry.AppliedVersion == version &&
					entry.AccessApplicationGeneration >= application.Generation {
					acknowledged = true
					break
				}
			}
		}
		if !acknowledged {
			g.Expect(applyAccessTunnelHandshake(&liveTunnel, expectedEntry, version)).To(gomega.Succeed())
		}
		condition := findCondition(application.Status.Conditions, accessApplicationConditionProgrammed)
		g.Expect(condition).NotTo(gomega.BeNil())
		g.Expect(condition.Status).To(gomega.Equal(metav1.ConditionTrue), "condition=%+v tunnelConfig=%+v hostnames=%+v appGen=%d", condition, liveTunnel.Status.ConfigVersion, liveTunnel.Status.Hostnames, application.Generation)
	}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
}

// awaitRevocationLatchAndBlock waits for deletion to latch revocation and then
// reports the latched hostnames as Blocked, so deletion can move past the
// fail-closed data-plane handshake.
func awaitRevocationLatchAndBlock(fixture *accessFixture, application *v1alpha1.AccessApplication) {
	gomega.Eventually(func(g gomega.Gomega) {
		g.Expect(testAPIReader.Get(testContext, fixture.applicationKey, application)).To(gomega.Succeed())
		g.Expect(application.Annotations[accessApplicationRevocationAnnotation]).NotTo(gomega.BeEmpty())
	}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
	ensureBlockedAfterLatch(fixture, application)
}

func applyBlockedAfterLatch(fixture *accessFixture, application *v1alpha1.AccessApplication) {
	ensureBlockedAfterLatch(fixture, application)
}

func ensureBlockedAfterLatch(fixture *accessFixture, application *v1alpha1.AccessApplication) {
	gomega.Eventually(func(g gomega.Gomega) {
		g.Expect(testAPIReader.Get(testContext, fixture.applicationKey, application)).To(gomega.Succeed())
		var latch accessRevocationLatch
		g.Expect(json.Unmarshal([]byte(application.Annotations[accessApplicationRevocationAnnotation]), &latch)).To(gomega.Succeed())
		version := int64(1)
		for _, claim := range latch.Claims {
			if claim.BaselineVersion >= version {
				version = claim.BaselineVersion + 1
			}
		}
		g.Expect(application.Status.DataPlanes).NotTo(gomega.BeEmpty())
		expectedEntry := v1alpha1.CloudflareTunnelHostnameStatus{
			Hostname:          fixture.hostname,
			ProtectionDomain:  application.Status.DataPlanes[0].ProtectionDomain,
			AccessApplication: fixture.namespace + "/access",
			Guard:             v1alpha1.HostnameGuardBlocked,
			AppliedVersion:    version,
		}
		var tunnel v1alpha1.CloudflareTunnel
		g.Expect(testAPIReader.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
		if accessTunnelHandshakeBlocked(&tunnel, expectedEntry, version) {
			return
		}
		g.Expect(applyAccessTunnelHandshake(&tunnel, expectedEntry, version)).To(gomega.Succeed())
		g.Expect(testAPIReader.Get(testContext, fixture.tunnelKey, &tunnel)).To(gomega.Succeed())
		g.Expect(accessTunnelHandshakeBlocked(&tunnel, expectedEntry, version)).To(gomega.BeTrue())
	}).WithTimeout(15 * time.Second).WithPolling(25 * time.Millisecond).Should(gomega.Succeed())
}

func accessTunnelHandshakeBlocked(tunnel *v1alpha1.CloudflareTunnel, expected v1alpha1.CloudflareTunnelHostnameStatus, version int64) bool {
	if tunnel.Status.ConfigVersion.Applied != version {
		return false
	}
	for _, entry := range tunnel.Status.Hostnames {
		if entry.Hostname == expected.Hostname &&
			entry.ProtectionDomain == expected.ProtectionDomain &&
			entry.AccessApplication == expected.AccessApplication &&
			entry.Guard == v1alpha1.HostnameGuardBlocked &&
			entry.AppliedVersion == version {
			return true
		}
	}
	return false
}

func applyAccessTunnelHandshake(tunnel *v1alpha1.CloudflareTunnel, hostname v1alpha1.CloudflareTunnelHostnameStatus, version int64) error {
	apply := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.GroupVersion.String(),
		"kind":       "CloudflareTunnel",
		"metadata":   map[string]any{"name": tunnel.Name, "namespace": tunnel.Namespace},
		"status": map[string]any{
			"configVersion": map[string]any{"desired": version, "applied": version, "desiredHash": fmt.Sprintf("access-%d", version)},
			"hostnames": []any{map[string]any{
				"hostname": hostname.Hostname, "protectionDomain": hostname.ProtectionDomain,
				"accessApplication": hostname.AccessApplication, "guard": string(hostname.Guard),
				"appliedVersion":              hostname.AppliedVersion,
				"accessApplicationGeneration": hostname.AccessApplicationGeneration,
			}},
		},
	}}
	return testClient.Status().Apply(testContext, client.ApplyConfigurationFromUnstructured(apply), client.FieldOwner(gatewayFieldManager), client.ForceOwnership)
}

func forceDeleteAccount(name string) {
	ctx := context.Background()
	key := types.NamespacedName{Name: name}
	for range 5 {
		var account v1alpha1.CloudflareAccount
		err := testAPIReader.Get(ctx, key, &account)
		if apierrors.IsNotFound(err) {
			return
		}
		if err == nil {
			if len(account.Finalizers) > 0 {
				before := account.DeepCopy()
				account.Finalizers = nil
				_ = testClient.Patch(ctx, &account, client.MergeFrom(before))
			}
			_ = client.IgnoreNotFound(testClient.Delete(ctx, &account, client.GracePeriodSeconds(0)))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func forceDeleteNamespacedList(ctx context.Context, list client.ObjectList, namespace string) {
	if err := testClient.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return
	}
	items, err := apimeta.ExtractList(list)
	if err != nil {
		return
	}
	for _, raw := range items {
		obj, ok := raw.(client.Object)
		if !ok {
			continue
		}
		if len(obj.GetFinalizers()) > 0 {
			before := obj.DeepCopyObject().(client.Object)
			obj.SetFinalizers(nil)
			_ = testClient.Patch(ctx, obj, client.MergeFrom(before))
		}
		_ = client.IgnoreNotFound(testClient.Delete(ctx, obj, client.GracePeriodSeconds(0)))
	}
}

func forceDeleteAccessNamespace(namespace string) {
	ctx := context.Background()
	lists := []func() client.ObjectList{
		func() client.ObjectList { return &v1alpha1.AccessApplicationList{} },
		func() client.ObjectList { return &v1alpha1.AccessStandaloneApplicationList{} },
		func() client.ObjectList { return &v1alpha1.AccessInfrastructureTargetList{} },
		func() client.ObjectList { return &v1alpha1.AccessPolicyList{} },
		func() client.ObjectList { return &v1alpha1.AccessGroupList{} },
		func() client.ObjectList { return &v1alpha1.AccessCustomPageList{} },
		func() client.ObjectList { return &v1alpha1.ServiceTokenList{} },
		func() client.ObjectList { return &v1alpha1.IdentityProviderList{} },
		func() client.ObjectList { return &v1alpha1.DevicePostureRuleList{} },
	}
	for range 2 {
		for _, newList := range lists {
			forceDeleteNamespacedList(ctx, newList(), namespace)
		}
	}
	var ledgers corev1.SecretList
	if err := testClient.List(ctx, &ledgers, client.InNamespace(accessApplicationAUDNamespace)); err == nil {
		for i := range ledgers.Items {
			if strings.HasPrefix(ledgers.Items[i].Labels[accessApplicationPrivateTunnelsLabel], namespace+"--") {
				_ = testClient.Delete(ctx, &ledgers.Items[i])
			}
		}
	}
	forceDeleteTunnelNamespace(namespace)
}

func indexOfAccessCall(calls []string, target string) int {
	for index, call := range calls {
		if call == target {
			return index
		}
	}
	return len(calls) + 1
}

func accessCallsWithPrefix(calls []string, prefix string) []string {
	matches := make([]string, 0)
	for _, call := range calls {
		if strings.HasPrefix(call, prefix) {
			matches = append(matches, call)
		}
	}
	return matches
}

// tagsWithPrefix returns every tag carrying prefix. Owner and bypass markers
// may coexist in legacy and HMAC form during the ownership-marker migration,
// so callers must assert on the whole set instead of picking the first match.
func tagsWithPrefix(tags []string, prefix string) []string {
	matches := make([]string, 0, len(tags))
	for _, tag := range tags {
		if strings.HasPrefix(tag, prefix) {
			matches = append(matches, tag)
		}
	}
	return matches
}

type fakeAccessApplicationCloudflare struct {
	flarecloudflare.AccessAPI
	mu                 sync.Mutex
	applications       map[string]flarecloudflare.AccessApplication
	inputs             map[string]flarecloudflare.AccessApplicationInput
	policies           map[string]flarecloudflare.AccessPolicy
	providers          map[string]flarecloudflare.IdentityProvider
	customPages        map[string]flarecloudflare.AccessCustomPage
	tags               map[string]flarecloudflare.AccessTag
	calls              []string
	failures           map[string]error
	next               int
	ambiguousCreates   int
	tagCreateConflicts map[string]int
	bypassPolicy       flarecloudflare.AccessPolicy
}

func newFakeAccessApplicationCloudflare() *fakeAccessApplicationCloudflare {
	fake := &fakeAccessApplicationCloudflare{}
	fake.Reset()
	return fake
}

func (f *fakeAccessApplicationCloudflare) Client(_, _ string) (flarecloudflare.AccessAPI, error) {
	return f, nil
}

func (f *fakeAccessApplicationCloudflare) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applications = make(map[string]flarecloudflare.AccessApplication)
	f.inputs = make(map[string]flarecloudflare.AccessApplicationInput)
	f.policies = map[string]flarecloudflare.AccessPolicy{
		"policy-allow": {ID: "policy-allow", Name: "allow", Decision: "Allow"},
	}
	f.providers = make(map[string]flarecloudflare.IdentityProvider)
	f.customPages = make(map[string]flarecloudflare.AccessCustomPage)
	f.tags = make(map[string]flarecloudflare.AccessTag)
	f.calls = nil
	f.failures = make(map[string]error)
	f.next = 0
	f.ambiguousCreates = 0
	f.tagCreateConflicts = make(map[string]int)
	f.bypassPolicy = flarecloudflare.AccessPolicy{ID: "bypass-policy", Name: "bypass", Decision: "Bypass"}
}

func (f *fakeAccessApplicationCloudflare) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeAccessApplicationCloudflare) Input(id string) flarecloudflare.AccessApplicationInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inputs[id]
}

func (f *fakeAccessApplicationCloudflare) Has(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, found := f.applications[id]
	return found
}
func (f *fakeAccessApplicationCloudflare) ApplicationCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applications)
}

func (f *fakeAccessApplicationCloudflare) SetPolicy(policy flarecloudflare.AccessPolicy) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policies[policy.ID] = policy
}

func (f *fakeAccessApplicationCloudflare) AmbiguousCreates(count int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ambiguousCreates = count
}

func (f *fakeAccessApplicationCloudflare) PutTag(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tags[name] = flarecloudflare.AccessTag{Name: name}
}

func (f *fakeAccessApplicationCloudflare) Tags() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	result := make([]string, 0, len(f.tags))
	for name := range f.tags {
		result = append(result, name)
	}
	slices.Sort(result)
	return result
}

func (f *fakeAccessApplicationCloudflare) TagCreateConflict(name string, count int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tagCreateConflicts[name] = count
}

func (f *fakeAccessApplicationCloudflare) Put(application flarecloudflare.AccessApplication) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applications[application.ID] = application
}

func (f *fakeAccessApplicationCloudflare) Fail(operation string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[operation] = err
}

func (f *fakeAccessApplicationCloudflare) ClearFailure(operation string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.failures, operation)
}

func (f *fakeAccessApplicationCloudflare) record(operation string) error {
	f.calls = append(f.calls, operation)
	return f.failures[operation]
}

func (f *fakeAccessApplicationCloudflare) validateApplicationTags(input flarecloudflare.AccessApplicationInput) error {
	for _, name := range input.Tags {
		if _, found := f.tags[name]; !found {
			return fmt.Errorf("access application tag %q does not exist", name)
		}
	}
	return nil
}

func fakeAccessApplicationFromInput(application flarecloudflare.AccessApplication, input flarecloudflare.AccessApplicationInput) flarecloudflare.AccessApplication {
	application.Type = input.Type
	if application.Type == "" {
		application.Type = flarecloudflare.AccessApplicationTypeSelfHosted
	}
	application.Domain = input.Domain
	application.Name = input.Name
	application.Destinations = slices.Clone(input.Destinations)
	application.Policies = make([]flarecloudflare.AccessApplicationPolicy, 0, len(input.Policies))
	for _, policy := range input.Policies {
		application.Policies = append(application.Policies, flarecloudflare.AccessApplicationPolicy{ID: policy.ID, Precedence: policy.Precedence})
	}
	application.AllowedIDPs = slices.Clone(input.AllowedIDPs)
	application.SessionDuration = input.SessionDuration
	application.AllowAuthenticateViaWARP = input.AllowAuthenticateViaWARP
	application.AllowIframe = input.AllowIframe
	application.SkipInterstitial = input.SkipInterstitial
	application.AutoRedirectToIdentity = input.AutoRedirectToIdentity
	application.AppLauncherVisible = input.AppLauncherVisible
	application.ServiceAuth401Redirect = input.ServiceAuth401Redirect
	application.EnableBindingCookie = input.EnableBindingCookie
	application.EagerRedirectCookieSetting = input.EagerRedirectCookieSetting
	application.HTTPOnlyCookieAttribute = input.HTTPOnlyCookieAttribute
	application.SameSiteCookieAttribute = input.SameSiteCookieAttribute
	application.PathCookieAttribute = input.PathCookieAttribute
	application.OptionsPreflightBypass = input.OptionsPreflightBypass
	application.CORSHeaders = fakeAccessApplicationCORSHeadersFromInput(input.CORSHeaders)
	application.ReadServiceTokensFromHeader = input.ReadServiceTokensFromHeader
	application.CustomDenyMessage = input.CustomDenyMessage
	application.CustomDenyURL = input.CustomDenyURL
	application.CustomNonIdentityDenyURL = input.CustomNonIdentityDenyURL
	application.CustomPages = slices.Clone(input.CustomPages)
	application.Tags = slices.Clone(input.Tags)
	application.LogoURL = input.LogoURL
	application.UseClientlessIsolationAppLauncherURL = input.UseClientlessIsolationAppLauncherURL
	application.MFAConfig = input.MFAConfig
	application.OAuthConfiguration = input.OAuthConfiguration
	application.TargetCriteria = slices.Clone(input.TargetCriteria)
	application.AppLauncherLogoURL = input.AppLauncherLogoURL
	application.BackgroundColor = input.BackgroundColor
	application.FooterLinks = slices.Clone(input.FooterLinks)
	application.HeaderBackgroundColor = input.HeaderBackgroundColor
	application.LandingPageDesign = input.LandingPageDesign
	application.SkipAppLauncherLoginPage = input.SkipAppLauncherLoginPage
	return application
}

func fakeAccessApplicationCORSHeadersFromInput(value *v1alpha1.AccessCORSHeaders) *flarecloudflare.AccessApplicationCORSHeaders {
	if value == nil {
		return nil
	}
	return &flarecloudflare.AccessApplicationCORSHeaders{
		AllowAllHeaders: value.AllowAllHeaders, AllowAllMethods: value.AllowAllMethods,
		AllowAllOrigins: value.AllowAllOrigins, AllowCredentials: value.AllowCredentials,
		AllowedHeaders: slices.Clone(value.AllowedHeaders), AllowedMethods: slices.Clone(value.AllowedMethods),
		AllowedOrigins: slices.Clone(value.AllowedOrigins), MaxAge: value.MaxAge,
	}
}

func (f *fakeAccessApplicationCloudflare) CreateAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Create:" + input.Name); err != nil {
		return flarecloudflare.AccessApplicationCreateResult{}, err
	}
	if err := f.validateApplicationTags(input); err != nil {
		return flarecloudflare.AccessApplicationCreateResult{}, err
	}
	f.next++
	id := fmt.Sprintf("access-app-%d", f.next)
	application := fakeAccessApplicationFromInput(flarecloudflare.AccessApplication{ID: id, AUD: "aud-" + id}, input)
	f.applications[id] = application
	f.inputs[id] = input
	if f.ambiguousCreates > 0 {
		f.ambiguousCreates--
		return flarecloudflare.AccessApplicationCreateResult{}, errors.New("ambiguous create result")
	}
	return flarecloudflare.AccessApplicationCreateResult{Application: application}, nil
}

func (f *fakeAccessApplicationCloudflare) UpdateAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Update:" + id); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if err := f.validateApplicationTags(input); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	application, found := f.applications[id]
	if !found {
		return flarecloudflare.AccessApplication{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	application = fakeAccessApplicationFromInput(application, input)
	f.applications[id] = application
	f.inputs[id] = input
	return application, nil
}

func (f *fakeAccessApplicationCloudflare) GetAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Get:" + id); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	application, found := f.applications[id]
	if !found {
		return flarecloudflare.AccessApplication{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return f.embedPolicies(application), nil
}

func (f *fakeAccessApplicationCloudflare) ListAccessApplications(_ context.Context, _ flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("List"); err != nil {
		return nil, err
	}
	result := make([]flarecloudflare.AccessApplication, 0, len(f.applications))
	for _, application := range f.applications {
		result = append(result, f.embedPolicies(application))
	}
	return result, nil
}

// embedPolicies returns the application the way Cloudflare reads it back:
// every attachment to a policy that exists carries that policy's name and
// decision, and an attachment to a deleted policy carries neither. The
// caller holds f.mu.
func (f *fakeAccessApplicationCloudflare) embedPolicies(application flarecloudflare.AccessApplication) flarecloudflare.AccessApplication {
	application.Policies = slices.Clone(application.Policies)
	for i := range application.Policies {
		policy, found := f.policies[application.Policies[i].ID]
		if !found && application.Policies[i].ID == f.bypassPolicy.ID {
			policy, found = f.bypassPolicy, true
		}
		if found {
			application.Policies[i].Name = policy.Name
			application.Policies[i].Decision = flarecloudflare.AccessApplicationPolicyDecision(policy.Decision)
		}
	}
	return application
}

func (f *fakeAccessApplicationCloudflare) DeleteAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("Delete:" + id); err != nil {
		return err
	}
	if _, found := f.applications[id]; !found {
		return &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	delete(f.applications, id)
	delete(f.inputs, id)
	return nil
}

func (f *fakeAccessApplicationCloudflare) RevokeAccessApplicationTokens(_ context.Context, _ flarecloudflare.AccessScope, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.record("Revoke:" + id)
}

func (f *fakeAccessApplicationCloudflare) GetAccessTag(_ context.Context, name string) (flarecloudflare.AccessTag, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("GetTag:" + name); err != nil {
		return flarecloudflare.AccessTag{}, err
	}
	tag, found := f.tags[name]
	if !found {
		return flarecloudflare.AccessTag{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return tag, nil
}

func (f *fakeAccessApplicationCloudflare) ListAccessTags(context.Context) ([]flarecloudflare.AccessTag, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("ListTags"); err != nil {
		return nil, err
	}
	result := make([]flarecloudflare.AccessTag, 0, len(f.tags))
	for _, tag := range f.tags {
		result = append(result, tag)
	}
	slices.SortFunc(result, func(left, right flarecloudflare.AccessTag) int { return strings.Compare(left.Name, right.Name) })
	return result, nil
}

func (f *fakeAccessApplicationCloudflare) UpdateAccessTag(_ context.Context, name, newName string) (flarecloudflare.AccessTag, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tag, found := f.tags[name]
	if !found {
		return flarecloudflare.AccessTag{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	delete(f.tags, name)
	tag.Name = newName
	f.tags[newName] = tag
	return tag, nil
}

func (f *fakeAccessApplicationCloudflare) CreateAccessTag(_ context.Context, name string) (flarecloudflare.AccessTag, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("CreateTag:" + name); err != nil {
		return flarecloudflare.AccessTag{}, err
	}
	if f.tagCreateConflicts[name] > 0 {
		f.tagCreateConflicts[name]--
		f.tags[name] = flarecloudflare.AccessTag{Name: name}
		return flarecloudflare.AccessTag{}, &cloudflaresdk.Error{StatusCode: http.StatusConflict}
	}
	if _, found := f.tags[name]; found {
		return flarecloudflare.AccessTag{}, &cloudflaresdk.Error{StatusCode: http.StatusConflict}
	}
	tag := flarecloudflare.AccessTag{Name: name}
	f.tags[name] = tag
	return tag, nil
}

func (f *fakeAccessApplicationCloudflare) DeleteAccessTag(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("DeleteTag:" + name); err != nil {
		return err
	}
	if _, found := f.tags[name]; !found {
		return &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	for _, application := range f.applications {
		if slices.Contains(application.Tags, name) {
			return &cloudflaresdk.Error{StatusCode: http.StatusConflict}
		}
	}
	delete(f.tags, name)
	return nil
}

func (f *fakeAccessApplicationCloudflare) GetAccessCustomPage(_ context.Context, id string) (flarecloudflare.AccessCustomPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("GetCustomPage:" + id); err != nil {
		return flarecloudflare.AccessCustomPage{}, err
	}
	page, found := f.customPages[id]
	if !found {
		return flarecloudflare.AccessCustomPage{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return page, nil
}

func (f *fakeAccessApplicationCloudflare) ListAccessCustomPages(context.Context) ([]flarecloudflare.AccessCustomPageSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.customPages) == 0 {
		return nil, nil
	}
	pages := make([]flarecloudflare.AccessCustomPageSummary, 0, len(f.customPages))
	for _, page := range f.customPages {
		pages = append(pages, page.AccessCustomPageSummary)
	}
	return pages, nil
}

// SetCustomPage stores a remote custom page; DeleteCustomPage removes it the
// way a dashboard deletion would.
func (f *fakeAccessApplicationCloudflare) SetCustomPage(page flarecloudflare.AccessCustomPage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.customPages[page.ID] = page
}

func (f *fakeAccessApplicationCloudflare) DeleteCustomPage(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.customPages, id)
}

func (f *fakeAccessApplicationCloudflare) GetAccessPolicy(_ context.Context, id string) (flarecloudflare.AccessPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("GetPolicy:" + id); err != nil {
		return flarecloudflare.AccessPolicy{}, err
	}
	policy, found := f.policies[id]
	if !found {
		return flarecloudflare.AccessPolicy{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return policy, nil
}

func (f *fakeAccessApplicationCloudflare) GetIdentityProvider(_ context.Context, id string) (flarecloudflare.IdentityProvider, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	provider, found := f.providers[id]
	if !found {
		return flarecloudflare.IdentityProvider{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return provider, nil
}

func (f *fakeAccessApplicationCloudflare) EnsureBypassPolicy(_ context.Context, name string) (flarecloudflare.AccessPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("EnsureBypassPolicy:" + name); err != nil {
		return flarecloudflare.AccessPolicy{}, err
	}
	policy := f.bypassPolicy
	policy.Name = name
	return policy, nil
}

var _ AccessApplicationCloudflareClient = (*fakeAccessApplicationCloudflare)(nil)
