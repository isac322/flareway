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
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/gatewayapi"
)

func watchIndexTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, register := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
		discoveryv1.AddToScheme,
		networkingv1.AddToScheme,
		policyv1.AddToScheme,
		v1alpha1.AddToScheme,
		gatewayv1.Install,
	} {
		if err := register(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func TestWatchPredicatesFilterStatusAndMetadataOnlyChurn(t *testing.T) {
	t.Parallel()

	t.Run("namespaceLabelsChangedPredicate", func(t *testing.T) {
		t.Parallel()
		oldNS := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "tenant-a",
				ResourceVersion: "1",
				Labels:          map[string]string{"env": "prod"},
				Annotations:     map[string]string{"a": "1"},
			},
			Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
		}
		annotationOnly := oldNS.DeepCopy()
		annotationOnly.ResourceVersion = "2"
		annotationOnly.Annotations["a"] = "2"
		if namespaceLabelsChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldNS, ObjectNew: annotationOnly}) {
			t.Fatal("expected annotation-only Namespace update to be filtered out")
		}

		labelChanged := oldNS.DeepCopy()
		labelChanged.ResourceVersion = "3"
		labelChanged.Labels["env"] = "staging"
		if !namespaceLabelsChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldNS, ObjectNew: labelChanged}) {
			t.Fatal("expected label-changed Namespace update to pass")
		}

		deleting := oldNS.DeepCopy()
		now := metav1.NewTime(time.Unix(1700000000, 0))
		deleting.DeletionTimestamp = &now
		if !namespaceLabelsChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldNS, ObjectNew: deleting}) {
			t.Fatal("expected Namespace DeletionTimestamp transition to pass")
		}

		if !namespaceLabelsChangedPredicate.Delete(event.DeleteEvent{Object: oldNS}) {
			t.Fatal("expected Namespace delete to pass")
		}
	})

	t.Run("secretDataChangedPredicate", func(t *testing.T) {
		t.Parallel()
		oldSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "scim", Namespace: "tenant-a", ResourceVersion: "1", Annotations: map[string]string{"k": "v1"}},
			Data:       map[string][]byte{"secret": []byte("one")},
		}
		metaOnly := oldSec.DeepCopy()
		metaOnly.ResourceVersion = "2"
		metaOnly.Annotations["k"] = "v2"
		if secretDataChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldSec, ObjectNew: metaOnly}) {
			t.Fatal("expected metadata-only Secret update to be filtered out")
		}

		dataChanged := oldSec.DeepCopy()
		dataChanged.ResourceVersion = "3"
		dataChanged.Data["secret"] = []byte("two")
		if !secretDataChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldSec, ObjectNew: dataChanged}) {
			t.Fatal("expected Secret.Data change to pass")
		}

		tokenAnnotationChanged := oldSec.DeepCopy()
		tokenAnnotationChanged.Annotations[v1alpha1.ServiceTokenIDAnnotation] = "st-1"
		if !secretDataChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldSec, ObjectNew: tokenAnnotationChanged}) {
			t.Fatal("expected ServiceTokenIDAnnotation change to pass")
		}

		ownerChanged := oldSec.DeepCopy()
		ownerChanged.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1alpha1", Kind: "ServiceToken", Name: "tok"}}
		if !secretDataChangedPredicate.Update(event.UpdateEvent{ObjectOld: oldSec, ObjectNew: ownerChanged}) {
			t.Fatal("expected OwnerReferences change to pass")
		}

		if !secretDataChangedPredicate.Delete(event.DeleteEvent{Object: oldSec}) {
			t.Fatal("expected Secret delete to pass")
		}
	})

	t.Run("accessDependencyWatchPredicate", func(t *testing.T) {
		t.Parallel()
		group := &v1alpha1.AccessGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "grp", Namespace: "tenant-a", Generation: 1, ResourceVersion: "1"},
			Status:     v1alpha1.AccessGroupStatus{GroupID: "g-1"},
		}
		annotationOnly := group.DeepCopy()
		annotationOnly.ResourceVersion = "2"
		annotationOnly.Annotations = map[string]string{"note": "irrelevant"}
		if accessDependencyWatchPredicate.Update(event.UpdateEvent{ObjectOld: group, ObjectNew: annotationOnly}) {
			t.Fatal("expected annotation/RV-only AccessGroup update to be filtered out")
		}

		statusChanged := group.DeepCopy()
		statusChanged.Status.GroupID = "g-2"
		if !accessDependencyWatchPredicate.Update(event.UpdateEvent{ObjectOld: group, ObjectNew: statusChanged}) {
			t.Fatal("expected AccessGroup.Status.GroupID change to pass")
		}

		deleting := group.DeepCopy()
		now := metav1.NewTime(time.Unix(1700000000, 0))
		deleting.DeletionTimestamp = &now
		if !accessDependencyWatchPredicate.Update(event.UpdateEvent{ObjectOld: group, ObjectNew: deleting}) {
			t.Fatal("expected DeletionTimestamp transition to pass")
		}

		for _, tc := range []struct {
			name string
			old  client.Object
			new  client.Object
		}{
			{
				name: "AccessPolicy",
				old:  &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "tenant-a"}, Status: v1alpha1.AccessPolicyStatus{PolicyID: "1"}},
				new:  &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "tenant-a"}, Status: v1alpha1.AccessPolicyStatus{PolicyID: "2"}},
			},
			{
				name: "IdentityProvider",
				old:  &v1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "idp", Namespace: "tenant-a"}, Status: v1alpha1.IdentityProviderStatus{IDPID: "1"}},
				new:  &v1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "idp", Namespace: "tenant-a"}, Status: v1alpha1.IdentityProviderStatus{IDPID: "2"}},
			},
			{
				name: "DevicePostureRule",
				old:  &v1alpha1.DevicePostureRule{ObjectMeta: metav1.ObjectMeta{Name: "dp", Namespace: "tenant-a"}, Status: v1alpha1.DevicePostureRuleStatus{RuleID: "1"}},
				new:  &v1alpha1.DevicePostureRule{ObjectMeta: metav1.ObjectMeta{Name: "dp", Namespace: "tenant-a"}, Status: v1alpha1.DevicePostureRuleStatus{RuleID: "2"}},
			},
			{
				name: "ServiceToken",
				old:  &v1alpha1.ServiceToken{ObjectMeta: metav1.ObjectMeta{Name: "st", Namespace: "tenant-a"}, Status: v1alpha1.ServiceTokenStatus{TokenID: "1"}},
				new:  &v1alpha1.ServiceToken{ObjectMeta: metav1.ObjectMeta{Name: "st", Namespace: "tenant-a"}, Status: v1alpha1.ServiceTokenStatus{TokenID: "2"}},
			},
			{
				name: "ZeroTrustList",
				old:  &v1alpha1.ZeroTrustList{ObjectMeta: metav1.ObjectMeta{Name: "zl", Namespace: "tenant-a"}, Status: v1alpha1.ZeroTrustListStatus{ListID: "1"}},
				new:  &v1alpha1.ZeroTrustList{ObjectMeta: metav1.ObjectMeta{Name: "zl", Namespace: "tenant-a"}, Status: v1alpha1.ZeroTrustListStatus{ListID: "2"}},
			},
			{
				name: "AccessCustomPage",
				old:  &v1alpha1.AccessCustomPage{ObjectMeta: metav1.ObjectMeta{Name: "cp", Namespace: "tenant-a"}, Status: v1alpha1.AccessCustomPageStatus{CustomPageID: "1"}},
				new:  &v1alpha1.AccessCustomPage{ObjectMeta: metav1.ObjectMeta{Name: "cp", Namespace: "tenant-a"}, Status: v1alpha1.AccessCustomPageStatus{CustomPageID: "2"}},
			},
		} {
			if !accessDependencyWatchPredicate.Update(event.UpdateEvent{ObjectOld: tc.old, ObjectNew: tc.new}) {
				t.Fatalf("expected %s status change to pass accessDependencyWatchPredicate", tc.name)
			}
		}
	})

	t.Run("accessApplicationConsumerPredicate", func(t *testing.T) {
		t.Parallel()
		oldApp := &v1alpha1.AccessApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "tenant-a", Generation: 2, ResourceVersion: "1"},
			Status: v1alpha1.AccessApplicationStatus{
				ObservedGeneration: 2,
				AppliedPolicies:    []string{"ref:tenant-a/pol-1"},
			},
		}
		conditionsOnly := oldApp.DeepCopy()
		conditionsOnly.ResourceVersion = "2"
		conditionsOnly.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}
		if accessApplicationConsumerPredicate.Update(event.UpdateEvent{ObjectOld: oldApp, ObjectNew: conditionsOnly}) {
			t.Fatal("expected AccessApplication non-AppliedPolicies status churn to be filtered out")
		}

		releasedPolicy := oldApp.DeepCopy()
		releasedPolicy.ResourceVersion = "3"
		releasedPolicy.Status.AppliedPolicies = nil
		if !accessApplicationConsumerPredicate.Update(event.UpdateEvent{ObjectOld: oldApp, ObjectNew: releasedPolicy}) {
			t.Fatal("expected AccessApplication.Status.AppliedPolicies release to pass accessApplicationConsumerPredicate")
		}
	})
}

func TestIndexedAccessMappersSelectOnlyReferencingDependents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := watchIndexTestScheme(t)

	targetGroup := &v1alpha1.AccessGroup{ObjectMeta: metav1.ObjectMeta{Name: "shared-group", Namespace: "platform"}}
	referencingGroup := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "child-group", Namespace: "tenant-a"},
		Spec: v1alpha1.AccessGroupSpec{
			Include: []v1alpha1.AccessRule{
				{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: targetGroup.Name, Namespace: targetGroup.Namespace}}},
			},
		},
	}
	selfReferencingGroup := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-group", Namespace: "platform"},
		Spec: v1alpha1.AccessGroupSpec{
			Include: []v1alpha1.AccessRule{
				{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "shared-group"}}},
			},
		},
	}
	// Replace targetGroup with selfReferencingGroup so self-exclusion is exercised directly.
	referencingPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "uses-shared-group", Namespace: "tenant-a"},
		Spec: v1alpha1.AccessPolicySpec{
			Include: []v1alpha1.AccessRule{
				{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "shared-group", Namespace: "platform"}}},
			},
		},
	}
	unrelatedPolicy := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "everyone-policy", Namespace: "tenant-b"},
		Spec:       v1alpha1.AccessPolicySpec{Include: []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}}},
	}

	infraStandalone := &v1alpha1.AccessStandaloneApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "infra-app", Namespace: "tenant-a"},
		Spec: v1alpha1.AccessStandaloneApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessStandaloneApplicationTypeInfrastructure,
			Application: v1alpha1.AccessApplicationSettings{
				SCIMConfig: &v1alpha1.AccessApplicationSCIMConfig{
					IDPRef: v1alpha1.AccessIdentityProviderReference{Name: "idp-a"},
					Authentication: &v1alpha1.AccessSCIMAuthentication{
						HTTPBasic: &v1alpha1.AccessSCIMHTTPBasicAuthentication{
							User:              "scim",
							PasswordSecretRef: v1alpha1.AccessApplicationSecretKeyReference{Name: "scim-creds", Key: "password"},
						},
					},
				},
			},
			Infrastructure: &v1alpha1.AccessInfrastructureApplicationSpec{
				TargetCriteria: []v1alpha1.AccessTargetCriterion{{Port: 22, Protocol: "SSH"}},
				Policies: []v1alpha1.AccessInfrastructureApplicationPolicy{{
					Name:     "allow-shared",
					Decision: v1alpha1.AccessPolicyDecisionAllow,
					Include: []v1alpha1.AccessRule{
						{Group: &v1alpha1.AccessGroupRule{GroupRef: v1alpha1.AccessObjectReference{Name: "shared-group", Namespace: "platform"}}},
					},
				}},
			},
		},
	}
	now := metav1.NewTime(time.Unix(1700000000, 0))
	deletingParentGroup := &v1alpha1.AccessGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name: "deleting-parent-group", Namespace: "platform",
			DeletionTimestamp: &now, Finalizers: []string{v1alpha1.AccessGroupFinalizer},
		},
	}

	serviceTokenObj := &v1alpha1.ServiceToken{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-token", Namespace: "auth-ns"},
		Spec:       v1alpha1.ServiceTokenSpec{SecretRef: corev1.LocalObjectReference{Name: "token-secret"}},
	}
	indirectTokenStandalone := &v1alpha1.AccessStandaloneApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "indirect-token-app", Namespace: "tenant-a"},
		Spec: v1alpha1.AccessStandaloneApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessStandaloneApplicationTypeSaaS,
			Application: v1alpha1.AccessApplicationSettings{
				SCIMConfig: &v1alpha1.AccessApplicationSCIMConfig{
					IDPRef: v1alpha1.AccessIdentityProviderReference{Name: "idp-a"},
					Authentication: &v1alpha1.AccessSCIMAuthentication{
						AccessServiceToken: &v1alpha1.AccessSCIMAccessServiceTokenAuthentication{
							ServiceTokenRef: v1alpha1.NamespacedLocalObjectReference{Name: "shared-token", Namespace: "auth-ns"},
						},
					},
				},
			},
		},
	}

	unrelatedStandalone := &v1alpha1.AccessStandaloneApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-app", Namespace: "tenant-b"},
		Spec: v1alpha1.AccessStandaloneApplicationSpec{
			AccountRef: corev1.LocalObjectReference{Name: "acct"},
			Type:       v1alpha1.AccessStandaloneApplicationTypeBookmark,
		},
	}

	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithIndex(&v1alpha1.AccessPolicy{}, accessPolicyDependencyIndex, func(object client.Object) []string {
			policy := object.(*v1alpha1.AccessPolicy)
			return accessRuleDependencyKeys(policy.Namespace, policy.Spec.Include, policy.Spec.Require, policy.Spec.Exclude)
		}).
		WithIndex(&v1alpha1.AccessGroup{}, accessGroupDependencyIndex, func(object client.Object) []string {
			group := object.(*v1alpha1.AccessGroup)
			return accessRuleDependencyKeys(group.Namespace, group.Spec.Include, group.Spec.Require, group.Spec.Exclude)
		}).
		WithIndex(&v1alpha1.AccessStandaloneApplication{}, accessStandaloneApplicationDependencyIndex, func(object client.Object) []string {
			return accessStandaloneDependencyKeys(object.(*v1alpha1.AccessStandaloneApplication))
		}).
		WithIndex(&v1alpha1.AccessStandaloneApplication{}, accessStandaloneApplicationSecretIndex, func(object client.Object) []string {
			return accessStandaloneSCIMSecretKeys(object.(*v1alpha1.AccessStandaloneApplication))
		}).
		WithIndex(&v1alpha1.AccessStandaloneApplication{}, accessStandaloneApplicationNamespaceIndex, func(object client.Object) []string {
			return accessStandaloneNamespaceKeys(object.(*v1alpha1.AccessStandaloneApplication))
		}).
		WithIndex(&v1alpha1.ServiceToken{}, accessStandaloneServiceTokenSecretIndex, func(object client.Object) []string {
			tok := object.(*v1alpha1.ServiceToken)
			if tok.Spec.SecretRef.Name == "" {
				return nil
			}
			return []string{types.NamespacedName{Namespace: tok.Namespace, Name: tok.Spec.SecretRef.Name}.String()}
		}).
		WithObjects(
			selfReferencingGroup,
			referencingGroup,
			deletingParentGroup,
			referencingPolicy,
			unrelatedPolicy,
			infraStandalone,
			serviceTokenObj,
			indirectTokenStandalone,
			unrelatedStandalone,
		).Build()

	policyReconciler := &AccessPolicyReconciler{Client: kube, Scheme: scheme}
	policyReqs := policyReconciler.policiesForDependency(ctx, selfReferencingGroup)
	if want := (types.NamespacedName{Namespace: "tenant-a", Name: "uses-shared-group"}); len(policyReqs) != 1 || policyReqs[0].NamespacedName != want {
		t.Fatalf("policiesForDependency = %v, want [%v]", policyReqs, want)
	}

	groupReconciler := &AccessGroupReconciler{Client: kube, Scheme: scheme}
	groupReqs := groupReconciler.groupsForDependency(ctx, selfReferencingGroup)
	wantGroup := types.NamespacedName{Namespace: "tenant-a", Name: "child-group"}
	wantDeleting := types.NamespacedName{Namespace: "platform", Name: "deleting-parent-group"}
	if len(groupReqs) != 2 || groupReqs[0].NamespacedName != wantDeleting || groupReqs[1].NamespacedName != wantGroup {
		t.Fatalf("groupsForDependency = %v, want [%v %v] with self excluded and deleting consumer included", groupReqs, wantDeleting, wantGroup)
	}

	standaloneReconciler := &AccessStandaloneApplicationReconciler{Client: kube, Scheme: scheme}
	depReqs := standaloneReconciler.standaloneApplicationsForDependency(ctx, selfReferencingGroup)
	if want := (types.NamespacedName{Namespace: "tenant-a", Name: "infra-app"}); len(depReqs) != 1 || depReqs[0].NamespacedName != want {
		t.Fatalf("standaloneApplicationsForDependency(AccessGroup in Infrastructure.Policies) = %v, want [%v]", depReqs, want)
	}
	scimSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "scim-creds", Namespace: "tenant-a"}}
	secReqs := standaloneReconciler.standaloneApplicationsForSecret(ctx, scimSecret)
	if want := (types.NamespacedName{Namespace: "tenant-a", Name: "infra-app"}); len(secReqs) != 1 || secReqs[0].NamespacedName != want {
		t.Fatalf("standaloneApplicationsForSecret(direct) = %v, want [%v]", secReqs, want)
	}
	indirectSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "token-secret", Namespace: "auth-ns"}}
	indirectReqs := standaloneReconciler.standaloneApplicationsForSecret(ctx, indirectSecret)
	if want := (types.NamespacedName{Namespace: "tenant-a", Name: "indirect-token-app"}); len(indirectReqs) != 1 || indirectReqs[0].NamespacedName != want {
		t.Fatalf("standaloneApplicationsForSecret(indirect via ServiceToken) = %v, want [%v]", indirectReqs, want)
	}
	nsReqs := standaloneReconciler.standaloneApplicationsForNamespace(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a"}})
	if len(nsReqs) != 2 {
		t.Fatalf("standaloneApplicationsForNamespace(tenant-a) = %v, want 2 apps", nsReqs)
	}
	refGrantReqs := standaloneReconciler.standaloneApplicationsForReferenceGrant(ctx, &gatewayv1.ReferenceGrant{ObjectMeta: metav1.ObjectMeta{Name: "grant", Namespace: "auth-ns"}})
	if want := (types.NamespacedName{Namespace: "tenant-a", Name: "indirect-token-app"}); len(refGrantReqs) != 1 || refGrantReqs[0].NamespacedName != want {
		t.Fatalf("standaloneApplicationsForReferenceGrant(auth-ns) = %v, want [%v]", refGrantReqs, want)
	}
}

func TestGatewayMapNamespaceToGatewaysCoversAllAuthzPaths(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := watchIndexTestScheme(t)

	managedClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "flareway"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: gatewayapi.ControllerName},
	}
	otherClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "other"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.com/other"},
	}

	fromSame := gatewayv1.NamespacesFromSame
	fromSelector := gatewayv1.NamespacesFromSelector
	gwSameNS := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-same-ns", Namespace: "tenant-a"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "flareway"},
	}
	gwSelector := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-selector", Namespace: "platform"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Listeners: []gatewayv1.Listener{{
				Name: "https",
				AllowedRoutes: &gatewayv1.AllowedRoutes{
					Namespaces: &gatewayv1.RouteNamespaces{
						From:     &fromSelector,
						Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
					},
				},
			}},
		},
	}
	gwRouteParent := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-route-parent", Namespace: "gateway-ns"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Listeners: []gatewayv1.Listener{{
				Name: "http",
				AllowedRoutes: &gatewayv1.AllowedRoutes{
					Namespaces: &gatewayv1.RouteNamespaces{From: &fromSame},
				},
			}},
		},
	}
	gwForeign := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-foreign", Namespace: "tenant-a"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "other"},
	}

	parentNS := gatewayv1.Namespace("gateway-ns")
	routeInNS := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r-a", Namespace: "tenant-a"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Namespace: &parentNS, Name: "gw-route-parent"}},
			},
		},
	}

	// Cross-namespace HTTPRoute pointing to a Service inside tenant-a.
	backendParentNS := gatewayv1.Namespace("backend-gw-ns")
	gwBackendParent := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-backend-parent", Namespace: "backend-gw-ns"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "flareway"},
	}
	backendNS := gatewayv1.Namespace("tenant-a")
	crossNSRoute := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r-cross", Namespace: "other-app-ns"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Namespace: &backendParentNS, Name: "gw-backend-parent"}},
			},
			Rules: []gatewayv1.HTTPRouteRule{{
				BackendRefs: []gatewayv1.HTTPBackendRef{{
					BackendRef: gatewayv1.BackendRef{
						BackendObjectReference: gatewayv1.BackendObjectReference{Namespace: &backendNS, Name: "svc-in-tenant-a"},
					},
				}},
			}},
		},
	}
	backendSvc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc-in-tenant-a", Namespace: "tenant-a"}}

	// DeviceSettings whose Namespace loses its platform-object grant label.
	deniedAcct := &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "acct-ds"},
		Spec: v1alpha1.CloudflareAccountSpec{
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"platform": "true"}},
				PlatformObjects:   v1alpha1.GrantPermissionAllowed,
			}},
		},
	}
	dsClassCfg := &v1alpha1.GatewayClassConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cfg-ds"},
		Spec:       v1alpha1.GatewayClassConfigSpec{AccountRef: &corev1.LocalObjectReference{Name: "acct-ds"}},
	}
	dsClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "flareway-ds"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: gatewayapi.ControllerName,
			ParametersRef:  &gatewayv1.ParametersReference{Group: gatewayv1.Group(v1alpha1.Group), Kind: "GatewayClassConfig", Name: "cfg-ds"},
		},
	}
	gwDeviceSettings := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-ds", Namespace: "ops"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "flareway-ds"},
	}
	revokedDS := &v1alpha1.DeviceSettings{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "tenant-a", Generation: 1},
		Spec: v1alpha1.DeviceSettingsSpec{
			AccountRef:       corev1.LocalObjectReference{Name: "acct-ds"},
			ManagementPolicy: v1alpha1.ManagementPolicyManaged,
		},
	}

	// Cross-namespace HostnameRoute referencing a CloudflareTunnel in tenant-a.
	tunInTenantA := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "tun-a", Namespace: "tenant-a"}}
	gwTunnelTarget := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-tun", Namespace: "gw-tun-ns"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "flareway",
			Infrastructure: &gatewayv1.GatewayInfrastructure{
				ParametersRef: &gatewayv1.LocalParametersReference{Group: gatewayv1.Group(v1alpha1.Group), Kind: "CloudflareTunnel", Name: "tun-a"},
			},
		},
	}
	tunRefInTenantA := &v1alpha1.CloudflareTunnel{ObjectMeta: metav1.ObjectMeta{Name: "tun-a", Namespace: "gw-tun-ns"}}
	crossNSHR := &v1alpha1.HostnameRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name: "hr-cross", Namespace: "external-routes",
			Labels: map[string]string{generatedSourceNamespaceLabel: "tenant-a"},
		},
		Spec: v1alpha1.HostnameRouteSpec{
			TunnelRef: v1alpha1.TunnelReference{Kind: v1alpha1.TunnelReferenceKindCloudflareTunnel, Namespace: "gw-tun-ns", Name: "tun-a"},
		},
	}

	nsObj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: map[string]string{"env": "prod"}}}
	kube := fakeclient.NewClientBuilder().WithScheme(scheme).
		WithIndex(&gatewayv1.HTTPRoute{}, httpRouteBackendServiceIndex, func(object client.Object) []string {
			return httpRouteBackendServiceKeys(object.(*gatewayv1.HTTPRoute))
		}).
		WithIndex(&gatewayv1.Gateway{}, gatewayClassNameIndex, func(object client.Object) []string {
			return []string{string(object.(*gatewayv1.Gateway).Spec.GatewayClassName)}
		}).
		WithIndex(&gatewayv1.GatewayClass{}, gatewayClassConfigIndex, func(object client.Object) []string {
			return gatewayClassConfigKeys(object.(*gatewayv1.GatewayClass))
		}).
		WithObjects(
			managedClass, otherClass, dsClass, dsClassCfg, deniedAcct,
			gwSameNS, gwSelector, gwRouteParent, gwForeign, gwBackendParent, gwDeviceSettings, gwTunnelTarget,
			routeInNS, crossNSRoute, backendSvc, revokedDS, tunInTenantA, tunRefInTenantA, crossNSHR, nsObj,
		).
		Build()

	r := &GatewayReconciler{Client: kube, Scheme: scheme}
	reqs := r.mapNamespaceToGateways(ctx, nsObj)

	got := make(map[types.NamespacedName]bool, len(reqs))
	for _, req := range reqs {
		got[req.NamespacedName] = true
	}
	for _, want := range []types.NamespacedName{
		client.ObjectKeyFromObject(gwSameNS),
		client.ObjectKeyFromObject(gwSelector),
		client.ObjectKeyFromObject(gwRouteParent),
		client.ObjectKeyFromObject(gwBackendParent),
		client.ObjectKeyFromObject(gwDeviceSettings),
		client.ObjectKeyFromObject(gwTunnelTarget),
	} {
		if !got[want] {
			t.Fatalf("mapNamespaceToGateways missing %v; got=%v", want, reqs)
		}
	}
	if got[client.ObjectKeyFromObject(gwForeign)] {
		t.Fatalf("mapNamespaceToGateways should skip foreign-class Gateway %v", gwForeign.Name)
	}
	var _ = reconcile.Request{}
}
