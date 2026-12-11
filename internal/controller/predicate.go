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
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

// desiredStateChangedPredicate filters update events that cannot change the
// desired state a reconciler converges on: status-only writes. Unlike a bare
// predicate.GenerationChangedPredicate it still passes metadata lifecycle
// changes — finalizer edits, deletionTimestamp, labels, and annotations do not
// bump metadata.generation on custom resources, but reconcilers add finalizers
// and return, read labels/annotations as desired-state inputs, and run
// finalizer logic when deletionTimestamp is set. Dropping those events would
// stall first reconcile and deletion.
var desiredStateChangedPredicate = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		oldObject, newObject := e.ObjectOld, e.ObjectNew
		if oldObject == nil || newObject == nil {
			return false
		}
		return oldObject.GetGeneration() != newObject.GetGeneration() ||
			!maps.Equal(oldObject.GetLabels(), newObject.GetLabels()) ||
			!maps.Equal(oldObject.GetAnnotations(), newObject.GetAnnotations()) ||
			!slices.Equal(oldObject.GetFinalizers(), newObject.GetFinalizers()) ||
			!oldObject.GetDeletionTimestamp().Equal(newObject.GetDeletionTimestamp())
	},
}

var _ predicate.Predicate = desiredStateChangedPredicate

// accessApplicationConsumerPredicate extends desiredStateChangedPredicate for
// AccessApplication consumers watched by AccessPolicyReconciler so releasing
// a retained status.appliedPolicies reference wakes a deleting policy even on
// a status-only update.
var accessApplicationConsumerPredicate = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		if desiredStateChangedPredicate.UpdateFunc(e) {
			return true
		}
		oldApp, okOld := e.ObjectOld.(*v1alpha1.AccessApplication)
		newApp, okNew := e.ObjectNew.(*v1alpha1.AccessApplication)
		return okOld && okNew && !slices.Equal(oldApp.Status.AppliedPolicies, newApp.Status.AppliedPolicies)
	},
}

// namespaceLabelsChangedPredicate passes Namespace update events only when
// metadata.labels (evaluated by authz selectors) or deletionTimestamp change.
var namespaceLabelsChangedPredicate = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		oldObject, newObject := e.ObjectOld, e.ObjectNew
		if oldObject == nil || newObject == nil {
			return false
		}
		return !maps.Equal(oldObject.GetLabels(), newObject.GetLabels()) ||
			!oldObject.GetDeletionTimestamp().Equal(newObject.GetDeletionTimestamp())
	},
}

// secretDataChangedPredicate passes Secret update events when Secret data bytes,
// deletionTimestamp, ownerReferences, or the ServiceToken binding annotation change.
var secretDataChangedPredicate = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		oldSecret, okOld := e.ObjectOld.(*corev1.Secret)
		newSecret, okNew := e.ObjectNew.(*corev1.Secret)
		if !okOld || !okNew {
			return false
		}
		if !oldSecret.DeletionTimestamp.Equal(newSecret.DeletionTimestamp) {
			return true
		}
		if !maps.EqualFunc(oldSecret.Data, newSecret.Data, bytes.Equal) {
			return true
		}
		if oldSecret.Annotations[v1alpha1.ServiceTokenIDAnnotation] != newSecret.Annotations[v1alpha1.ServiceTokenIDAnnotation] {
			return true
		}
		return !equality.Semantic.DeepEqual(oldSecret.OwnerReferences, newSecret.OwnerReferences)
	},
}

// accessDependencyWatchPredicate passes Access dependency updates when spec
// generation, deletionTimestamp, or typed status changes.
var accessDependencyWatchPredicate = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		if e.ObjectOld == nil || e.ObjectNew == nil {
			return false
		}
		if e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
			!e.ObjectOld.GetDeletionTimestamp().Equal(e.ObjectNew.GetDeletionTimestamp()) {
			return true
		}
		return !accessDependencyStatusEqual(e.ObjectOld, e.ObjectNew)
	},
}

func accessDependencyStatusEqual(oldObj, newObj client.Object) bool {
	switch oldTyped := oldObj.(type) {
	case *v1alpha1.AccessGroup:
		newTyped, ok := newObj.(*v1alpha1.AccessGroup)
		return ok && equality.Semantic.DeepEqual(oldTyped.Status, newTyped.Status)
	case *v1alpha1.AccessPolicy:
		newTyped, ok := newObj.(*v1alpha1.AccessPolicy)
		return ok && equality.Semantic.DeepEqual(oldTyped.Status, newTyped.Status)
	case *v1alpha1.IdentityProvider:
		newTyped, ok := newObj.(*v1alpha1.IdentityProvider)
		return ok && equality.Semantic.DeepEqual(oldTyped.Status, newTyped.Status)
	case *v1alpha1.DevicePostureRule:
		newTyped, ok := newObj.(*v1alpha1.DevicePostureRule)
		return ok && equality.Semantic.DeepEqual(oldTyped.Status, newTyped.Status)
	case *v1alpha1.ServiceToken:
		newTyped, ok := newObj.(*v1alpha1.ServiceToken)
		return ok && equality.Semantic.DeepEqual(oldTyped.Status, newTyped.Status)
	case *v1alpha1.ZeroTrustList:
		newTyped, ok := newObj.(*v1alpha1.ZeroTrustList)
		return ok && equality.Semantic.DeepEqual(oldTyped.Status, newTyped.Status)
	case *v1alpha1.AccessCustomPage:
		newTyped, ok := newObj.(*v1alpha1.AccessCustomPage)
		return ok && equality.Semantic.DeepEqual(oldTyped.Status, newTyped.Status)
	default:
		return false
	}
}

var (
	_ predicate.Predicate = accessApplicationConsumerPredicate
	_ predicate.Predicate = namespaceLabelsChangedPredicate
	_ predicate.Predicate = secretDataChangedPredicate
	_ predicate.Predicate = accessDependencyWatchPredicate
)
