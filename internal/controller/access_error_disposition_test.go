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
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

type dispositionTestCloudflare struct {
	*fakeAccessResourceCloudflare
	mu           sync.Mutex
	pages        map[string]flarecloudflare.AccessCustomPage
	targets      map[string]flarecloudflare.AccessInfrastructureTarget
	apps         map[string]flarecloudflare.AccessApplication
	integrations map[string]flarecloudflare.DevicePostureIntegration
	tags         map[string]flarecloudflare.AccessTag
	next         int
	remoteErr    error
	remoteCalls  atomic.Int32
}

func newDispositionTestCloudflare() *dispositionTestCloudflare {
	return &dispositionTestCloudflare{
		fakeAccessResourceCloudflare: newFakeAccessResourceCloudflare(),
		pages:                        map[string]flarecloudflare.AccessCustomPage{},
		targets:                      map[string]flarecloudflare.AccessInfrastructureTarget{},
		apps:                         map[string]flarecloudflare.AccessApplication{},
		integrations:                 map[string]flarecloudflare.DevicePostureIntegration{},
		tags:                         map[string]flarecloudflare.AccessTag{},
	}
}

func (f *dispositionTestCloudflare) Client(string, string) (flarecloudflare.AccessAPI, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fakeAccessResourceCloudflare.mu.Lock()
	f.clientCalls++
	err := f.clientErr
	f.fakeAccessResourceCloudflare.mu.Unlock()
	return f, err
}

func (f *dispositionTestCloudflare) setRemoteErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.remoteErr = err
}

func (f *dispositionTestCloudflare) checkRemoteErr() error {
	f.remoteCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.remoteErr
}

func (f *dispositionTestCloudflare) nextLocalID(prefix string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	return fmt.Sprintf("%s-%d", prefix, f.next)
}

func (f *dispositionTestCloudflare) CreateAccessPolicy(ctx context.Context, in flarecloudflare.AccessPolicyInput) (flarecloudflare.AccessPolicy, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessPolicy{}, err
	}
	return f.fakeAccessResourceCloudflare.CreateAccessPolicy(ctx, in)
}

func (f *dispositionTestCloudflare) DeleteAccessPolicy(ctx context.Context, id string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	return f.fakeAccessResourceCloudflare.DeleteAccessPolicy(ctx, id)
}

func (f *dispositionTestCloudflare) GetAccessPolicy(ctx context.Context, id string) (flarecloudflare.AccessPolicy, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessPolicy{}, err
	}
	pol, err := f.fakeAccessResourceCloudflare.GetAccessPolicy(ctx, id)
	if err != nil {
		return flarecloudflare.AccessPolicy{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return pol, nil
}

func (f *dispositionTestCloudflare) CreateAccessGroup(ctx context.Context, scope flarecloudflare.AccessScope, in flarecloudflare.AccessGroupInput) (flarecloudflare.AccessGroup, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessGroup{}, err
	}
	return f.fakeAccessResourceCloudflare.CreateAccessGroup(ctx, scope, in)
}

func (f *dispositionTestCloudflare) DeleteAccessGroup(ctx context.Context, scope flarecloudflare.AccessScope, id string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	return f.fakeAccessResourceCloudflare.DeleteAccessGroup(ctx, scope, id)
}

func (f *dispositionTestCloudflare) GetAccessGroup(ctx context.Context, scope flarecloudflare.AccessScope, id string) (flarecloudflare.AccessGroup, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessGroup{}, err
	}
	grp, err := f.fakeAccessResourceCloudflare.GetAccessGroup(ctx, scope, id)
	if err != nil {
		return flarecloudflare.AccessGroup{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return grp, nil
}

func (f *dispositionTestCloudflare) CreateIdentityProvider(ctx context.Context, in flarecloudflare.IdentityProviderInput) (flarecloudflare.IdentityProvider, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.IdentityProvider{}, err
	}
	return f.fakeAccessResourceCloudflare.CreateIdentityProvider(ctx, in)
}

func (f *dispositionTestCloudflare) DeleteIdentityProvider(ctx context.Context, id string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	return f.fakeAccessResourceCloudflare.DeleteIdentityProvider(ctx, id)
}

func (f *dispositionTestCloudflare) GetIdentityProvider(ctx context.Context, id string) (flarecloudflare.IdentityProvider, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.IdentityProvider{}, err
	}
	idp, err := f.fakeAccessResourceCloudflare.GetIdentityProvider(ctx, id)
	if err != nil {
		return flarecloudflare.IdentityProvider{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return idp, nil
}

func (f *dispositionTestCloudflare) CreateDevicePostureRule(ctx context.Context, in flarecloudflare.DevicePostureRuleInput) (flarecloudflare.DevicePostureRule, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.DevicePostureRule{}, err
	}
	return f.fakeAccessResourceCloudflare.CreateDevicePostureRule(ctx, in)
}

func (f *dispositionTestCloudflare) DeleteDevicePostureRule(ctx context.Context, id string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	return f.fakeAccessResourceCloudflare.DeleteDevicePostureRule(ctx, id)
}

func (f *dispositionTestCloudflare) CreateServiceToken(ctx context.Context, scope flarecloudflare.AccessScope, in flarecloudflare.ServiceTokenInput) (flarecloudflare.ServiceTokenSecret, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.ServiceTokenSecret{}, err
	}
	return f.fakeAccessResourceCloudflare.CreateServiceToken(ctx, scope, in)
}

func (f *dispositionTestCloudflare) ListServiceTokens(ctx context.Context, scope flarecloudflare.AccessScope) ([]flarecloudflare.ServiceToken, error) {
	if err := f.checkRemoteErr(); err != nil {
		return nil, err
	}
	return f.fakeAccessResourceCloudflare.ListServiceTokens(ctx, scope)
}

func (f *dispositionTestCloudflare) DeleteServiceToken(ctx context.Context, scope flarecloudflare.AccessScope, id string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	return f.fakeAccessResourceCloudflare.DeleteServiceToken(ctx, scope, id)
}

func (f *dispositionTestCloudflare) CreateAccessCustomPage(_ context.Context, in flarecloudflare.AccessCustomPageInput) (flarecloudflare.AccessCustomPage, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessCustomPage{}, err
	}
	id := f.nextLocalID("page")
	f.mu.Lock()
	defer f.mu.Unlock()
	page := fakeCustomPageFromInput(id, in, nil)
	f.pages[id] = page
	return page, nil
}

func (f *dispositionTestCloudflare) GetAccessCustomPage(_ context.Context, id string) (flarecloudflare.AccessCustomPage, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessCustomPage{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	page, ok := f.pages[id]
	if !ok {
		return flarecloudflare.AccessCustomPage{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return page, nil
}

func (f *dispositionTestCloudflare) UpdateAccessCustomPage(_ context.Context, id string, in flarecloudflare.AccessCustomPageInput) (flarecloudflare.AccessCustomPage, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessCustomPage{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	page := fakeCustomPageFromInput(id, in, nil)
	f.pages[id] = page
	return page, nil
}

func (f *dispositionTestCloudflare) ListAccessCustomPages(context.Context) ([]flarecloudflare.AccessCustomPageSummary, error) {
	if err := f.checkRemoteErr(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]flarecloudflare.AccessCustomPageSummary, 0, len(f.pages))
	for _, p := range f.pages {
		out = append(out, p.AccessCustomPageSummary)
	}
	return out, nil
}

func (f *dispositionTestCloudflare) DeleteAccessCustomPage(_ context.Context, id string) (string, error) {
	if err := f.checkRemoteErr(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.pages[id]; !ok {
		return "", &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	delete(f.pages, id)
	return id, nil
}

func (f *dispositionTestCloudflare) CreateAccessInfrastructureTarget(_ context.Context, in flarecloudflare.AccessInfrastructureTargetInput) (flarecloudflare.AccessInfrastructureTarget, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessInfrastructureTarget{}, err
	}
	id := f.nextLocalID("target")
	f.mu.Lock()
	defer f.mu.Unlock()
	target := fakeInfrastructureTarget(id, in)
	f.targets[id] = target
	return target, nil
}

func (f *dispositionTestCloudflare) GetAccessInfrastructureTarget(_ context.Context, id string) (flarecloudflare.AccessInfrastructureTarget, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessInfrastructureTarget{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	target, ok := f.targets[id]
	if !ok {
		return flarecloudflare.AccessInfrastructureTarget{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return target, nil
}

func (f *dispositionTestCloudflare) ListAccessInfrastructureTargets(context.Context) ([]flarecloudflare.AccessInfrastructureTarget, error) {
	if err := f.checkRemoteErr(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]flarecloudflare.AccessInfrastructureTarget, 0, len(f.targets))
	for _, t := range f.targets {
		out = append(out, t)
	}
	return out, nil
}

func (f *dispositionTestCloudflare) UpdateAccessInfrastructureTarget(_ context.Context, id string, in flarecloudflare.AccessInfrastructureTargetInput) (flarecloudflare.AccessInfrastructureTarget, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessInfrastructureTarget{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	target := fakeInfrastructureTarget(id, in)
	f.targets[id] = target
	return target, nil
}

func (f *dispositionTestCloudflare) BulkDeleteAccessInfrastructureTargets(_ context.Context, ids []string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		delete(f.targets, id)
	}
	return nil
}

func (f *dispositionTestCloudflare) CreateAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, in flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessApplicationCreateResult{}, err
	}
	id := f.nextLocalID("app")
	f.mu.Lock()
	defer f.mu.Unlock()
	app := fakeStandaloneApplication(id, in)
	f.apps[id] = app
	return flarecloudflare.AccessApplicationCreateResult{Application: app}, nil
}

func (f *dispositionTestCloudflare) GetAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	app, ok := f.apps[id]
	if !ok {
		return flarecloudflare.AccessApplication{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return app, nil
}

func (f *dispositionTestCloudflare) ListAccessApplications(context.Context, flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	if err := f.checkRemoteErr(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]flarecloudflare.AccessApplication, 0, len(f.apps))
	for _, a := range f.apps {
		out = append(out, a)
	}
	return out, nil
}

func (f *dispositionTestCloudflare) UpdateAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string, in flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	app := fakeStandaloneApplication(id, in)
	f.apps[id] = app
	return app, nil
}

func (f *dispositionTestCloudflare) RevokeAccessApplicationTokens(context.Context, flarecloudflare.AccessScope, string) error {
	return f.checkRemoteErr()
}

func (f *dispositionTestCloudflare) DeleteAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.apps, id)
	return nil
}

func (f *dispositionTestCloudflare) ListAccessTags(context.Context) ([]flarecloudflare.AccessTag, error) {
	if err := f.checkRemoteErr(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]flarecloudflare.AccessTag, 0, len(f.tags))
	for _, tag := range f.tags {
		out = append(out, tag)
	}
	return out, nil
}

func (f *dispositionTestCloudflare) GetAccessTag(_ context.Context, name string) (flarecloudflare.AccessTag, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessTag{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tag, ok := f.tags[name]
	if !ok {
		return flarecloudflare.AccessTag{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return tag, nil
}

func (f *dispositionTestCloudflare) CreateAccessTag(_ context.Context, name string) (flarecloudflare.AccessTag, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.AccessTag{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tag := flarecloudflare.AccessTag{Name: name}
	f.tags[name] = tag
	return tag, nil
}

func (f *dispositionTestCloudflare) CreateDevicePostureIntegration(_ context.Context, in flarecloudflare.DevicePostureIntegrationInput) (flarecloudflare.DevicePostureIntegration, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.DevicePostureIntegration{}, err
	}
	id := f.nextLocalID("integration")
	f.mu.Lock()
	defer f.mu.Unlock()
	item := fakeDevicePostureIntegration(id, in)
	f.integrations[id] = item
	return item, nil
}

func (f *dispositionTestCloudflare) GetDevicePostureIntegration(_ context.Context, id string) (flarecloudflare.DevicePostureIntegration, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.DevicePostureIntegration{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.integrations[id]
	if !ok {
		return flarecloudflare.DevicePostureIntegration{}, &cloudflaresdk.Error{StatusCode: http.StatusNotFound}
	}
	return item, nil
}

func (f *dispositionTestCloudflare) UpdateDevicePostureIntegration(_ context.Context, id string, in flarecloudflare.DevicePostureIntegrationInput) (flarecloudflare.DevicePostureIntegration, error) {
	if err := f.checkRemoteErr(); err != nil {
		return flarecloudflare.DevicePostureIntegration{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	item := fakeDevicePostureIntegration(id, in)
	f.integrations[id] = item
	return item, nil
}

func (f *dispositionTestCloudflare) ListDevicePostureIntegrations(context.Context) ([]flarecloudflare.DevicePostureIntegration, error) {
	if err := f.checkRemoteErr(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]flarecloudflare.DevicePostureIntegration, 0, len(f.integrations))
	for _, item := range f.integrations {
		out = append(out, item)
	}
	return out, nil
}

func (f *dispositionTestCloudflare) DeleteDevicePostureIntegration(_ context.Context, id string) error {
	if err := f.checkRemoteErr(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.integrations, id)
	return nil
}

type accessControllerSpec struct {
	name          string
	finalizer     string
	newObject     func(accountName string, withFinalizer bool) client.Object
	newDeleting   func(accountName string, zoneID string, appliedAccountID string) client.Object
	setAccountRef func(obj client.Object, accountName string)
	newReconciler func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler
	conditions    func(obj client.Object) []metav1.Condition
	seedRemote    func(cf *dispositionTestCloudflare)
}

func allAccessControllerSpecs() []accessControllerSpec {
	const (
		ns        = "tenant-a"
		accountID = "0123456789abcdef0123456789abcdef"
		objName   = "item"
		remoteID  = "remote-1"
	)
	return []accessControllerSpec{
		{
			name:      "AccessPolicy",
			finalizer: v1alpha1.AccessPolicyFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.AccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1},
					Spec: v1alpha1.AccessPolicySpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Name:             objName,
						Decision:         v1alpha1.AccessPolicyDecisionAllow,
						Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.AccessPolicyFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, _, _ string) client.Object {
				return &v1alpha1.AccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1, Finalizers: []string{v1alpha1.AccessPolicyFinalizer}},
					Spec: v1alpha1.AccessPolicySpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Name:           objName,
						Decision:       v1alpha1.AccessPolicyDecisionAllow,
						Include:        []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.AccessPolicyStatus{PolicyID: remoteID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.AccessPolicy).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &AccessPolicyReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition { return obj.(*v1alpha1.AccessPolicy).Status.Conditions },
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.policies[remoteID] = flarecloudflare.AccessPolicy{ID: remoteID, Name: objName}
			},
		},
		{
			name:      "AccessGroup",
			finalizer: v1alpha1.AccessGroupFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.AccessGroup{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1},
					Spec: v1alpha1.AccessGroupSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Name:             objName,
						Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.AccessGroupFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, zoneID, appliedAccountID string) client.Object {
				return &v1alpha1.AccessGroup{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
					Spec: v1alpha1.AccessGroupSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Name:           objName,
						Include:        []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.AccessGroupStatus{GroupID: remoteID, ZoneID: zoneID, AppliedAccountID: appliedAccountID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.AccessGroup).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &AccessGroupReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition { return obj.(*v1alpha1.AccessGroup).Status.Conditions },
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.groups[remoteID] = flarecloudflare.AccessGroup{ID: remoteID, Name: objName}
			},
		},
		{
			name:      "AccessCustomPage",
			finalizer: v1alpha1.AccessCustomPageFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.AccessCustomPage{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1},
					Spec: v1alpha1.AccessCustomPageSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Name:             objName,
						Type:             v1alpha1.AccessCustomPageTypeForbidden,
						HTML:             "<main>denied</main>",
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.AccessCustomPageFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, _, _ string) client.Object {
				return &v1alpha1.AccessCustomPage{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1, Finalizers: []string{v1alpha1.AccessCustomPageFinalizer}},
					Spec: v1alpha1.AccessCustomPageSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Name:           objName,
						Type:           v1alpha1.AccessCustomPageTypeForbidden,
						HTML:           "<main>denied</main>",
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.AccessCustomPageStatus{CustomPageID: remoteID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.AccessCustomPage).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &AccessCustomPageReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition { return obj.(*v1alpha1.AccessCustomPage).Status.Conditions },
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.pages[remoteID] = flarecloudflare.AccessCustomPage{AccessCustomPageSummary: flarecloudflare.AccessCustomPageSummary{ID: remoteID, Name: objName}}
			},
		},
		{
			name:      "AccessInfrastructureTarget",
			finalizer: v1alpha1.AccessInfrastructureTargetFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.AccessInfrastructureTarget{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1},
					Spec: v1alpha1.AccessInfrastructureTargetSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Hostname:         "db-1",
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						IP: v1alpha1.AccessInfrastructureTargetIP{
							IPV4: &v1alpha1.AccessInfrastructureTargetIPv4Address{IPAddr: "192.0.2.10", VirtualNetworkID: "vnet-1"},
						},
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.AccessInfrastructureTargetFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, _, _ string) client.Object {
				return &v1alpha1.AccessInfrastructureTarget{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1, Finalizers: []string{v1alpha1.AccessInfrastructureTargetFinalizer}},
					Spec: v1alpha1.AccessInfrastructureTargetSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Hostname:       "db-1",
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
						IP: v1alpha1.AccessInfrastructureTargetIP{
							IPV4: &v1alpha1.AccessInfrastructureTargetIPv4Address{IPAddr: "192.0.2.10", VirtualNetworkID: "vnet-1"},
						},
					},
					Status: v1alpha1.AccessInfrastructureTargetStatus{TargetID: remoteID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.AccessInfrastructureTarget).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				// Leave APIReader nil in unit fixtures so Secret RV lag exercises the cached reader path cleanly.
				return &AccessInfrastructureTargetReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition {
				return obj.(*v1alpha1.AccessInfrastructureTarget).Status.Conditions
			},
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.targets[remoteID] = flarecloudflare.AccessInfrastructureTarget{ID: remoteID, Hostname: "db-1"}
			},
		},
		{
			name:      "AccessStandaloneApplication",
			finalizer: v1alpha1.AccessStandaloneApplicationFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.AccessStandaloneApplication{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, UID: types.UID("standalone-uid"), Generation: 1},
					Spec: v1alpha1.AccessStandaloneApplicationSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
						Application:      v1alpha1.AccessApplicationSettings{Name: objName},
						Bookmark:         &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://bm.example.com"},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.AccessStandaloneApplicationFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, zoneID, _ string) client.Object {
				return &v1alpha1.AccessStandaloneApplication{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, UID: types.UID("standalone-uid"), Generation: 1, Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer}},
					Spec: v1alpha1.AccessStandaloneApplicationSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Type:           v1alpha1.AccessStandaloneApplicationTypeBookmark,
						Application:    v1alpha1.AccessApplicationSettings{Name: objName},
						Bookmark:       &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://bm.example.com"},
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.AccessStandaloneApplicationStatus{ApplicationID: remoteID, ZoneID: zoneID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.AccessStandaloneApplication).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &AccessStandaloneApplicationReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition {
				return obj.(*v1alpha1.AccessStandaloneApplication).Status.Conditions
			},
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.apps[remoteID] = flarecloudflare.AccessApplication{ID: remoteID, Name: objName}
			},
		},
		{
			name:      "DevicePostureIntegration",
			finalizer: v1alpha1.DevicePostureIntegrationFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.DevicePostureIntegration{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1},
					Spec: v1alpha1.DevicePostureIntegrationSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Name:             "Managed Kolide",
						Type:             v1alpha1.DevicePostureIntegrationTypeKolide,
						Interval:         "1h",
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
						Config: v1alpha1.DevicePostureIntegrationConfig{
							ClientID:        "kolide-client",
							ClientSecretRef: &v1alpha1.DevicePostureIntegrationSecretReference{Name: "integration-secret", Key: "client-secret"},
						},
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.DevicePostureIntegrationFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, _, _ string) client.Object {
				return &v1alpha1.DevicePostureIntegration{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1, Finalizers: []string{v1alpha1.DevicePostureIntegrationFinalizer}},
					Spec: v1alpha1.DevicePostureIntegrationSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Name:           "Managed Kolide",
						Type:           v1alpha1.DevicePostureIntegrationTypeKolide,
						Interval:       "1h",
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
						Config: v1alpha1.DevicePostureIntegrationConfig{
							ClientID:        "kolide-client",
							ClientSecretRef: &v1alpha1.DevicePostureIntegrationSecretReference{Name: "integration-secret", Key: "client-secret"},
						},
					},
					Status: v1alpha1.DevicePostureIntegrationStatus{IntegrationID: remoteID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.DevicePostureIntegration).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &DevicePostureIntegrationReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition {
				return obj.(*v1alpha1.DevicePostureIntegration).Status.Conditions
			},
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.integrations[remoteID] = flarecloudflare.DevicePostureIntegration{ID: remoteID, Name: "Managed Kolide"}
			},
		},
		{
			name:      "DevicePostureRule",
			finalizer: v1alpha1.DevicePostureRuleFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.DevicePostureRule{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1},
					Spec: v1alpha1.DevicePostureRuleSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Name:             objName,
						Type:             v1alpha1.DevicePostureRuleTypeWARP,
						Match:            []v1alpha1.DevicePostureMatch{{Platform: v1alpha1.DevicePosturePlatformWindows}},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.DevicePostureRuleFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, _, _ string) client.Object {
				return &v1alpha1.DevicePostureRule{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1, Finalizers: []string{v1alpha1.DevicePostureRuleFinalizer}},
					Spec: v1alpha1.DevicePostureRuleSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Name:           objName,
						Type:           v1alpha1.DevicePostureRuleTypeWARP,
						Match:          []v1alpha1.DevicePostureMatch{{Platform: v1alpha1.DevicePosturePlatformWindows}},
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.DevicePostureRuleStatus{RuleID: remoteID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.DevicePostureRule).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &DevicePostureRuleReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition { return obj.(*v1alpha1.DevicePostureRule).Status.Conditions },
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.posture[remoteID] = flarecloudflare.DevicePostureRule{ID: remoteID, Name: objName}
			},
		},
		{
			name:      "ServiceToken",
			finalizer: v1alpha1.ServiceTokenFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.ServiceToken{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, UID: types.UID("token-uid"), Generation: 1},
					Spec: v1alpha1.ServiceTokenSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Name:             objName,
						Enabled:          true,
						Duration:         "8760h",
						SecretRef:        corev1.LocalObjectReference{Name: "issued-token"},
						Rotation:         v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "24h"},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.ServiceTokenFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, zoneID, appliedAccountID string) client.Object {
				return &v1alpha1.ServiceToken{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, UID: types.UID("token-uid"), Generation: 1, Finalizers: []string{v1alpha1.ServiceTokenFinalizer}},
					Spec: v1alpha1.ServiceTokenSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Name:           objName,
						Enabled:        true,
						Duration:       "8760h",
						SecretRef:      corev1.LocalObjectReference{Name: "issued-token"},
						Rotation:       v1alpha1.ServiceTokenRotationSpec{Mode: v1alpha1.ServiceTokenRotationManual, GraceDuration: "24h"},
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.ServiceTokenStatus{TokenID: remoteID, ZoneID: zoneID, AppliedAccountID: appliedAccountID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.ServiceToken).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &ServiceTokenReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition { return obj.(*v1alpha1.ServiceToken).Status.Conditions },
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.tokens[remoteID] = flarecloudflare.ServiceToken{ID: remoteID, ClientID: "client-1", Name: objName}
			},
		},
		{
			name:      "IdentityProvider",
			finalizer: v1alpha1.IdentityProviderFinalizer,
			newObject: func(accountName string, withFinalizer bool) client.Object {
				obj := &v1alpha1.IdentityProvider{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1},
					Spec: v1alpha1.IdentityProviderSpec{
						AccountRef:       corev1.LocalObjectReference{Name: accountName},
						Name:             objName,
						Type:             v1alpha1.IdentityProviderTypeOneTimePIN,
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				if withFinalizer {
					obj.Finalizers = []string{v1alpha1.IdentityProviderFinalizer}
				}
				return obj
			},
			newDeleting: func(accountName, _, _ string) client.Object {
				return &v1alpha1.IdentityProvider{
					ObjectMeta: metav1.ObjectMeta{Name: objName, Namespace: ns, Generation: 1, Finalizers: []string{v1alpha1.IdentityProviderFinalizer}},
					Spec: v1alpha1.IdentityProviderSpec{
						AccountRef:     corev1.LocalObjectReference{Name: accountName},
						Name:           objName,
						Type:           v1alpha1.IdentityProviderTypeOneTimePIN,
						DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
					Status: v1alpha1.IdentityProviderStatus{IDPID: remoteID, OwnershipVerified: true},
				}
			},
			setAccountRef: func(obj client.Object, accountName string) {
				obj.(*v1alpha1.IdentityProvider).Spec.AccountRef.Name = accountName
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, cf *dispositionTestCloudflare, now func() time.Time) reconcile.Reconciler {
				return &IdentityProviderReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: now}
			},
			conditions: func(obj client.Object) []metav1.Condition { return obj.(*v1alpha1.IdentityProvider).Status.Conditions },
			seedRemote: func(cf *dispositionTestCloudflare) {
				cf.providers[remoteID] = flarecloudflare.IdentityProvider{ID: remoteID, Name: objName, Type: v1alpha1.IdentityProviderTypeOneTimePIN}
			},
		},
	}
}

func dispositionScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func dispositionAccount(name, secretRV string, ready bool, platformObjects v1alpha1.GrantPermission) *v1alpha1.CloudflareAccount {
	acceptedStatus := metav1.ConditionTrue
	acceptedReason := "Accepted"
	credStatus := metav1.ConditionTrue
	credReason := "Valid"
	if !ready {
		acceptedStatus = metav1.ConditionFalse
		acceptedReason = "CredentialsInvalid"
		credStatus = metav1.ConditionFalse
		credReason = "InvalidCredentials"
	}
	return &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: "0123456789abcdef0123456789abcdef",
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{
					Namespace: "tenant-a",
					Name:      "api-token",
					Key:       "token",
				},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				Hostnames:         []string{"*"},
				Zones:             []string{"*"},
				Exposures:         []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				PlatformObjects:   platformObjects,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{
				AccountID:             "0123456789abcdef0123456789abcdef",
				SecretResourceVersion: secretRV,
				Zones:                 []v1alpha1.CloudflareVerifiedZone{{ID: "zone-a", Name: "a.example.com"}},
			},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: acceptedStatus, Reason: acceptedReason, LastTransitionTime: metav1.Now()},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: credStatus, Reason: credReason, LastTransitionTime: metav1.Now()},
			},
		},
	}
}

func dispositionBaseObjects(account *v1alpha1.CloudflareAccount, tokenSecret *corev1.Secret) []client.Object {
	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("cluster-1")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: map[string]string{"tenant": "true"}}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "integration-secret", Namespace: "tenant-a"},
			Data:       map[string][]byte{"client-secret": []byte("kolide-secret")},
		},
	}
	if tokenSecret != nil {
		objs = append(objs, tokenSecret)
	}
	if account != nil {
		objs = append(objs, account)
	}
	return objs
}

func allStatusSubresources() []client.Object {
	return []client.Object{
		&v1alpha1.AccessPolicy{},
		&v1alpha1.AccessGroup{},
		&v1alpha1.AccessCustomPage{},
		&v1alpha1.AccessInfrastructureTarget{},
		&v1alpha1.AccessStandaloneApplication{},
		&v1alpha1.DevicePostureIntegration{},
		&v1alpha1.DevicePostureRule{},
		&v1alpha1.ServiceToken{},
		&v1alpha1.IdentityProvider{},
		&v1alpha1.CloudflareAccount{},
	}
}

func TestAccessControllersActiveErrorDispositionMatrix(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

	for _, spec := range allAccessControllerSpecs() {
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			cases := []struct {
				name        string
				account     *v1alpha1.CloudflareAccount
				accountRef  string
				wantReason  string
				wantReady   metav1.ConditionStatus
				wantCFCalls int
			}{
				{
					name:        "healthy_control",
					account:     dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed),
					accountRef:  "account",
					wantReason:  "Ready",
					wantReady:   metav1.ConditionTrue,
					wantCFCalls: 1,
				},
				{
					name:        "ref_not_permitted",
					account:     dispositionAccount("account", "10", true, v1alpha1.GrantPermissionDenied),
					accountRef:  "account",
					wantReason:  "RefNotPermitted",
					wantReady:   metav1.ConditionFalse,
					wantCFCalls: 0,
				},
				{
					name:        "account_not_ready",
					account:     dispositionAccount("account", "10", false, v1alpha1.GrantPermissionAllowed),
					accountRef:  "account",
					wantReason:  "Pending",
					wantReady:   metav1.ConditionFalse,
					wantCFCalls: 0,
				},
				{
					name:        "account_not_found",
					account:     nil,
					accountRef:  "missing-account",
					wantReason:  "Pending",
					wantReady:   metav1.ConditionFalse,
					wantCFCalls: 0,
				},
				{
					name:        "empty_account_ref",
					account:     dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed),
					accountRef:  "",
					wantReason:  "InvalidAccountRef",
					wantReady:   metav1.ConditionFalse,
					wantCFCalls: 0,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					cf := newDispositionTestCloudflare()
					tokenSecret := &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
						Data:       map[string][]byte{"token": []byte("api-token")},
					}
					obj := spec.newObject(tc.accountRef, true)
					objs := append(dispositionBaseObjects(tc.account, tokenSecret), obj)
					kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).WithObjects(objs...).Build()
					reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return now })

					req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
					res, err := reconciler.Reconcile(ctx, req)
					if err != nil {
						t.Fatalf("Reconcile() error = %v, want nil", err)
					}
					if res.RequeueAfter != 0 && tc.wantReady != metav1.ConditionTrue {
						t.Fatalf("Reconcile() RequeueAfter = %v, want 0", res.RequeueAfter)
					}
					cf.mu.Lock()
					gotCalls := cf.clientCalls
					cf.mu.Unlock()
					if gotCalls != tc.wantCFCalls {
						t.Fatalf("Cloudflare client calls = %d, want %d", gotCalls, tc.wantCFCalls)
					}

					stored := spec.newObject(tc.accountRef, true)
					if getErr := kube.Get(ctx, req.NamespacedName, stored); getErr != nil {
						t.Fatal(getErr)
					}
					conds := spec.conditions(stored)
					for _, condType := range []string{"Accepted", "Ready"} {
						cond := meta.FindStatusCondition(conds, condType)
						if cond == nil || cond.Status != tc.wantReady || cond.Reason != tc.wantReason {
							t.Fatalf("%s condition = %#v, want Status=%s Reason=%s", condType, cond, tc.wantReady, tc.wantReason)
						}
					}
				})
			}
		})
	}
}

func TestAccessControllersSecretLagPollsWithoutError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

	for _, spec := range allAccessControllerSpecs() {
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			cases := []struct {
				name        string
				tokenSecret *corev1.Secret
			}{
				{
					name:        "secret_missing",
					tokenSecret: nil,
				},
				{
					name: "secret_rv_mismatch",
					tokenSecret: &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "9"},
						Data:       map[string][]byte{"token": []byte("api-token")},
					},
				},
				{
					name: "secret_empty_key",
					tokenSecret: &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
						Data:       map[string][]byte{"token": {}},
					},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					cf := newDispositionTestCloudflare()
					account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
					obj := spec.newObject("account", true)
					objs := append(dispositionBaseObjects(account, tc.tokenSecret), obj)
					kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).WithObjects(objs...).Build()
					reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return now })

					req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
					res, err := reconciler.Reconcile(ctx, req)
					if err != nil {
						t.Fatalf("Reconcile() error = %v, want nil", err)
					}
					if res.RequeueAfter != accessApplicationRequeue {
						t.Fatalf("Reconcile() RequeueAfter = %v, want %v", res.RequeueAfter, accessApplicationRequeue)
					}
					cf.mu.Lock()
					gotCalls := cf.clientCalls
					cf.mu.Unlock()
					if gotCalls != 0 {
						t.Fatalf("Cloudflare client calls = %d, want 0", gotCalls)
					}

					stored := spec.newObject("account", true)
					if getErr := kube.Get(ctx, req.NamespacedName, stored); getErr != nil {
						t.Fatal(getErr)
					}
					accepted := meta.FindStatusCondition(spec.conditions(stored), "Accepted")
					if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "Pending" {
						t.Fatalf("Accepted = %#v, want False/Pending", accepted)
					}

					// Restore verified Secret and prove immediate convergence on next reconcile.
					restored := &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a"},
						Data:       map[string][]byte{"token": []byte("api-token")},
					}
					var syncedRV string
					if tc.tokenSecret == nil {
						if err := kube.Create(ctx, restored); err != nil {
							t.Fatal(err)
						}
						syncedRV = restored.ResourceVersion
					} else {
						var currentSecret corev1.Secret
						if err := kube.Get(ctx, client.ObjectKeyFromObject(restored), &currentSecret); err != nil {
							t.Fatal(err)
						}
						currentSecret.Data = map[string][]byte{"token": []byte("api-token")}
						if err := kube.Update(ctx, &currentSecret); err != nil {
							t.Fatal(err)
						}
						syncedRV = currentSecret.ResourceVersion
					}
					var curAccount v1alpha1.CloudflareAccount
					if err := kube.Get(ctx, types.NamespacedName{Name: "account"}, &curAccount); err != nil {
						t.Fatal(err)
					}
					curAccount.Status.Verified.SecretResourceVersion = syncedRV
					if err := kube.Status().Update(ctx, &curAccount); err != nil {
						t.Fatal(err)
					}

					if _, err := reconciler.Reconcile(ctx, req); err != nil {
						t.Fatalf("recovery Reconcile() error = %v", err)
					}
					if getErr := kube.Get(ctx, req.NamespacedName, stored); getErr != nil {
						t.Fatal(getErr)
					}
					ready := meta.FindStatusCondition(spec.conditions(stored), "Ready")
					if ready == nil || ready.Status != metav1.ConditionTrue {
						t.Fatalf("Ready after Secret recovery = %#v, want True", ready)
					}
				})
			}
		})
	}
}

func TestAccessControllersDeleteDispositionAndCleanupReasons(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

	for _, spec := range allAccessControllerSpecs() {
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			cases := []struct {
				name              string
				account           *v1alpha1.CloudflareAccount
				accountRef        string
				tokenSecret       *corev1.Secret
				zoneID            string
				appliedAccountID  string
				wantRequeue       time.Duration
				wantReason        string
				wantZeroSecretGet bool
			}{
				{
					name:       "ref_not_permitted",
					account:    dispositionAccount("account", "10", true, v1alpha1.GrantPermissionDenied),
					accountRef: "account",
					tokenSecret: &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
						Data:       map[string][]byte{"token": []byte("api-token")},
					},
					wantReason:        "RefNotPermitted",
					wantZeroSecretGet: true,
				},
				{
					name:       "account_not_ready",
					account:    dispositionAccount("account", "10", false, v1alpha1.GrantPermissionAllowed),
					accountRef: "account",
					tokenSecret: &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
						Data:       map[string][]byte{"token": []byte("api-token")},
					},
					wantReason:        "AccountUnavailable",
					wantZeroSecretGet: true,
				},
				{
					name:              "account_not_found",
					account:           nil,
					accountRef:        "missing-account",
					wantReason:        "Pending",
					wantZeroSecretGet: true,
				},
				{
					name:       "secret_lag",
					account:    dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed),
					accountRef: "account",
					tokenSecret: &corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "9"},
						Data:       map[string][]byte{"token": []byte("api-token")},
					},
					wantRequeue: accessApplicationRequeue,
					wantReason:  "AccountUnavailable",
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					cf := newDispositionTestCloudflare()
					spec.seedRemote(cf)
					obj := spec.newDeleting(tc.accountRef, tc.zoneID, tc.appliedAccountID)
					objs := append(dispositionBaseObjects(tc.account, tc.tokenSecret), obj)

					var secretGets atomic.Int32
					kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
						WithInterceptorFuncs(interceptor.Funcs{
							Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, out client.Object, opts ...client.GetOption) error {
								if _, isSecret := out.(*corev1.Secret); isSecret && key.Name == "api-token" {
									secretGets.Add(1)
								}
								return c.Get(ctx, key, out, opts...)
							},
						}).WithObjects(objs...).Build()

					if err := kube.Delete(ctx, obj); err != nil {
						t.Fatal(err)
					}

					reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return now })
					req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
					res, err := reconciler.Reconcile(ctx, req)
					if err != nil {
						t.Fatalf("delete Reconcile() error = %v, want nil", err)
					}
					if res.RequeueAfter != tc.wantRequeue {
						t.Fatalf("delete Reconcile() RequeueAfter = %v, want %v", res.RequeueAfter, tc.wantRequeue)
					}
					if cf.remoteCalls.Load() != 0 {
						t.Fatalf("remote API calls during blocked delete = %d, want 0", cf.remoteCalls.Load())
					}
					if tc.wantZeroSecretGet && secretGets.Load() != 0 {
						t.Fatalf("Secret gets during pre-read gate = %d, want 0", secretGets.Load())
					}

					stored := spec.newDeleting(tc.accountRef, tc.zoneID, tc.appliedAccountID)
					if err := kube.Get(ctx, req.NamespacedName, stored); err != nil {
						t.Fatal(err)
					}
					if !controllerutil.ContainsFinalizer(stored, spec.finalizer) {
						t.Fatalf("finalizer %q was removed during blocked delete", spec.finalizer)
					}
					blocked := meta.FindStatusCondition(spec.conditions(stored), "CleanupBlocked")
					if blocked == nil || blocked.Status != metav1.ConditionTrue || blocked.Reason != tc.wantReason {
						t.Fatalf("CleanupBlocked = %#v, want True/%s", blocked, tc.wantReason)
					}
					ready := meta.FindStatusCondition(spec.conditions(stored), "Ready")
					if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "CleanupBlocked" {
						t.Fatalf("Ready = %#v, want False/CleanupBlocked", ready)
					}
				})
			}

			// Verify unblocking delete removes remote resource and finalizer.
			t.Run("recovers_and_finalizes", func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				spec.seedRemote(cf)
				account := dispositionAccount("account", "10", false, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				obj := spec.newDeleting("account", "", "")
				objs := append(dispositionBaseObjects(account, tokenSecret), obj)
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).WithObjects(objs...).Build()
				if err := kube.Delete(ctx, obj); err != nil {
					t.Fatal(err)
				}
				reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return now })
				req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
				if res, err := reconciler.Reconcile(ctx, req); err != nil || res.RequeueAfter != 0 {
					t.Fatalf("blocked delete = (%v, %v), want (0, nil)", res, err)
				}

				// Recover CloudflareAccount.
				var curAccount v1alpha1.CloudflareAccount
				if err := kube.Get(ctx, types.NamespacedName{Name: "account"}, &curAccount); err != nil {
					t.Fatal(err)
				}
				curAccount.Status = dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed).Status
				if err := kube.Status().Update(ctx, &curAccount); err != nil {
					t.Fatal(err)
				}

				if _, err := reconciler.Reconcile(ctx, req); err != nil {
					t.Fatalf("recovered delete Reconcile() error = %v", err)
				}
				stored := spec.newDeleting("account", "", "")
				if err := kube.Get(ctx, req.NamespacedName, stored); !apierrors.IsNotFound(err) {
					t.Fatalf("expected object finalized and deleted, got err=%v finalizers=%v", err, stored.GetFinalizers())
				}
			})
		})
	}
}

func TestAccessControllersTransientErrorsStillRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

	for _, spec := range allAccessControllerSpecs() {
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			t.Run("k8s_apiserver_500_retries", func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				obj := spec.newObject("account", true)
				objs := append(dispositionBaseObjects(account, tokenSecret), obj)
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithInterceptorFuncs(interceptor.Funcs{
						Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, out client.Object, opts ...client.GetOption) error {
							if _, isAccount := out.(*v1alpha1.CloudflareAccount); isAccount {
								return apierrors.NewInternalError(errors.New("apiserver timeout"))
							}
							return c.Get(ctx, key, out, opts...)
						},
					}).WithObjects(objs...).Build()

				reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return now })
				if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}); err == nil {
					t.Fatal("expected transient K8s API error to return err != nil")
				}
			})

			t.Run("cloudflare_remote_500_retries_on_active_and_delete", func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				cf.setRemoteErr(errors.New("cloudflare 500"))
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}

				obj := spec.newObject("account", true)
				objs := append(dispositionBaseObjects(account, tokenSecret), obj)
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).WithObjects(objs...).Build()
				reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return now })
				if _, err := reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}); err == nil {
					t.Fatal("expected remote CF error on active reconcile to return err != nil")
				}

				delObj := spec.newDeleting("account", "", "")
				delObjs := append(dispositionBaseObjects(account, tokenSecret), delObj)
				delKube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).WithObjects(delObjs...).Build()
				if err := delKube.Delete(ctx, delObj); err != nil {
					t.Fatal(err)
				}
				delReconciler := spec.newReconciler(delKube, scheme, cf, func() time.Time { return now })
				if _, err := delReconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(delObj)}); err == nil {
					t.Fatal("expected remote CF error on delete reconcile to return err != nil")
				}
				stored := spec.newDeleting("account", "", "")
				if err := delKube.Get(ctx, client.ObjectKeyFromObject(delObj), stored); err != nil {
					t.Fatal(err)
				}
				if !controllerutil.ContainsFinalizer(stored, spec.finalizer) {
					t.Fatalf("finalizer %q was removed on remote delete error", spec.finalizer)
				}
			})
		})
	}
}

func TestAccessControllersPropagateStatusPatchErrorOnClassifiedErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

	for _, spec := range allAccessControllerSpecs() {
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			cf := newDispositionTestCloudflare()
			account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionDenied)
			tokenSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
				Data:       map[string][]byte{"token": []byte("api-token")},
			}
			obj := spec.newObject("account", true)
			objs := append(dispositionBaseObjects(account, tokenSecret), obj)

			var failPatch atomic.Bool
			failPatch.Store(true)
			injectedPatchErr := apierrors.NewInternalError(errors.New("status patch failed"))
			kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
				WithInterceptorFuncs(interceptor.Funcs{
					SubResourcePatch: func(ctx context.Context, c client.Client, sub string, object client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
						if sub == "status" && failPatch.Load() {
							return injectedPatchErr
						}
						return c.SubResource(sub).Patch(ctx, object, patch, opts...)
					},
				}).WithObjects(objs...).Build()

			reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return now })
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
			_, err := reconciler.Reconcile(ctx, req)
			if !errors.Is(err, injectedPatchErr) {
				t.Fatalf("Reconcile() error = %v, want injected status patch error %v", err, injectedPatchErr)
			}

			// Retry after transient status patch fault clears: writes status and returns nil.
			failPatch.Store(false)
			res, err := reconciler.Reconcile(ctx, req)
			if err != nil || res.RequeueAfter != 0 {
				t.Fatalf("second Reconcile() = (%v, %v), want (0, nil)", res, err)
			}
			stored := spec.newObject("account", true)
			if err := kube.Get(ctx, req.NamespacedName, stored); err != nil {
				t.Fatal(err)
			}
			accepted := meta.FindStatusCondition(spec.conditions(stored), "Accepted")
			if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "RefNotPermitted" {
				t.Fatalf("Accepted = %#v, want False/RefNotPermitted", accepted)
			}
		})
	}
}

func TestAccessStaticValidationAndConflictReturnNil(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

	t.Run("AccessCustomPage_invalid_spec_and_observeonly", func(t *testing.T) {
		t.Parallel()
		cf := newDispositionTestCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		page := &v1alpha1.AccessCustomPage{
			ObjectMeta: metav1.ObjectMeta{Name: "invalid-page", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessCustomPageFinalizer}},
			Spec: v1alpha1.AccessCustomPageSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Name:             "page",
				Type:             v1alpha1.AccessCustomPageTypeForbidden,
				HTML:             "<main>ok</main>",
				ManagementPolicy: v1alpha1.ManagementPolicyObserveOnly,
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), page)...).Build()
		r := &AccessCustomPageReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(page)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("Reconcile() = (%v, %v), want (0, nil)", res, err)
		}
		var stored v1alpha1.AccessCustomPage
		if err := kube.Get(ctx, client.ObjectKeyFromObject(page), &stored); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(stored.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "Invalid" {
			t.Fatalf("Accepted = %#v, want Invalid", cond)
		}
		if cf.remoteCalls.Load() != 0 {
			t.Fatalf("remoteCalls = %d, want 0", cf.remoteCalls.Load())
		}
	})

	t.Run("AccessInfrastructureTarget_observeonly_and_vnet_ref_not_permitted", func(t *testing.T) {
		t.Parallel()
		cf := newDispositionTestCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		deniedNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "denied-vnet-ns"}}
		vnet := &v1alpha1.VirtualNetwork{ObjectMeta: metav1.ObjectMeta{Name: "vnet", Namespace: "denied-vnet-ns"}}
		target := &v1alpha1.AccessInfrastructureTarget{
			ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessInfrastructureTargetFinalizer}},
			Spec: v1alpha1.AccessInfrastructureTargetSpec{
				AccountRef: corev1.LocalObjectReference{Name: "account"},
				Hostname:   "db-1",
				IP: v1alpha1.AccessInfrastructureTargetIP{
					IPV4: &v1alpha1.AccessInfrastructureTargetIPv4Address{
						IPAddr:            "192.0.2.10",
						VirtualNetworkRef: &v1alpha1.NamespacedLocalObjectReference{Namespace: "denied-vnet-ns", Name: "vnet"},
					},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), deniedNS, vnet, target)...).Build()
		r := &AccessInfrastructureTargetReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(target)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("Reconcile() = (%v, %v), want (0, nil)", res, err)
		}
		var stored v1alpha1.AccessInfrastructureTarget
		if err := kube.Get(ctx, client.ObjectKeyFromObject(target), &stored); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(stored.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "RefNotPermitted" {
			t.Fatalf("Accepted = %#v, want RefNotPermitted", cond)
		}
		if cf.remoteCalls.Load() != 0 {
			t.Fatalf("remoteCalls = %d, want 0", cf.remoteCalls.Load())
		}
	})

	t.Run("AccessStandaloneApplication_unverified_zone_and_observeonly", func(t *testing.T) {
		t.Parallel()
		cf := newDispositionTestCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		app := &v1alpha1.AccessStandaloneApplication{
			ObjectMeta: metav1.ObjectMeta{Name: "bm", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer}},
			Spec: v1alpha1.AccessStandaloneApplicationSpec{
				AccountRef:  corev1.LocalObjectReference{Name: "account"},
				Zone:        "unverified.example.com",
				Type:        v1alpha1.AccessStandaloneApplicationTypeBookmark,
				Application: v1alpha1.AccessApplicationSettings{Name: "bm"},
				Bookmark:    &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://bm.example.com"},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
			WithObjects(append(dispositionBaseObjects(account, tokenSecret), app)...).Build()
		r := &AccessStandaloneApplicationReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		if err != nil || res.RequeueAfter != 0 {
			t.Fatalf("Reconcile() = (%v, %v), want (0, nil)", res, err)
		}
		var stored v1alpha1.AccessStandaloneApplication
		if err := kube.Get(ctx, client.ObjectKeyFromObject(app), &stored); err != nil {
			t.Fatal(err)
		}
		if cond := meta.FindStatusCondition(stored.Status.Conditions, "Accepted"); cond == nil || cond.Reason != "Invalid" {
			t.Fatalf("Accepted = %#v, want Invalid", cond)
		}
		if cf.remoteCalls.Load() != 0 {
			t.Fatalf("remoteCalls = %d, want 0", cf.remoteCalls.Load())
		}
	})
}

func TestAccessControllersNoOpStatusPatchAvoidsChurn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)

	for _, spec := range allAccessControllerSpecs() {
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			cf := newDispositionTestCloudflare()
			account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionDenied)
			tokenSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
				Data:       map[string][]byte{"token": []byte("api-token")},
			}
			obj := spec.newObject("account", true)
			objs := append(dispositionBaseObjects(account, tokenSecret), obj)

			var statusPatches atomic.Int32
			kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
				WithInterceptorFuncs(interceptor.Funcs{
					SubResourcePatch: func(ctx context.Context, c client.Client, sub string, object client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
						if sub == "status" {
							statusPatches.Add(1)
						}
						return c.SubResource(sub).Patch(ctx, object, patch, opts...)
					},
				}).WithObjects(objs...).Build()

			currentNow := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)
			reconciler := spec.newReconciler(kube, scheme, cf, func() time.Time { return currentNow })
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}

			if _, err := reconciler.Reconcile(ctx, req); err != nil {
				t.Fatalf("first Reconcile() error = %v", err)
			}
			if got := statusPatches.Load(); got != 1 {
				t.Fatalf("status patches after first reconcile = %d, want 1", got)
			}

			first := spec.newObject("account", true)
			if err := kube.Get(ctx, req.NamespacedName, first); err != nil {
				t.Fatal(err)
			}
			firstCond := meta.FindStatusCondition(spec.conditions(first), "Accepted")
			if firstCond == nil {
				t.Fatal("missing Accepted condition after first reconcile")
			}

			// Advance clock and reconcile unchanged RefNotPermitted state again.
			currentNow = currentNow.Add(time.Minute)
			statusPatches.Store(0)
			if _, err := reconciler.Reconcile(ctx, req); err != nil {
				t.Fatalf("second Reconcile() error = %v", err)
			}
			if got := statusPatches.Load(); got != 0 {
				t.Fatalf("status patches on unchanged second reconcile = %d, want 0", got)
			}
			second := spec.newObject("account", true)
			if err := kube.Get(ctx, req.NamespacedName, second); err != nil {
				t.Fatal(err)
			}
			if second.GetResourceVersion() != first.GetResourceVersion() {
				t.Fatalf("ResourceVersion bumped on no-op reconcile: %s -> %s", first.GetResourceVersion(), second.GetResourceVersion())
			}
			secondCond := meta.FindStatusCondition(spec.conditions(second), "Accepted")
			if secondCond == nil || !secondCond.LastTransitionTime.Equal(&firstCond.LastTransitionTime) {
				t.Fatalf("LastTransitionTime changed on no-op reconcile: %v -> %v", firstCond.LastTransitionTime, secondCond)
			}
		})
	}

	// Verify IdentityProvider.patchStatus deep-copies Status before modifying Conditions slice
	// (preventing shallow slice aliasing from hiding changes or skipping real updates).
	t.Run("IdentityProvider_patchStatus_slice_aliasing", func(t *testing.T) {
		t.Parallel()
		cf := newDispositionTestCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionDenied)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		preCond := metav1.Condition{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "RefNotPermitted", Message: "old message", ObservedGeneration: 1}
		// Give slice spare capacity so mergeAccessConditions can mutate in place when not deep-copied.
		condSlice := make([]metav1.Condition, 1, 4)
		condSlice[0] = preCond
		idp := &v1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{Name: "idp", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.IdentityProviderFinalizer}},
			Spec:       v1alpha1.IdentityProviderSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, Name: "idp", Type: v1alpha1.IdentityProviderTypeOneTimePIN},
			Status:     v1alpha1.IdentityProviderStatus{ObservedGeneration: 1, Conditions: condSlice},
		}
		var patches atomic.Int32
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
			WithInterceptorFuncs(interceptor.Funcs{
				SubResourcePatch: func(ctx context.Context, c client.Client, sub string, object client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
					if sub == "status" {
						patches.Add(1)
					}
					return c.SubResource(sub).Patch(ctx, object, patch, opts...)
				},
			}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), idp)...).Build()

		r := &IdentityProviderReconciler{Client: kube, APIReader: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return time.Unix(100, 0) }}
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(idp)}); err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if patches.Load() == 0 {
			t.Fatal("expected status patch when updating pre-existing Condition message/reason")
		}
		var stored v1alpha1.IdentityProvider
		if err := kube.Get(ctx, client.ObjectKeyFromObject(idp), &stored); err != nil {
			t.Fatal(err)
		}
		ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
		if ready == nil || ready.Reason != "RefNotPermitted" {
			t.Fatalf("Ready = %#v, want RefNotPermitted", ready)
		}
		_ = slices.Clone(stored.Status.Conditions)
	})
}

// TestHaechibotFindingsAccessControllers covers the two P1 findings raised on PR #277:
// F1: AccessInfrastructureTarget transient Kubernetes VirtualNetwork Get errors retry with err != nil.
// F2: AccessStandaloneApplication external Cloudflare 404 references poll every 30s without error return.
func TestHaechibotFindingsAccessControllers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheme := dispositionScheme(t)
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

	t.Run("F1_AccessInfrastructureTarget_VirtualNetwork_transient_get_retries", func(t *testing.T) {
		t.Parallel()
		cf := newDispositionTestCloudflare()
		account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
		tokenSecret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
			Data:       map[string][]byte{"token": []byte("api-token")},
		}
		target := &v1alpha1.AccessInfrastructureTarget{
			ObjectMeta: metav1.ObjectMeta{Name: "target-f1", Namespace: "tenant-a", Generation: 1, Finalizers: []string{v1alpha1.AccessInfrastructureTargetFinalizer}},
			Spec: v1alpha1.AccessInfrastructureTargetSpec{
				AccountRef:       corev1.LocalObjectReference{Name: "account"},
				Hostname:         "db-f1",
				ManagementPolicy: v1alpha1.ManagementPolicyManaged,
				IP: v1alpha1.AccessInfrastructureTargetIP{
					IPV4: &v1alpha1.AccessInfrastructureTargetIPv4Address{
						IPAddr:            "192.0.2.20",
						VirtualNetworkRef: &v1alpha1.NamespacedLocalObjectReference{Name: "vnet-1"},
					},
				},
			},
		}
		kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, isVNet := obj.(*v1alpha1.VirtualNetwork); isVNet {
						return apierrors.NewInternalError(errors.New("apiserver timeout"))
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).WithObjects(append(dispositionBaseObjects(account, tokenSecret), target)...).Build()

		r := &AccessInfrastructureTargetReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
		res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(target)})
		if err == nil {
			t.Fatalf("expected transient Kubernetes Get error to retry with err != nil, got res=%+v nil", res)
		}
		var stored v1alpha1.AccessInfrastructureTarget
		if getErr := kube.Get(ctx, client.ObjectKeyFromObject(target), &stored); getErr != nil {
			t.Fatal(getErr)
		}
		ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason == "TargetNotFound" {
			t.Fatalf("Ready = %#v, transient K8s error must not be masked as TargetNotFound", ready)
		}
	})

	t.Run("F2_AccessStandaloneApplication_external_404_polls_30s", func(t *testing.T) {
		t.Parallel()
		externalCases := []struct {
			name   string
			mutate func(*v1alpha1.AccessStandaloneApplication)
		}{
			{
				name: "external_policy_404",
				mutate: func(app *v1alpha1.AccessStandaloneApplication) {
					app.Spec.Policies = []v1alpha1.AccessApplicationPolicyReference{{
						ExternalRef: &v1alpha1.AccessApplicationPolicyExternalReference{PolicyID: "missing-ext-pol"},
					}}
				},
			},
			{
				name: "external_idp_404",
				mutate: func(app *v1alpha1.AccessStandaloneApplication) {
					app.Spec.Application.AllowedIDPRefs = []v1alpha1.AccessIdentityProviderReference{{ExternalID: "missing-ext-idp"}}
				},
			},
			{
				name: "external_custom_page_404",
				mutate: func(app *v1alpha1.AccessStandaloneApplication) {
					app.Spec.Application.CustomPageRefs = []v1alpha1.AccessCustomPageReference{{ExternalID: "missing-ext-page"}}
				},
			},
		}
		for _, tc := range externalCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cf := newDispositionTestCloudflare()
				account := dispositionAccount("account", "10", true, v1alpha1.GrantPermissionAllowed)
				tokenSecret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "api-token", Namespace: "tenant-a", ResourceVersion: "10"},
					Data:       map[string][]byte{"token": []byte("api-token")},
				}
				app := &v1alpha1.AccessStandaloneApplication{
					ObjectMeta: metav1.ObjectMeta{Name: "app-" + tc.name, Namespace: "tenant-a", UID: types.UID("uid-" + tc.name), Generation: 1, Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer}},
					Spec: v1alpha1.AccessStandaloneApplicationSpec{
						AccountRef:       corev1.LocalObjectReference{Name: "account"},
						Type:             v1alpha1.AccessStandaloneApplicationTypeBookmark,
						Application:      v1alpha1.AccessApplicationSettings{Name: "app-" + tc.name},
						Bookmark:         &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://bm.example.com"},
						ManagementPolicy: v1alpha1.ManagementPolicyManaged,
					},
				}
				tc.mutate(app)
				kube := fakeclient.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(allStatusSubresources()...).
					WithObjects(append(dispositionBaseObjects(account, tokenSecret), app)...).Build()

				r := &AccessStandaloneApplicationReconciler{Client: kube, Scheme: scheme, NewCloudflareClient: cf.Client, Now: func() time.Time { return now }}
				res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(app)})
				if err != nil {
					t.Fatalf("Reconcile() error = %v, want nil (poll without backoff)", err)
				}
				if res.RequeueAfter != externalRefNotFoundRequeue {
					t.Fatalf("Reconcile() RequeueAfter = %v, want %v", res.RequeueAfter, externalRefNotFoundRequeue)
				}
				var stored v1alpha1.AccessStandaloneApplication
				if getErr := kube.Get(ctx, client.ObjectKeyFromObject(app), &stored); getErr != nil {
					t.Fatal(getErr)
				}
				accepted := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
				if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != "TargetNotFound" {
					t.Fatalf("Accepted = %#v, want False/TargetNotFound", accepted)
				}
			})
		}
	})
}
