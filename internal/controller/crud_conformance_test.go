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
	"fmt"
	"net/http"
	"slices"
	"sync"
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
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
)

const (
	conformanceAccountID  = "0123456789abcdef0123456789abcdef"
	conformanceAccountID2 = "fedcba9876543210fedcba9876543210"
)

type conformanceCF struct {
	mu      sync.Mutex
	next    int
	getErr  error
	creates int
	updates int
	deletes int

	customPages   map[string]flarecloudflare.AccessCustomPage
	groups        map[string]flarecloudflare.AccessGroup
	infraTargets  map[string]flarecloudflare.AccessInfrastructureTarget
	policies      map[string]flarecloudflare.AccessPolicy
	apps          map[string]flarecloudflare.AccessApplication
	tags          map[string]flarecloudflare.AccessTag
	integrations  map[string]flarecloudflare.DevicePostureIntegration
	postureRules  map[string]flarecloudflare.DevicePostureRule
	deviceSet     flarecloudflare.DeviceSettings
	orgSet        flarecloudflare.Organization
	orgPresent    bool
	gwRules       map[string]flarecloudflare.GatewayRule
	gwLists       map[string]flarecloudflare.GatewayList
	vnets         map[string]flarecloudflare.VirtualNetwork
	networkRoutes map[string]flarecloudflare.NetworkRoute
	hostRoutes    map[string]flarecloudflare.HostnameRoute
}

func newConformanceCF() *conformanceCF {
	return &conformanceCF{
		customPages:   map[string]flarecloudflare.AccessCustomPage{},
		groups:        map[string]flarecloudflare.AccessGroup{},
		infraTargets:  map[string]flarecloudflare.AccessInfrastructureTarget{},
		policies:      map[string]flarecloudflare.AccessPolicy{},
		apps:          map[string]flarecloudflare.AccessApplication{},
		tags:          map[string]flarecloudflare.AccessTag{},
		integrations:  map[string]flarecloudflare.DevicePostureIntegration{},
		postureRules:  map[string]flarecloudflare.DevicePostureRule{},
		gwRules:       map[string]flarecloudflare.GatewayRule{},
		gwLists:       map[string]flarecloudflare.GatewayList{},
		vnets:         map[string]flarecloudflare.VirtualNetwork{},
		networkRoutes: map[string]flarecloudflare.NetworkRoute{},
		hostRoutes:    map[string]flarecloudflare.HostnameRoute{},
	}
}

func (f *conformanceCF) newID(prefix string) string {
	f.next++
	return fmt.Sprintf("%s-%d", prefix, f.next)
}

func (f *conformanceCF) writes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates + f.updates + f.deletes
}

func (f *conformanceCF) resetCounts() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates = 0
	f.updates = 0
	f.deletes = 0
}

type conformanceAccessAPI struct {
	flarecloudflare.AccessAPI
	cf *conformanceCF
}

func (a *conformanceAccessAPI) CreateAccessCustomPage(_ context.Context, in flarecloudflare.AccessCustomPageInput) (flarecloudflare.AccessCustomPage, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.creates++
	id := a.cf.newID("cp")
	p := flarecloudflare.AccessCustomPage{ID: id, Name: in.Name, Type: in.Type, HTML: in.HTML}
	a.cf.customPages[id] = p
	return p, nil
}
func (a *conformanceAccessAPI) UpdateAccessCustomPage(_ context.Context, id string, in flarecloudflare.AccessCustomPageInput) (flarecloudflare.AccessCustomPage, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.updates++
	p := flarecloudflare.AccessCustomPage{ID: id, Name: in.Name, Type: in.Type, HTML: in.HTML}
	a.cf.customPages[id] = p
	return p, nil
}
func (a *conformanceAccessAPI) GetAccessCustomPage(_ context.Context, id string) (flarecloudflare.AccessCustomPage, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return flarecloudflare.AccessCustomPage{}, a.cf.getErr
	}
	p, ok := a.cf.customPages[id]
	if !ok {
		return flarecloudflare.AccessCustomPage{}, cloudflareAPIError(http.StatusNotFound)
	}
	return p, nil
}
func (a *conformanceAccessAPI) ListAccessCustomPages(context.Context) ([]flarecloudflare.AccessCustomPageSummary, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return nil, a.cf.getErr
	}
	var out []flarecloudflare.AccessCustomPageSummary
	for _, p := range a.cf.customPages {
		out = append(out, flarecloudflare.AccessCustomPageSummary{ID: p.ID, Name: p.Name, Type: p.Type})
	}
	return out, nil
}
func (a *conformanceAccessAPI) DeleteAccessCustomPage(_ context.Context, id string) (string, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.deletes++
	delete(a.cf.customPages, id)
	return id, nil
}

func (a *conformanceAccessAPI) CreateAccessGroup(_ context.Context, _ flarecloudflare.AccessScope, in flarecloudflare.AccessGroupInput) (flarecloudflare.AccessGroup, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.creates++
	id := a.cf.newID("grp")
	g := flarecloudflare.AccessGroup{ID: id, Name: in.Name, Include: cloneResolvedAccessRules(in.Include)}
	a.cf.groups[id] = g
	return g, nil
}
func (a *conformanceAccessAPI) UpdateAccessGroup(_ context.Context, _ flarecloudflare.AccessScope, id string, in flarecloudflare.AccessGroupInput) (flarecloudflare.AccessGroup, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.updates++
	g := flarecloudflare.AccessGroup{ID: id, Name: in.Name, Include: cloneResolvedAccessRules(in.Include)}
	a.cf.groups[id] = g
	return g, nil
}
func (a *conformanceAccessAPI) GetAccessGroup(_ context.Context, _ flarecloudflare.AccessScope, id string) (flarecloudflare.AccessGroup, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return flarecloudflare.AccessGroup{}, a.cf.getErr
	}
	g, ok := a.cf.groups[id]
	if !ok {
		return flarecloudflare.AccessGroup{}, cloudflareAPIError(http.StatusNotFound)
	}
	return g, nil
}
func (a *conformanceAccessAPI) ListAccessGroups(_ context.Context, _ flarecloudflare.AccessGroupListOptions) ([]flarecloudflare.AccessGroup, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return nil, a.cf.getErr
	}
	var out []flarecloudflare.AccessGroup
	for _, g := range a.cf.groups {
		out = append(out, g)
	}
	return out, nil
}
func (a *conformanceAccessAPI) DeleteAccessGroup(_ context.Context, _ flarecloudflare.AccessScope, id string) error {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.deletes++
	delete(a.cf.groups, id)
	return nil
}

func (a *conformanceAccessAPI) CreateAccessInfrastructureTarget(_ context.Context, in flarecloudflare.AccessInfrastructureTargetInput) (flarecloudflare.AccessInfrastructureTarget, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.creates++
	id := a.cf.newID("tgt")
	t := flarecloudflare.AccessInfrastructureTarget{ID: id, Hostname: in.Hostname, IPV4: in.IPV4, IPV6: in.IPV6}
	a.cf.infraTargets[id] = t
	return t, nil
}
func (a *conformanceAccessAPI) UpdateAccessInfrastructureTarget(_ context.Context, id string, in flarecloudflare.AccessInfrastructureTargetInput) (flarecloudflare.AccessInfrastructureTarget, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.updates++
	t := flarecloudflare.AccessInfrastructureTarget{ID: id, Hostname: in.Hostname, IPV4: in.IPV4, IPV6: in.IPV6}
	a.cf.infraTargets[id] = t
	return t, nil
}
func (a *conformanceAccessAPI) GetAccessInfrastructureTarget(_ context.Context, id string) (flarecloudflare.AccessInfrastructureTarget, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return flarecloudflare.AccessInfrastructureTarget{}, a.cf.getErr
	}
	t, ok := a.cf.infraTargets[id]
	if !ok {
		return flarecloudflare.AccessInfrastructureTarget{}, cloudflareAPIError(http.StatusNotFound)
	}
	return t, nil
}
func (a *conformanceAccessAPI) ListAccessInfrastructureTargets(context.Context) ([]flarecloudflare.AccessInfrastructureTarget, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	var out []flarecloudflare.AccessInfrastructureTarget
	for _, t := range a.cf.infraTargets {
		out = append(out, t)
	}
	return out, nil
}
func (a *conformanceAccessAPI) DeleteAccessInfrastructureTarget(_ context.Context, id string) error {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.deletes++
	delete(a.cf.infraTargets, id)
	return nil
}

func (a *conformanceAccessAPI) CreateAccessPolicy(_ context.Context, in flarecloudflare.AccessPolicyInput) (flarecloudflare.AccessPolicy, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.creates++
	id := a.cf.newID("pol")
	p := fakeAccessPolicy(id, in)
	a.cf.policies[id] = p
	return p, nil
}
func (a *conformanceAccessAPI) UpdateAccessPolicy(_ context.Context, id string, in flarecloudflare.AccessPolicyInput) (flarecloudflare.AccessPolicy, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.updates++
	p := fakeAccessPolicy(id, in)
	a.cf.policies[id] = p
	return p, nil
}
func (a *conformanceAccessAPI) GetAccessPolicy(_ context.Context, id string) (flarecloudflare.AccessPolicy, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return flarecloudflare.AccessPolicy{}, a.cf.getErr
	}
	p, ok := a.cf.policies[id]
	if !ok {
		return flarecloudflare.AccessPolicy{}, cloudflareAPIError(http.StatusNotFound)
	}
	return p, nil
}
func (a *conformanceAccessAPI) ListAccessPolicies(context.Context) ([]flarecloudflare.AccessPolicy, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return nil, a.cf.getErr
	}
	var out []flarecloudflare.AccessPolicy
	for _, p := range a.cf.policies {
		out = append(out, p)
	}
	return out, nil
}
func (a *conformanceAccessAPI) DeleteAccessPolicy(_ context.Context, id string) error {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.deletes++
	delete(a.cf.policies, id)
	return nil
}

func (a *conformanceAccessAPI) CreateAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, in flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.creates++
	id := a.cf.newID("app")
	app := flarecloudflare.AccessApplication{
		ID: id, AUD: "aud-" + id, Type: in.Type, Domain: in.Domain, Name: in.Name,
		Tags: slices.Clone(in.Tags), LogoURL: in.LogoURL, AppLauncherVisible: in.AppLauncherVisible,
	}
	a.cf.apps[id] = app
	return flarecloudflare.AccessApplicationCreateResult{Application: app}, nil
}
func (a *conformanceAccessAPI) UpdateAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string, in flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplication, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.updates++
	app := flarecloudflare.AccessApplication{
		ID: id, AUD: "aud-" + id, Type: in.Type, Domain: in.Domain, Name: in.Name,
		Tags: slices.Clone(in.Tags), LogoURL: in.LogoURL, AppLauncherVisible: in.AppLauncherVisible,
	}
	a.cf.apps[id] = app
	return app, nil
}
func (a *conformanceAccessAPI) GetAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string) (flarecloudflare.AccessApplication, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return flarecloudflare.AccessApplication{}, a.cf.getErr
	}
	app, ok := a.cf.apps[id]
	if !ok {
		return flarecloudflare.AccessApplication{}, cloudflareAPIError(http.StatusNotFound)
	}
	return app, nil
}
func (a *conformanceAccessAPI) ListAccessApplications(context.Context, flarecloudflare.AccessScope) ([]flarecloudflare.AccessApplication, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	var out []flarecloudflare.AccessApplication
	for _, app := range a.cf.apps {
		out = append(out, app)
	}
	return out, nil
}
func (a *conformanceAccessAPI) DeleteAccessApplication(_ context.Context, _ flarecloudflare.AccessScope, id string) error {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.deletes++
	delete(a.cf.apps, id)
	return nil
}
func (a *conformanceAccessAPI) ListAccessTags(context.Context) ([]flarecloudflare.AccessTag, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	var out []flarecloudflare.AccessTag
	for _, t := range a.cf.tags {
		out = append(out, t)
	}
	return out, nil
}
func (a *conformanceAccessAPI) CreateAccessTag(_ context.Context, name string) (flarecloudflare.AccessTag, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	t := flarecloudflare.AccessTag{Name: name}
	a.cf.tags[name] = t
	return t, nil
}

func (a *conformanceAccessAPI) CreateDevicePostureIntegration(_ context.Context, in flarecloudflare.DevicePostureIntegrationInput) (flarecloudflare.DevicePostureIntegration, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.creates++
	id := a.cf.newID("dpi")
	remote := flarecloudflare.DevicePostureIntegration{
		ID: id, Name: in.Name, Type: in.Type, Interval: in.Interval,
		Config: v1alpha1.DevicePostureIntegrationObservedConfig{
			APIURL: in.Config.APIURL, AuthURL: in.Config.AuthURL, ClientID: in.Config.ClientID, CustomerID: in.Config.CustomerID,
		},
	}
	a.cf.integrations[id] = remote
	return remote, nil
}
func (a *conformanceAccessAPI) UpdateDevicePostureIntegration(_ context.Context, id string, in flarecloudflare.DevicePostureIntegrationInput) (flarecloudflare.DevicePostureIntegration, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.updates++
	remote := flarecloudflare.DevicePostureIntegration{
		ID: id, Name: in.Name, Type: in.Type, Interval: in.Interval,
		Config: v1alpha1.DevicePostureIntegrationObservedConfig{
			APIURL: in.Config.APIURL, AuthURL: in.Config.AuthURL, ClientID: in.Config.ClientID, CustomerID: in.Config.CustomerID,
		},
	}
	a.cf.integrations[id] = remote
	return remote, nil
}
func (a *conformanceAccessAPI) GetDevicePostureIntegration(_ context.Context, id string) (flarecloudflare.DevicePostureIntegration, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return flarecloudflare.DevicePostureIntegration{}, a.cf.getErr
	}
	remote, ok := a.cf.integrations[id]
	if !ok {
		return flarecloudflare.DevicePostureIntegration{}, cloudflareAPIError(http.StatusNotFound)
	}
	return remote, nil
}
func (a *conformanceAccessAPI) ListDevicePostureIntegrations(context.Context) ([]flarecloudflare.DevicePostureIntegration, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	var out []flarecloudflare.DevicePostureIntegration
	for _, r := range a.cf.integrations {
		out = append(out, r)
	}
	return out, nil
}
func (a *conformanceAccessAPI) DeleteDevicePostureIntegration(_ context.Context, id string) error {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.deletes++
	delete(a.cf.integrations, id)
	return nil
}

func (a *conformanceAccessAPI) CreateDevicePostureRule(_ context.Context, in flarecloudflare.DevicePostureRuleInput) (flarecloudflare.DevicePostureRule, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.creates++
	id := a.cf.newID("dpr")
	r := flarecloudflare.DevicePostureRule{
		ID: id, Name: in.Name, Type: in.Type, Description: in.Description,
		Schedule: in.Schedule, Expiration: in.Expiration, Match: slices.Clone(in.Match), Input: in.Input,
	}
	a.cf.postureRules[id] = r
	return r, nil
}
func (a *conformanceAccessAPI) UpdateDevicePostureRule(_ context.Context, id string, in flarecloudflare.DevicePostureRuleInput) (flarecloudflare.DevicePostureRule, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.updates++
	r := flarecloudflare.DevicePostureRule{
		ID: id, Name: in.Name, Type: in.Type, Description: in.Description,
		Schedule: in.Schedule, Expiration: in.Expiration, Match: slices.Clone(in.Match), Input: in.Input,
	}
	a.cf.postureRules[id] = r
	return r, nil
}
func (a *conformanceAccessAPI) GetDevicePostureRule(_ context.Context, id string) (flarecloudflare.DevicePostureRule, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	if a.cf.getErr != nil {
		return flarecloudflare.DevicePostureRule{}, a.cf.getErr
	}
	r, ok := a.cf.postureRules[id]
	if !ok {
		return flarecloudflare.DevicePostureRule{}, cloudflareAPIError(http.StatusNotFound)
	}
	return r, nil
}
func (a *conformanceAccessAPI) ListDevicePostureRules(context.Context) ([]flarecloudflare.DevicePostureRule, error) {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	var out []flarecloudflare.DevicePostureRule
	for _, r := range a.cf.postureRules {
		out = append(out, r)
	}
	return out, nil
}
func (a *conformanceAccessAPI) DeleteDevicePostureRule(_ context.Context, id string) error {
	a.cf.mu.Lock()
	defer a.cf.mu.Unlock()
	a.cf.deletes++
	delete(a.cf.postureRules, id)
	return nil
}

type conformanceNetworkAPI struct{ cf *conformanceCF }

func (n *conformanceNetworkAPI) CreateVirtualNetwork(_ context.Context, in flarecloudflare.VirtualNetworkInput) (flarecloudflare.VirtualNetwork, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.creates++
	id := n.cf.newID("vnet")
	v := flarecloudflare.VirtualNetwork{ID: id, Name: in.Name, IsDefault: in.IsDefault, Comment: in.Comment}
	n.cf.vnets[id] = v
	return v, nil
}
func (n *conformanceNetworkAPI) UpdateVirtualNetwork(_ context.Context, id string, in flarecloudflare.VirtualNetworkInput) (flarecloudflare.VirtualNetwork, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.updates++
	v := flarecloudflare.VirtualNetwork{ID: id, Name: in.Name, IsDefault: in.IsDefault, Comment: in.Comment}
	n.cf.vnets[id] = v
	return v, nil
}
func (n *conformanceNetworkAPI) GetVirtualNetwork(_ context.Context, id string) (flarecloudflare.VirtualNetwork, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	if n.cf.getErr != nil {
		return flarecloudflare.VirtualNetwork{}, n.cf.getErr
	}
	v, ok := n.cf.vnets[id]
	if !ok {
		return flarecloudflare.VirtualNetwork{}, cloudflareAPIError(http.StatusNotFound)
	}
	return v, nil
}
func (n *conformanceNetworkAPI) ListVirtualNetworks(context.Context) ([]flarecloudflare.VirtualNetwork, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	var out []flarecloudflare.VirtualNetwork
	for _, v := range n.cf.vnets {
		out = append(out, v)
	}
	return out, nil
}
func (n *conformanceNetworkAPI) DeleteVirtualNetwork(_ context.Context, id string) error {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.deletes++
	delete(n.cf.vnets, id)
	return nil
}

func (n *conformanceNetworkAPI) CreateNetworkRoute(_ context.Context, in flarecloudflare.NetworkRouteInput) (flarecloudflare.NetworkRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.creates++
	id := n.cf.newID("nr")
	r := flarecloudflare.NetworkRoute{ID: id, Network: in.Network, TunnelID: in.TunnelID, VirtualNetworkID: in.VirtualNetworkID, Comment: in.Comment, TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel}
	n.cf.networkRoutes[id] = r
	return r, nil
}
func (n *conformanceNetworkAPI) UpdateNetworkRoute(_ context.Context, id string, in flarecloudflare.NetworkRouteInput) (flarecloudflare.NetworkRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.updates++
	r := flarecloudflare.NetworkRoute{ID: id, Network: in.Network, TunnelID: in.TunnelID, VirtualNetworkID: in.VirtualNetworkID, Comment: in.Comment, TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel}
	n.cf.networkRoutes[id] = r
	return r, nil
}
func (n *conformanceNetworkAPI) GetNetworkRoute(_ context.Context, id string) (flarecloudflare.NetworkRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	if n.cf.getErr != nil {
		return flarecloudflare.NetworkRoute{}, n.cf.getErr
	}
	r, ok := n.cf.networkRoutes[id]
	if !ok {
		return flarecloudflare.NetworkRoute{}, cloudflareAPIError(http.StatusNotFound)
	}
	return r, nil
}
func (n *conformanceNetworkAPI) ListNetworkRoutes(context.Context) ([]flarecloudflare.NetworkRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	var out []flarecloudflare.NetworkRoute
	for _, r := range n.cf.networkRoutes {
		out = append(out, r)
	}
	return out, nil
}
func (n *conformanceNetworkAPI) LookupNetworkRoute(context.Context, flarecloudflare.NetworkRouteLookupInput) (flarecloudflare.NetworkRoute, error) {
	return flarecloudflare.NetworkRoute{}, cloudflareAPIError(http.StatusNotFound)
}
func (n *conformanceNetworkAPI) DeleteNetworkRoute(_ context.Context, id string) error {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.deletes++
	delete(n.cf.networkRoutes, id)
	return nil
}

func (n *conformanceNetworkAPI) CreateHostnameRoute(_ context.Context, in flarecloudflare.HostnameRouteInput) (flarecloudflare.HostnameRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.creates++
	id := n.cf.newID("hr")
	r := flarecloudflare.HostnameRoute{ID: id, Hostname: in.Hostname, TunnelID: in.TunnelID, Comment: in.Comment, TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel}
	n.cf.hostRoutes[id] = r
	return r, nil
}
func (n *conformanceNetworkAPI) UpdateHostnameRoute(_ context.Context, id string, in flarecloudflare.HostnameRouteInput) (flarecloudflare.HostnameRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.updates++
	r := flarecloudflare.HostnameRoute{ID: id, Hostname: in.Hostname, TunnelID: in.TunnelID, Comment: in.Comment, TunnelType: flarecloudflare.NetworkTunnelTypeCloudflareTunnel}
	n.cf.hostRoutes[id] = r
	return r, nil
}
func (n *conformanceNetworkAPI) GetHostnameRoute(_ context.Context, id string) (flarecloudflare.HostnameRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	if n.cf.getErr != nil {
		return flarecloudflare.HostnameRoute{}, n.cf.getErr
	}
	r, ok := n.cf.hostRoutes[id]
	if !ok {
		return flarecloudflare.HostnameRoute{}, cloudflareAPIError(http.StatusNotFound)
	}
	return r, nil
}
func (n *conformanceNetworkAPI) ListHostnameRoutes(context.Context) ([]flarecloudflare.HostnameRoute, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	var out []flarecloudflare.HostnameRoute
	for _, r := range n.cf.hostRoutes {
		out = append(out, r)
	}
	return out, nil
}
func (n *conformanceNetworkAPI) DeleteHostnameRoute(_ context.Context, id string) error {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.deletes++
	delete(n.cf.hostRoutes, id)
	return nil
}

func (n *conformanceNetworkAPI) GetDeviceSettings(context.Context) (flarecloudflare.DeviceSettings, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	if n.cf.getErr != nil {
		return flarecloudflare.DeviceSettings{}, n.cf.getErr
	}
	return n.cf.deviceSet, nil
}
func (n *conformanceNetworkAPI) UpdateDeviceSettings(_ context.Context, in flarecloudflare.DeviceSettingsInput) (flarecloudflare.DeviceSettings, error) {
	n.cf.mu.Lock()
	defer n.cf.mu.Unlock()
	n.cf.updates++
	if in.GatewayProxyEnabled != nil {
		n.cf.deviceSet.GatewayProxyEnabled = *in.GatewayProxyEnabled
	}
	if in.GatewayUDPProxyEnabled != nil {
		n.cf.deviceSet.GatewayUDPProxyEnabled = *in.GatewayUDPProxyEnabled
	}
	if in.RootCertificateInstallationEnabled != nil {
		n.cf.deviceSet.RootCertificateInstallationEnabled = *in.RootCertificateInstallationEnabled
	}
	if in.UseZTVirtualIP != nil {
		n.cf.deviceSet.UseZTVirtualIP = *in.UseZTVirtualIP
	}
	if in.DisableForTime != nil {
		n.cf.deviceSet.DisableForTime = *in.DisableForTime
	}
	return n.cf.deviceSet, nil
}

type conformanceGatewayAPI struct{ cf *conformanceCF }

func (g *conformanceGatewayAPI) CreateGatewayRule(_ context.Context, in flarecloudflare.GatewayRuleInput) (flarecloudflare.GatewayRule, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	g.cf.creates++
	r := gatewayRuleFromFakeInput(g.cf.newID("gwp"), in)
	g.cf.gwRules[r.ID] = r
	return r, nil
}
func (g *conformanceGatewayAPI) UpdateGatewayRule(_ context.Context, id string, in flarecloudflare.GatewayRuleInput) (flarecloudflare.GatewayRule, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	g.cf.updates++
	r := gatewayRuleFromFakeInput(id, in)
	g.cf.gwRules[id] = r
	return r, nil
}
func (g *conformanceGatewayAPI) GetGatewayRule(_ context.Context, id string) (flarecloudflare.GatewayRule, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	if g.cf.getErr != nil {
		return flarecloudflare.GatewayRule{}, g.cf.getErr
	}
	r, ok := g.cf.gwRules[id]
	if !ok {
		return flarecloudflare.GatewayRule{}, cloudflareAPIError(http.StatusNotFound)
	}
	return r, nil
}
func (g *conformanceGatewayAPI) ListGatewayRules(context.Context) ([]flarecloudflare.GatewayRule, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	var out []flarecloudflare.GatewayRule
	for _, r := range g.cf.gwRules {
		out = append(out, r)
	}
	return out, nil
}
func (g *conformanceGatewayAPI) DeleteGatewayRule(_ context.Context, id string) error {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	g.cf.deletes++
	delete(g.cf.gwRules, id)
	return nil
}

func (g *conformanceGatewayAPI) CreateGatewayList(_ context.Context, in flarecloudflare.GatewayListInput) (flarecloudflare.GatewayList, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	g.cf.creates++
	id := g.cf.newID("ztl")
	l := flarecloudflare.GatewayList{ID: id, Name: in.Name, Type: in.Type, Items: slices.Clone(in.Items), Count: int64(len(in.Items))}
	g.cf.gwLists[id] = l
	return l, nil
}
func (g *conformanceGatewayAPI) UpdateGatewayList(_ context.Context, id, name string) (flarecloudflare.GatewayList, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	g.cf.updates++
	l, ok := g.cf.gwLists[id]
	if !ok {
		return flarecloudflare.GatewayList{}, cloudflareAPIError(http.StatusNotFound)
	}
	l.Name = name
	g.cf.gwLists[id] = l
	return l, nil
}
func (g *conformanceGatewayAPI) GetGatewayList(_ context.Context, id string) (flarecloudflare.GatewayList, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	if g.cf.getErr != nil {
		return flarecloudflare.GatewayList{}, g.cf.getErr
	}
	l, ok := g.cf.gwLists[id]
	if !ok {
		return flarecloudflare.GatewayList{}, cloudflareAPIError(http.StatusNotFound)
	}
	l.Items = slices.Clone(l.Items)
	return l, nil
}
func (g *conformanceGatewayAPI) ListGatewayLists(context.Context) ([]flarecloudflare.GatewayList, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	var out []flarecloudflare.GatewayList
	for _, l := range g.cf.gwLists {
		out = append(out, l)
	}
	return out, nil
}
func (g *conformanceGatewayAPI) DeleteGatewayList(_ context.Context, id string) error {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	g.cf.deletes++
	delete(g.cf.gwLists, id)
	return nil
}
func (g *conformanceGatewayAPI) ReplaceGatewayListItems(_ context.Context, id, name string, items []flarecloudflare.GatewayListItem) (flarecloudflare.GatewayList, error) {
	g.cf.mu.Lock()
	defer g.cf.mu.Unlock()
	g.cf.updates++
	l, ok := g.cf.gwLists[id]
	if !ok {
		return flarecloudflare.GatewayList{}, cloudflareAPIError(http.StatusNotFound)
	}
	l.Name = name
	l.Items = slices.Clone(items)
	l.Count = int64(len(items))
	g.cf.gwLists[id] = l
	return l, nil
}

type conformanceOrgAPI struct{ cf *conformanceCF }

func (o *conformanceOrgAPI) GetAccessOrganization(context.Context, flarecloudflare.AccessScope) (flarecloudflare.Organization, error) {
	o.cf.mu.Lock()
	defer o.cf.mu.Unlock()
	if o.cf.getErr != nil {
		return flarecloudflare.Organization{}, o.cf.getErr
	}
	if !o.cf.orgPresent {
		return flarecloudflare.Organization{}, cloudflareAPIError(http.StatusNotFound)
	}
	return o.cf.orgSet, nil
}
func (o *conformanceOrgAPI) CreateAccessOrganization(_ context.Context, _ flarecloudflare.AccessScope, in flarecloudflare.OrganizationCreateInput) (flarecloudflare.Organization, error) {
	o.cf.mu.Lock()
	defer o.cf.mu.Unlock()
	o.cf.creates++
	o.cf.orgPresent = true
	name := ""
	if in.Name != nil {
		name = *in.Name
	}
	sd := ""
	if in.SessionDuration != nil {
		sd = *in.SessionDuration
	}
	o.cf.orgSet = flarecloudflare.Organization{AuthDomain: in.AuthDomain, Name: name, SessionDuration: sd}
	return o.cf.orgSet, nil
}
func (o *conformanceOrgAPI) UpdateAccessOrganization(_ context.Context, _ flarecloudflare.AccessScope, in flarecloudflare.OrganizationInput) (flarecloudflare.Organization, error) {
	o.cf.mu.Lock()
	defer o.cf.mu.Unlock()
	o.cf.updates++
	if in.Name != nil {
		o.cf.orgSet.Name = *in.Name
	}
	if in.SessionDuration != nil {
		o.cf.orgSet.SessionDuration = *in.SessionDuration
	}
	return o.cf.orgSet, nil
}
func (o *conformanceOrgAPI) RevokeAccessOrganizationUser(context.Context, flarecloudflare.AccessScope, flarecloudflare.OrganizationUserRevocationInput) (bool, error) {
	return true, nil
}
func (o *conformanceOrgAPI) GetAccessOrganizationDOH(context.Context) (flarecloudflare.OrganizationDOHSettings, error) {
	return flarecloudflare.OrganizationDOHSettings{}, nil
}
func (o *conformanceOrgAPI) UpdateAccessOrganizationDOH(_ context.Context, in flarecloudflare.OrganizationDOHInput) (flarecloudflare.OrganizationDOHSettings, error) {
	dur := ""
	if in.JWTDuration != nil {
		dur = *in.JWTDuration
	}
	return flarecloudflare.OrganizationDOHSettings{ServiceTokenID: in.ServiceTokenID, JWTDuration: dur}, nil
}
func (o *conformanceOrgAPI) GetAccessCustomPage(_ context.Context, id string) (flarecloudflare.AccessCustomPage, error) {
	return (&conformanceAccessAPI{cf: o.cf}).GetAccessCustomPage(context.Background(), id)
}
func (o *conformanceOrgAPI) GetServiceToken(context.Context, flarecloudflare.AccessScope, string) (flarecloudflare.ServiceToken, error) {
	return flarecloudflare.ServiceToken{}, cloudflareAPIError(http.StatusNotFound)
}

func newConformanceAccount(now time.Time) *v1alpha1.CloudflareAccount {
	return &v1alpha1.CloudflareAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "account", Generation: 1},
		Spec: v1alpha1.CloudflareAccountSpec{
			AccountID: conformanceAccountID,
			Credentials: v1alpha1.CloudflareAccountCredentials{
				APITokenSecretRef: v1alpha1.NamespacedSecretKeyReference{Namespace: "tenant", Name: "api-token", Key: "token"},
			},
			Grants: []v1alpha1.CloudflareAccountGrant{{
				NamespaceSelector:    metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "true"}},
				Hostnames:            []string{"*"},
				Zones:                []string{"*"},
				Exposures:            []v1alpha1.Exposure{v1alpha1.ExposurePublic, v1alpha1.ExposurePrivate},
				UnprotectedHostnames: []string{"*"},
				PrivateRoutes: &v1alpha1.CloudflarePrivateRouteGrant{
					NetworkRouteSelector:  &metav1.LabelSelector{},
					HostnameRouteSelector: &metav1.LabelSelector{},
				},
				PlatformObjects: v1alpha1.GrantPermissionAllowed,
			}},
		},
		Status: v1alpha1.CloudflareAccountStatus{
			Verified: v1alpha1.CloudflareAccountVerifiedStatus{AccountID: conformanceAccountID},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.CloudflareAccountConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
				{Type: v1alpha1.CloudflareAccountConditionCredentialsValid, Status: metav1.ConditionTrue, Reason: "Valid", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
			},
		},
	}
}

func conformanceScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func newConformanceClient(scheme *runtime.Scheme, objs ...client.Object) client.Client {
	return fakeclient.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(
			&v1alpha1.AccessCustomPage{},
			&v1alpha1.AccessGroup{},
			&v1alpha1.AccessInfrastructureTarget{},
			&v1alpha1.AccessPolicy{},
			&v1alpha1.AccessStandaloneApplication{},
			&v1alpha1.DevicePostureIntegration{},
			&v1alpha1.DevicePostureRule{},
			&v1alpha1.DeviceSettings{},
			&v1alpha1.HostnameRoute{},
			&v1alpha1.NetworkRoute{},
			&v1alpha1.VirtualNetwork{},
			&v1alpha1.ZeroTrustGatewayPolicy{},
			&v1alpha1.ZeroTrustList{},
			&v1alpha1.ZeroTrustOrganization{},
			&v1alpha1.CloudflareAccount{},
			&v1alpha1.CloudflareTunnel{},
		).
		WithObjects(objs...).
		Build()
}

type crudConformanceHarness struct {
	name                  string
	expectsRemoteMissing  bool
	preservesObserveOwn   bool
	hasOwnershipVerified  bool
	hasDeleteAccountMatch bool

	newObject         func(policy v1alpha1.ManagementPolicy, preConverged bool, cf *conformanceCF) client.Object
	newReconciler     func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler
	mutateOOB         func(cf *conformanceCF)
	mutateSpec        func(obj client.Object)
	dropRemote        func(cf *conformanceCF)
	setAccountMismatch func(obj client.Object)
	inspect           func(obj client.Object) (conditions []metav1.Condition, ownershipVerified *bool)
	extraObjects      func(now time.Time) []client.Object
	passesToConverge  int
}

func crudConformanceSpecs() []crudConformanceHarness {
	boolPtr := func(v bool) *bool { return &v }
	key := types.NamespacedName{Namespace: "tenant", Name: "obj"}
	_ = key

	return []crudConformanceHarness{
		{
			name:                  "AccessCustomPage",
			expectsRemoteMissing:  true,
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.AccessCustomPage{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-cp", Generation: 1, Finalizers: []string{v1alpha1.AccessCustomPageFinalizer}},
					Spec: v1alpha1.AccessCustomPageSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "cp", Type: v1alpha1.AccessCustomPageTypeForbidden, HTML: "<p>v1</p>",
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.customPages["cp-obs"] = flarecloudflare.AccessCustomPage{ID: "cp-obs", Name: "cp", Type: v1alpha1.AccessCustomPageTypeForbidden, HTML: "<p>v1</p>"}
					o.Spec.ExternalRef = &v1alpha1.AccessCustomPageExternalReference{CustomPageID: "cp-obs"}
					o.Status.CustomPageID = "cp-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceAccessAPI{cf: cf}
				return &AccessCustomPageReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.customPages {
					v.HTML = "<p>oob</p>"
					cf.customPages[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.AccessCustomPage)
				o.Spec.HTML = "<p>v2</p>"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.customPages) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.AccessCustomPage).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.AccessCustomPage)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                 "AccessGroup",
			hasOwnershipVerified: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.AccessGroup{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-grp", Generation: 1, Finalizers: []string{v1alpha1.AccessGroupFinalizer}},
					Spec: v1alpha1.AccessGroupSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "grp", Include: []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.groups["grp-obs"] = flarecloudflare.AccessGroup{ID: "grp-obs", Name: "grp"}
					o.Spec.ExternalRef = &v1alpha1.AccessGroupExternalReference{GroupID: "grp-obs"}
					o.Status.GroupID = "grp-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceAccessAPI{cf: cf}
				return &AccessGroupReconciler{
					Client: kube, APIReader: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.groups {
					v.Name = "drifted-oob"
					cf.groups[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.AccessGroup)
				o.Spec.Name = "grp-v2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.groups) },
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.AccessGroup)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "AccessInfrastructureTarget",
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.AccessInfrastructureTarget{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-tgt", Generation: 1, Finalizers: []string{v1alpha1.AccessInfrastructureTargetFinalizer}},
					Spec: v1alpha1.AccessInfrastructureTargetSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Hostname:   "host.internal",
						IP: v1alpha1.AccessInfrastructureTargetIP{
							IPV4: &v1alpha1.AccessInfrastructureTargetIPv4Address{IPAddr: "10.0.0.1", VirtualNetworkID: "00000000-0000-0000-0000-000000000001"},
						},
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.infraTargets["tgt-obs"] = flarecloudflare.AccessInfrastructureTarget{
						ID: "tgt-obs", Hostname: "host.internal",
						IPV4: &flarecloudflare.AccessInfrastructureTargetAddress{IPAddr: "10.0.0.1", VirtualNetworkID: "00000000-0000-0000-0000-000000000001"},
					}
					o.Spec.ExternalRef = &v1alpha1.AccessInfrastructureTargetExternalReference{TargetID: "tgt-obs"}
					o.Status.TargetID = "tgt-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceAccessAPI{cf: cf}
				return &AccessInfrastructureTargetReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.infraTargets {
					v.Hostname = "oob.internal"
					cf.infraTargets[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.AccessInfrastructureTarget)
				o.Spec.IP.IPV4.IPAddr = "10.0.0.2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.infraTargets) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.AccessInfrastructureTarget).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.AccessInfrastructureTarget)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "AccessPolicy",
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.AccessPolicy{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-pol", Generation: 1, Finalizers: []string{v1alpha1.AccessPolicyFinalizer}},
					Spec: v1alpha1.AccessPolicySpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "pol", Decision: v1alpha1.AccessPolicyDecisionAllow,
						Include:          []v1alpha1.AccessRule{{Everyone: &v1alpha1.AccessEveryoneRule{}}},
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.policies["pol-obs"] = flarecloudflare.AccessPolicy{ID: "pol-obs", Name: "pol", Decision: "allow"}
					o.Spec.ExternalRef = &v1alpha1.AccessPolicyExternalReference{PolicyID: "pol-obs"}
					o.Status.PolicyID = "pol-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceAccessAPI{cf: cf}
				return &AccessPolicyReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.policies {
					v.Name = "drifted-oob"
					cf.policies[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.AccessPolicy)
				o.Spec.Name = "pol-v2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.policies) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.AccessPolicy).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.AccessPolicy)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                 "AccessStandaloneApplication",
			hasOwnershipVerified: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.AccessStandaloneApplication{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-sa", Generation: 1, Finalizers: []string{v1alpha1.AccessStandaloneApplicationFinalizer}},
					Spec: v1alpha1.AccessStandaloneApplicationSpec{
						AccountRef:  corev1.LocalObjectReference{Name: "account"},
						Type:        v1alpha1.AccessStandaloneApplicationTypeBookmark,
						Application: v1alpha1.AccessApplicationSettings{Name: "bm"},
						Bookmark:    &v1alpha1.AccessBookmarkApplicationSpec{URL: "https://a.example.test"},
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.apps["app-obs"] = flarecloudflare.AccessApplication{ID: "app-obs", AUD: "aud-obs", Type: flarecloudflare.AccessApplicationTypeBookmark, Name: "bm", Domain: "https://a.example.test"}
					o.Spec.ExternalRef = &v1alpha1.AccessApplicationExternalReference{ApplicationID: "app-obs"}
					o.Status.ApplicationID = "app-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceAccessAPI{cf: cf}
				return &AccessStandaloneApplicationReconciler{
					Client: kube, APIReader: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.apps {
					v.Domain = "https://oob.example.test"
					cf.apps[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.AccessStandaloneApplication)
				o.Spec.Application.Name = "bm-v2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.apps) },
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.AccessStandaloneApplication)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "DevicePostureIntegration",
			expectsRemoteMissing:  true,
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			extraObjects: func(time.Time) []client.Object {
				return []client.Object{&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "dpi-sec"},
					Data:       map[string][]byte{"secret": []byte("s")},
				}}
			},
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.DevicePostureIntegration{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-dpi", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureIntegrationFinalizer}},
					Spec: v1alpha1.DevicePostureIntegrationSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Type:       v1alpha1.DevicePostureIntegrationTypeWorkspaceOne,
						Name:       "dpi",
						Interval:   "1h",
						Config: v1alpha1.DevicePostureIntegrationConfig{
							APIURL: "https://api.ws1.example.test", AuthURL: "https://auth.ws1.example.test", ClientID: "cid",
							ClientSecretRef: &v1alpha1.DevicePostureIntegrationSecretReference{Name: "dpi-sec", Key: "secret"},
						},
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.integrations["dpi-obs"] = flarecloudflare.DevicePostureIntegration{ID: "dpi-obs", Name: "dpi", Type: v1alpha1.DevicePostureIntegrationTypeWorkspaceOne, Interval: "1h"}
					o.Spec.ExternalRef = &v1alpha1.DevicePostureIntegrationExternalReference{IntegrationID: "dpi-obs"}
					o.Status.IntegrationID = "dpi-obs"
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceAccessAPI{cf: cf}
				return &DevicePostureIntegrationReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.integrations {
					v.Interval = "5h"
					cf.integrations[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.DevicePostureIntegration)
				o.Spec.Interval = "2h"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.integrations) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.DevicePostureIntegration).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.DevicePostureIntegration)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "DevicePostureRule",
			expectsRemoteMissing:  true,
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.DevicePostureRule{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-dpr", Generation: 1, Finalizers: []string{v1alpha1.DevicePostureRuleFinalizer}},
					Spec: v1alpha1.DevicePostureRuleSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Type:       v1alpha1.DevicePostureRuleTypeFile,
						Name:       "dpr",
						Match:      []v1alpha1.DevicePostureMatch{{Platform: v1alpha1.DevicePosturePlatformMac}},
						Input:      v1alpha1.DevicePostureInput{OperatingSystem: v1alpha1.DevicePosturePlatformMac, Path: "/tmp/a"},
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.postureRules["dpr-obs"] = flarecloudflare.DevicePostureRule{ID: "dpr-obs", Name: "dpr", Type: v1alpha1.DevicePostureRuleTypeFile}
					o.Spec.ExternalRef = &v1alpha1.DevicePostureRuleExternalReference{RuleID: "dpr-obs"}
					o.Status.RuleID = "dpr-obs"
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceAccessAPI{cf: cf}
				return &DevicePostureRuleReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.AccessAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.postureRules {
					v.Name = "drifted-oob"
					cf.postureRules[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.DevicePostureRule)
				o.Spec.Name = "dpr-v2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.postureRules) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.DevicePostureRule).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.DevicePostureRule)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name: "DeviceSettings",
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, _ *conformanceCF) client.Object {
				return &v1alpha1.DeviceSettings{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "default", UID: "uid-ds", Generation: 1, Finalizers: []string{v1alpha1.DeviceSettingsFinalizer}},
					Spec: v1alpha1.DeviceSettingsSpec{
						AccountRef:          corev1.LocalObjectReference{Name: "account"},
						GatewayProxyEnabled: boolPtr(true),
						ManagementPolicy:    policy,
					},
				}
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceNetworkAPI{cf: cf}
				return &DeviceSettingsReconciler{
					Client: kube, APIReader: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.DeviceSettingsAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				cf.deviceSet.GatewayProxyEnabled = false
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.DeviceSettings)
				o.Spec.GatewayUDPProxyEnabled = boolPtr(true)
				o.Generation++
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				return obj.(*v1alpha1.DeviceSettings).Status.Conditions, nil
			},
		},
		{
			name:                  "HostnameRoute",
			preservesObserveOwn:   true,
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			extraObjects: func(now time.Time) []client.Object {
				return []client.Object{&v1alpha1.CloudflareTunnel{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "tun", Generation: 1},
					Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
					Status: v1alpha1.CloudflareTunnelStatus{
						TunnelID: "tun-1", AccountID: conformanceAccountID, OwnershipVerified: true,
						Conditions: []metav1.Condition{
							{Type: v1alpha1.CloudflareTunnelConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
							{Type: v1alpha1.CloudflareTunnelConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
						},
					},
				}}
			},
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.HostnameRoute{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-hr", Generation: 1, Finalizers: []string{v1alpha1.HostnameRouteFinalizer}},
					Spec: v1alpha1.HostnameRouteSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Hostname:   "app.internal",
						TunnelRef:  v1alpha1.TunnelReference{Name: "tun"},
						Comment:    "c1",
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.hostRoutes["hr-obs"] = flarecloudflare.HostnameRoute{ID: "hr-obs", Hostname: "app.internal", TunnelID: "tun-1"}
					o.Spec.ExternalRef = &v1alpha1.HostnameRouteExternalReference{RouteID: "hr-obs"}
					o.Status.RouteID = "hr-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceNetworkAPI{cf: cf}
				return &HostnameRouteReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.NetworkAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.hostRoutes {
					v.Hostname = "oob.internal"
					cf.hostRoutes[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.HostnameRoute)
				o.Spec.Comment = "c2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.hostRoutes) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.HostnameRoute).Status.Applied.AccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.HostnameRoute)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "NetworkRoute",
			preservesObserveOwn:   true,
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			extraObjects: func(now time.Time) []client.Object {
				return []client.Object{
					&v1alpha1.CloudflareTunnel{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "tun", Generation: 1},
						Spec:       v1alpha1.CloudflareTunnelSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}},
						Status: v1alpha1.CloudflareTunnelStatus{
							TunnelID: "tun-1", AccountID: conformanceAccountID, OwnershipVerified: true,
							Conditions: []metav1.Condition{
								{Type: v1alpha1.CloudflareTunnelConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
								{Type: v1alpha1.CloudflareTunnelConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
							},
						},
					},
					&v1alpha1.VirtualNetwork{
						ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "vnet", Generation: 1},
						Spec:       v1alpha1.VirtualNetworkSpec{AccountRef: corev1.LocalObjectReference{Name: "account"}, Name: "vnet"},
						Status: v1alpha1.VirtualNetworkStatus{
							VirtualNetworkID: "vnet-1", OwnershipVerified: true, AppliedAccountID: conformanceAccountID, ObservedGeneration: 1,
							Conditions: []metav1.Condition{
								{Type: v1alpha1.PrivateNetworkConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
								{Type: v1alpha1.PrivateNetworkConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(now)},
							},
						},
					},
				}
			},
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.NetworkRoute{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-nr", Generation: 1, Finalizers: []string{v1alpha1.NetworkRouteFinalizer}},
					Spec: v1alpha1.NetworkRouteSpec{
						AccountRef:        corev1.LocalObjectReference{Name: "account"},
						Network:           "10.10.0.0/16",
						TunnelRef:         v1alpha1.TunnelReference{Name: "tun"},
						VirtualNetworkRef: &corev1.LocalObjectReference{Name: "vnet"},
						Comment:           "c1",
						ManagementPolicy:  policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.networkRoutes["nr-obs"] = flarecloudflare.NetworkRoute{ID: "nr-obs", Network: "10.10.0.0/16", TunnelID: "tun-1", VirtualNetworkID: "vnet-1"}
					o.Spec.ExternalRef = &v1alpha1.NetworkRouteExternalReference{RouteID: "nr-obs"}
					o.Status.RouteID = "nr-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceNetworkAPI{cf: cf}
				return &NetworkRouteReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.NetworkAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.networkRoutes {
					v.Network = "10.99.0.0/16"
					cf.networkRoutes[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.NetworkRoute)
				o.Spec.Comment = "c2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.networkRoutes) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.NetworkRoute).Status.Applied.AccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.NetworkRoute)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "VirtualNetwork",
			preservesObserveOwn:   true,
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.VirtualNetwork{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-vn", Generation: 1, Finalizers: []string{v1alpha1.VirtualNetworkFinalizer}},
					Spec: v1alpha1.VirtualNetworkSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "vnet", Comment: "c1",
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.vnets["vn-obs"] = flarecloudflare.VirtualNetwork{ID: "vn-obs", Name: "vnet"}
					o.Spec.ExternalRef = &v1alpha1.VirtualNetworkExternalReference{VirtualNetworkID: "vn-obs"}
					o.Status.VirtualNetworkID = "vn-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceNetworkAPI{cf: cf}
				return &VirtualNetworkReconciler{
					Client: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.NetworkAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.vnets {
					v.Name = "drifted-oob"
					cf.vnets[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.VirtualNetwork)
				o.Spec.Comment = "c2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.vnets) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.VirtualNetwork).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.VirtualNetwork)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "ZeroTrustGatewayPolicy",
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.ZeroTrustGatewayPolicy{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-gwp", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustGatewayPolicyFinalizer}},
					Spec: v1alpha1.ZeroTrustGatewayPolicySpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "gwpol",
						Filters:    []v1alpha1.ZeroTrustGatewayFilter{v1alpha1.ZeroTrustGatewayFilterDNS},
						Action:     "block",
						Traffic:    `dns.fqdn == "bad.example"`,
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.gwRules["gwp-obs"] = flarecloudflare.GatewayRule{ID: "gwp-obs", Name: "gwpol", Action: "block", Traffic: `dns.fqdn == "bad.example"`, Filters: []flarecloudflare.GatewayRuleFilter{flarecloudflare.GatewayRuleFilterDNS}}
					o.Spec.ExternalRef = &v1alpha1.ZeroTrustGatewayPolicyExternalReference{RuleID: "gwp-obs"}
					o.Status.RuleID = "gwp-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceGatewayAPI{cf: cf}
				return &ZeroTrustGatewayPolicyReconciler{
					Client: kube, APIReader: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.gwRules {
					v.Name = "drifted-oob"
					cf.gwRules[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.ZeroTrustGatewayPolicy)
				o.Spec.Name = "gwpol-v2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.gwRules) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.ZeroTrustGatewayPolicy).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.ZeroTrustGatewayPolicy)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name:                  "ZeroTrustList",
			hasOwnershipVerified:  true,
			hasDeleteAccountMatch: true,
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				o := &v1alpha1.ZeroTrustList{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "obj", UID: "uid-ztl", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustListFinalizer}},
					Spec: v1alpha1.ZeroTrustListSpec{
						AccountRef: corev1.LocalObjectReference{Name: "account"},
						Name:       "ztlist", Type: v1alpha1.ZeroTrustListTypeURL, Items: []string{"https://a.example"},
						ManagementPolicy: policy, DeletionPolicy: v1alpha1.DeletionPolicyDelete,
					},
				}
				if policy == v1alpha1.ManagementPolicyObserveOnly {
					cf.gwLists["ztl-obs"] = flarecloudflare.GatewayList{ID: "ztl-obs", Name: "ztlist", Type: flarecloudflare.GatewayListTypeURL}
					o.Spec.ExternalRef = &v1alpha1.ZeroTrustListExternalReference{ListID: "ztl-obs"}
					o.Status.ListID = "ztl-obs"
					o.Status.OwnershipVerified = true
				}
				return o
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceGatewayAPI{cf: cf}
				return &ZeroTrustListReconciler{
					Client: kube, APIReader: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.GatewayAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				for k, v := range cf.gwLists {
					v.Name = "drifted-oob"
					cf.gwLists[k] = v
				}
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.ZeroTrustList)
				o.Spec.Name = "ztlist-v2"
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { clear(cf.gwLists) },
			setAccountMismatch: func(obj client.Object) {
				obj.(*v1alpha1.ZeroTrustList).Status.AppliedAccountID = conformanceAccountID2
			},
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				o := obj.(*v1alpha1.ZeroTrustList)
				return o.Status.Conditions, &o.Status.OwnershipVerified
			},
		},
		{
			name: "ZeroTrustOrganization",
			newObject: func(policy v1alpha1.ManagementPolicy, _ bool, cf *conformanceCF) client.Object {
				cf.orgPresent = true
				cf.orgSet = flarecloudflare.Organization{AuthDomain: "team.cloudflareaccess.com", Name: "team", SessionDuration: "24h"}
				ad := "team.cloudflareaccess.com"
				name := "team"
				sd := "24h"
				return &v1alpha1.ZeroTrustOrganization{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "default", UID: "uid-org", Generation: 1, Finalizers: []string{v1alpha1.ZeroTrustOrganizationFinalizer}},
					Spec: v1alpha1.ZeroTrustOrganizationSpec{
						AccountRef:      corev1.LocalObjectReference{Name: "account"},
						AuthDomain:      &ad,
						Name:            &name,
						SessionDuration: &sd,
						ManagementPolicy: policy,
					},
				}
			},
			newReconciler: func(kube client.Client, scheme *runtime.Scheme, rec *events.FakeRecorder, cf *conformanceCF, now time.Time) reconcile.Reconciler {
				api := &conformanceOrgAPI{cf: cf}
				return &ZeroTrustOrganizationReconciler{
					Client: kube, APIReader: kube, Scheme: scheme, Recorder: rec, DriftPolicy: DriftPolicyHold,
					NewCloudflareClient: func(string, string) (flarecloudflare.OrganizationAPI, error) { return api, nil },
					Now:                 func() time.Time { return now },
				}
			},
			mutateOOB: func(cf *conformanceCF) {
				cf.orgSet.SessionDuration = "12h"
			},
			mutateSpec: func(obj client.Object) {
				o := obj.(*v1alpha1.ZeroTrustOrganization)
				sd := "8h"
				o.Spec.SessionDuration = &sd
				o.Generation++
			},
			dropRemote: func(cf *conformanceCF) { cf.orgPresent = false },
			inspect: func(obj client.Object) ([]metav1.Condition, *bool) {
				return obj.(*v1alpha1.ZeroTrustOrganization).Status.Conditions, nil
			},
		},
	}
}

func TestCRUDControllerConformance(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	scheme := conformanceScheme(t)

	setupWorld := func(t *testing.T, tc crudConformanceHarness, policy v1alpha1.ManagementPolicy) (client.Client, *conformanceCF, reconcile.Reconciler, types.NamespacedName) {
		t.Helper()
		cf := newConformanceCF()
		obj := tc.newObject(policy, false, cf)
		objs := []client.Object{
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Labels: map[string]string{"tenant": "true"}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "api-token"}, Data: map[string][]byte{"token": []byte("tok")}},
			newConformanceAccount(now),
			obj,
		}
		if tc.extraObjects != nil {
			objs = append(objs, tc.extraObjects(now)...)
		}
		kube := newConformanceClient(scheme, objs...)
		rec := events.NewFakeRecorder(16)
		r := tc.newReconciler(kube, scheme, rec, cf, now)
		return kube, cf, r, client.ObjectKeyFromObject(obj)
	}

	convergeManaged := func(t *testing.T, tc crudConformanceHarness, kube client.Client, r reconcile.Reconciler, key types.NamespacedName) {
		t.Helper()
		passes := tc.passesToConverge
		if passes == 0 {
			passes = 3
		}
		for i := 0; i < passes; i++ {
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatalf("converge pass %d failed: %v", i, err)
			}
		}
		fresh := tc.newObject(v1alpha1.ManagementPolicyManaged, false, newConformanceCF())
		if err := kube.Get(ctx, key, fresh); err != nil {
			t.Fatal(err)
		}
		conds, _ := tc.inspect(fresh)
		if rdy := meta.FindStatusCondition(conds, "Ready"); rdy == nil || rdy.Status != metav1.ConditionTrue {
			t.Fatalf("did not converge to Ready=True: %#v", conds)
		}
	}

	for _, tc := range crudConformanceSpecs() {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("DriftPolicyHold", func(t *testing.T) {
				kube, cf, r, key := setupWorld(t, tc, v1alpha1.ManagementPolicyManaged)
				convergeManaged(t, tc, kube, r, key)
				cf.resetCounts()

				// Out-of-band drift at same generation holds without Update.
				tc.mutateOOB(cf)
				if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
					t.Fatalf("DriftHold reconcile: %v", err)
				}
				cf.mu.Lock()
				updates := cf.updates
				cf.mu.Unlock()
				if updates != 0 {
					t.Fatalf("DriftPolicyHold called Update %d times, want 0", updates)
				}
				cur := tc.newObject(v1alpha1.ManagementPolicyManaged, false, newConformanceCF())
				if err := kube.Get(ctx, key, cur); err != nil {
					t.Fatal(err)
				}
				conds, _ := tc.inspect(cur)
				if rdy := meta.FindStatusCondition(conds, "Ready"); rdy == nil || rdy.Status != metav1.ConditionFalse || rdy.Reason != "DriftHold" {
					t.Fatalf("Ready = %#v, want False/DriftHold", rdy)
				}
				if acc := meta.FindStatusCondition(conds, "Accepted"); acc == nil || acc.Status != metav1.ConditionTrue {
					t.Fatalf("Accepted = %#v, want True preserved", acc)
				}

				// Spec edit (Generation++) unlocks Update and returns Ready=True.
				tc.mutateSpec(cur)
				if err := kube.Update(ctx, cur); err != nil {
					t.Fatal(err)
				}
				if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
					t.Fatalf("spec edit reconcile: %v", err)
				}
				cf.mu.Lock()
				updatesAfter := cf.updates
				cf.mu.Unlock()
				if updatesAfter == 0 {
					t.Fatal("spec edit did not trigger Update")
				}
				if err := kube.Get(ctx, key, cur); err != nil {
					t.Fatal(err)
				}
				conds, _ = tc.inspect(cur)
				if rdy := meta.FindStatusCondition(conds, "Ready"); rdy == nil || rdy.Status != metav1.ConditionTrue {
					t.Fatalf("Ready after spec edit = %#v, want True", rdy)
				}
			})

			t.Run("ObserveOnly", func(t *testing.T) {
				kube, cf, r, key := setupWorld(t, tc, v1alpha1.ManagementPolicyObserveOnly)
				cf.resetCounts()
				if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
					t.Fatalf("ObserveOnly reconcile: %v", err)
				}
				if w := cf.writes(); w != 0 {
					t.Fatalf("ObserveOnly performed %d remote writes, want 0", w)
				}
				if tc.hasOwnershipVerified {
					cur := tc.newObject(v1alpha1.ManagementPolicyObserveOnly, false, newConformanceCF())
					if err := kube.Get(ctx, key, cur); err != nil {
						t.Fatal(err)
					}
					_, own := tc.inspect(cur)
					if tc.preservesObserveOwn && own != nil && !*own {
						t.Fatal("ObserveOnly cleared pre-existing OwnershipVerified for matching remote ID")
					}
				}
			})

			t.Run("Transient503PreservesAccepted", func(t *testing.T) {
				kube, cf, r, key := setupWorld(t, tc, v1alpha1.ManagementPolicyManaged)
				convergeManaged(t, tc, kube, r, key)
				cf.mu.Lock()
				cf.getErr = cloudflareAPIError(http.StatusServiceUnavailable)
				cf.mu.Unlock()

				if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
					t.Fatal("expected transient 503 error to be returned")
				}
				cur := tc.newObject(v1alpha1.ManagementPolicyManaged, false, newConformanceCF())
				if err := kube.Get(ctx, key, cur); err != nil {
					t.Fatal(err)
				}
				conds, _ := tc.inspect(cur)
				if acc := meta.FindStatusCondition(conds, "Accepted"); acc == nil || acc.Status != metav1.ConditionTrue {
					t.Fatalf("transient 503 demoted Accepted: %#v", acc)
				}
			})

			if tc.dropRemote != nil {
				t.Run("Remote404DemotesStatus", func(t *testing.T) {
					policy := v1alpha1.ManagementPolicyManaged
					if tc.name == "ZeroTrustOrganization" {
						// Managed ZeroTrustOrganization auto-recreates when absent; ObserveOnly surfaces 404 as Ready=False.
						policy = v1alpha1.ManagementPolicyObserveOnly
					}
					kube, cf, r, key := setupWorld(t, tc, policy)
					if policy == v1alpha1.ManagementPolicyManaged {
						convergeManaged(t, tc, kube, r, key)
					} else {
						if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
							t.Fatalf("ObserveOnly converge: %v", err)
						}
					}
					cf.mu.Lock()
					tc.dropRemote(cf)
					cf.mu.Unlock()

					_, _ = r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
					cur := tc.newObject(policy, false, newConformanceCF())
					if err := kube.Get(ctx, key, cur); err != nil {
						t.Fatal(err)
					}
					conds, _ := tc.inspect(cur)
					rdy := meta.FindStatusCondition(conds, "Ready")
					acc := meta.FindStatusCondition(conds, "Accepted")
					if rdy == nil || rdy.Status != metav1.ConditionFalse || acc == nil || acc.Status != metav1.ConditionFalse {
						t.Fatalf("404 did not demote Ready & Accepted to False: rdy=%#v acc=%#v", rdy, acc)
					}
					if tc.expectsRemoteMissing && (rdy.Reason != "RemoteMissing" || acc.Reason != "RemoteMissing") {
						t.Fatalf("404 reason = (%q, %q), want RemoteMissing", rdy.Reason, acc.Reason)
					}
				})
			}

			if tc.hasDeleteAccountMatch {
				t.Run("DeleteAccountMismatchBlocked", func(t *testing.T) {
					kube, cf, r, key := setupWorld(t, tc, v1alpha1.ManagementPolicyManaged)
					convergeManaged(t, tc, kube, r, key)
					cur := tc.newObject(v1alpha1.ManagementPolicyManaged, false, newConformanceCF())
					if err := kube.Get(ctx, key, cur); err != nil {
						t.Fatal(err)
					}
					tc.setAccountMismatch(cur)
					if err := kube.Status().Update(ctx, cur); err != nil {
						t.Fatal(err)
					}
					if err := kube.Delete(ctx, cur); err != nil {
						t.Fatal(err)
					}
					cf.resetCounts()
					if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
						t.Fatalf("unexpected error on terminal delete account mismatch block: %v", err)
					}
					cf.mu.Lock()
					dels := cf.deletes
					cf.mu.Unlock()
					if dels != 0 {
						t.Fatalf("delete account mismatch executed %d remote deletes, want 0", dels)
					}
					if err := kube.Get(ctx, key, cur); err != nil {
						t.Fatalf("object removed despite account mismatch: %v", err)
					}
					if len(cur.GetFinalizers()) == 0 {
						t.Fatal("finalizer removed despite delete account mismatch")
					}
					conds, _ := tc.inspect(cur)
					if blocked := meta.FindStatusCondition(conds, "CleanupBlocked"); blocked == nil || blocked.Status != metav1.ConditionTrue {
						t.Fatalf("CleanupBlocked = %#v, want True", blocked)
					}
				})
			}
		})
	}
}
