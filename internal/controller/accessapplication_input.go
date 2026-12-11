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
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/gatewayapi"
)

type accessDependencyPendingError struct {
	message string
}

func (err accessDependencyPendingError) Error() string { return err.message }

func isAccessDependencyPendingError(err error) bool {
	var pendingErr accessDependencyPendingError
	return errors.As(err, &pendingErr)
}

func isConvergedPendingDependency(
	generation int64,
	appliedGeneration int64,
	appliedAccountID string,
	wantAccountID string,
	conditions []metav1.Condition,
	conditionType string,
) bool {
	if !conditionPending(conditions, conditionType) {
		return false
	}
	for i := range conditions {
		if conditions[i].Type == conditionType && conditions[i].ObservedGeneration != generation {
			return false
		}
	}
	if appliedGeneration != generation || (generation > 0 && appliedGeneration == 0) {
		return false
	}
	return wantAccountID != "" && appliedAccountID == wantAccountID
}

func dependencyAccountMatches(appliedAccountID, wantAccountID string) bool {
	return appliedAccountID == "" || wantAccountID == "" || appliedAccountID == wantAccountID
}

func authorizeAccessNamespacePlatformObject(ctx context.Context, kube client.Client, namespaceName string, account *v1alpha1.CloudflareAccount, request authz.Request) error {
	var namespace corev1.Namespace
	if err := kube.Get(ctx, types.NamespacedName{Name: namespaceName}, &namespace); err != nil {
		return classifyKubeLookupError(err, authz.ReasonRefNotPermitted, fmt.Sprintf("get namespace %q", namespaceName))
	}
	decision := authz.Evaluate(account, &namespace, request)
	if !decision.Allowed {
		return faults.WrapMessage(faults.ClassGrantDenied, decision.Reason, decision.Message, accessValidationError{reason: decision.Reason, message: decision.Message})
	}
	return nil
}

func (r *AccessApplicationReconciler) verifyAccessDependencyStatus(
	ctx context.Context,
	targetNamespace string,
	account *v1alpha1.CloudflareAccount,
	authzReq authz.Request,
	generation int64,
	appliedGeneration int64,
	appliedAccountID string,
	conditions []metav1.Condition,
	conditionType string,
	notAcceptedErr error,
	pendingErr error,
	accountReady bool,
) error {
	if account == nil {
		return notAcceptedErr
	}
	if err := authorizeAccessNamespacePlatformObject(ctx, r.Client, targetNamespace, account, authzReq); err != nil {
		return err
	}
	generationCurrent := appliedGeneration == 0 || appliedGeneration == generation
	accepted := conditionTrueAtGeneration(conditions, conditionType, generation) &&
		dependencyAccountMatches(appliedAccountID, account.Spec.AccountID) &&
		generationCurrent
	if accepted {
		return nil
	}
	if !isConvergedPendingDependency(generation, appliedGeneration, appliedAccountID, account.Spec.AccountID, conditions, conditionType) {
		return notAcceptedErr
	}
	if accountReady {
		return pendingErr
	}
	return nil
}

func (r *AccessApplicationReconciler) validateLocalAccessPolicyRules(ctx context.Context, namespace string, account *v1alpha1.CloudflareAccount, accountReady, bound bool, visited map[types.NamespacedName]struct{}, ruleSets ...[]v1alpha1.AccessRule) error {
	if visited == nil {
		visited = make(map[types.NamespacedName]struct{})
	}
	var audit faults.Audit
	for _, rules := range ruleSets {
		for i := range rules {
			if err := r.validateLocalAccessRule(ctx, namespace, account, rules[i], accountReady, bound, visited); err != nil {
				if f, ok := faults.Classify(err); ok && f.Class != faults.ClassNone {
					audit.RecordFault(faults.WrapMessage(f.Class, f.Reason, fmt.Sprintf("resolve Access rule %d: %v", i, err), err))
					continue
				}
				if isAccessDependencyPendingError(err) {
					audit.RecordFault(faults.WrapMessage(faults.ClassPending, "Pending", err.Error(), err))
					continue
				}
				wrapped := fmt.Errorf("resolve Access rule %d: %w", i, err)
				if isAccessDependencyDeleted(err) {
					class := faults.ClassInvalid
					if bound {
						class = faults.ClassBoundDepDeleted
					}
					audit.RecordFault(faults.WrapMessage(class, "TargetNotFound", wrapped.Error(), wrapped))
					continue
				}
				var validation accessValidationError
				if _, disp, _ := classifyReconcileError(wrapped, ""); disp == dispositionRetry && !errors.As(err, &validation) {
					audit.RecordFault(faults.WrapMessage(faults.ClassTransient, accessValidationReason(wrapped), wrapped.Error(), wrapped))
					continue
				}
				audit.RecordError(wrapped, faults.ClassInvalid, accessValidationReason(err))
			}
		}
	}
	if dominant, ok := audit.Dominant(); ok {
		return dominant
	}
	return nil
}

func (r *AccessApplicationReconciler) validateLocalAccessRule(ctx context.Context, namespace string, account *v1alpha1.CloudflareAccount, rule v1alpha1.AccessRule, accountReady, bound bool, visited map[types.NamespacedName]struct{}) error {
	set := 0
	for _, present := range []bool{rule.Email != nil, rule.EmailDomain != nil, rule.EmailList != nil, rule.Everyone != nil, rule.IP != nil, rule.IPList != nil, rule.Certificate != nil, rule.CommonName != nil, rule.Group != nil, rule.AzureAD != nil, rule.GitHubOrganization != nil, rule.GSuite != nil, rule.Okta != nil, rule.SAML != nil, rule.OIDC != nil, rule.ServiceToken != nil, rule.AnyValidServiceToken != nil, rule.ExternalEvaluation != nil, rule.Geo != nil, rule.AuthMethod != nil, rule.DevicePosture != nil, rule.LoginMethod != nil, rule.AuthContext != nil, rule.LinkedAppToken != nil, rule.UserRiskScore != nil, rule.CloudflareAccountMember != nil} {
		if present {
			set++
		}
	}
	if set != 1 {
		return accessValidationError{reason: "Invalid", message: fmt.Sprintf("expected exactly one rule field, got %d", set)}
	}
	checkStatus := func(targetNamespace, kind string, generation, appliedGeneration int64, appliedAccountID string, conditions []metav1.Condition, authzReq authz.Request) error {
		return r.verifyAccessDependencyStatus(
			ctx, targetNamespace, account, authzReq,
			generation, appliedGeneration, appliedAccountID, conditions, "Accepted",
			accessValidationError{reason: "Pending", message: fmt.Sprintf("referenced %s is not Accepted", kind)},
			accessDependencyPendingError{message: fmt.Sprintf("referenced %s is recovering after account verification", kind)},
			accountReady,
		)
	}
	switch {
	case rule.EmailList != nil:
		return r.validateLocalAccessListRule(ctx, namespace, account, *rule.EmailList, accountReady)
	case rule.IPList != nil:
		return r.validateLocalAccessListRule(ctx, namespace, account, *rule.IPList, accountReady)
	case rule.Group != nil:
		if rule.Group.GroupRef.ExternalID != "" {
			return authorizeAccessExternalReference(ctx, r.Client, namespace, account)
		}
		targetNamespace := referenceNamespace(namespace, rule.Group.GroupRef)
		if err := authorizeAccessReference(ctx, r.Client, namespace, targetNamespace, account, "AccessGroup"); err != nil {
			return err
		}
		var obj v1alpha1.AccessGroup
		if err := r.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: rule.Group.GroupRef.Name}, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				return accessDependencyDeletedError{err: fmt.Errorf("referenced AccessGroup %s/%s was not found", targetNamespace, rule.Group.GroupRef.Name)}
			}
			return err
		}
		if !obj.DeletionTimestamp.IsZero() {
			return accessDependencyDeletedError{err: errors.New("referenced AccessGroup is deleting")}
		}
		if obj.Spec.AccountRef.Name != account.Name {
			return faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced AccessGroup uses CloudflareAccount %q, want %q", obj.Spec.AccountRef.Name, account.Name))
		}
		var groupAudit faults.Audit
		if obj.Status.GroupID == "" {
			recordAuditDependencyError(&groupAudit, bound, unacceptedDependencyFault("referenced AccessGroup is not ready", obj.Status.Conditions, "Pending"))
		} else {
			recordAuditDependencyError(&groupAudit, bound, checkStatus(targetNamespace, "AccessGroup", obj.Generation, obj.Status.AppliedGeneration, obj.Status.AppliedAccountID, obj.Status.Conditions, authz.Request{PlatformObject: true}))
		}
		groupKey := types.NamespacedName{Namespace: targetNamespace, Name: obj.Name}
		if _, seen := visited[groupKey]; !seen {
			visited[groupKey] = struct{}{}
			recordAuditDependencyError(&groupAudit, bound, r.validateLocalAccessPolicyRules(ctx, targetNamespace, account, accountReady, bound, visited, obj.Spec.Include, obj.Spec.Require, obj.Spec.Exclude))
		}
		if dominant, ok := groupAudit.Dominant(); ok {
			return dominant
		}
		return nil
	case rule.AzureAD != nil, rule.GitHubOrganization != nil, rule.GSuite != nil, rule.Okta != nil, rule.SAML != nil, rule.OIDC != nil, rule.LoginMethod != nil, rule.AuthContext != nil:
		var ref v1alpha1.AccessObjectReference
		switch {
		case rule.AzureAD != nil:
			ref = rule.AzureAD.IdentityProviderRef
		case rule.GitHubOrganization != nil:
			ref = rule.GitHubOrganization.IdentityProviderRef
		case rule.GSuite != nil:
			ref = rule.GSuite.IdentityProviderRef
		case rule.Okta != nil:
			ref = rule.Okta.IdentityProviderRef
		case rule.SAML != nil:
			ref = rule.SAML.IdentityProviderRef
		case rule.OIDC != nil:
			ref = rule.OIDC.IdentityProviderRef
		case rule.LoginMethod != nil:
			ref = rule.LoginMethod.IdentityProviderRef
		case rule.AuthContext != nil:
			ref = rule.AuthContext.IdentityProviderRef
		}
		if ref.ExternalID != "" {
			return authorizeAccessExternalReference(ctx, r.Client, namespace, account)
		}
		targetNamespace := referenceNamespace(namespace, ref)
		if err := authorizeAccessReference(ctx, r.Client, namespace, targetNamespace, account, "IdentityProvider"); err != nil {
			return err
		}
		var obj v1alpha1.IdentityProvider
		if err := r.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: ref.Name}, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				return accessDependencyDeletedError{err: fmt.Errorf("referenced IdentityProvider %s/%s was not found", targetNamespace, ref.Name)}
			}
			return err
		}
		if !obj.DeletionTimestamp.IsZero() {
			return accessDependencyDeletedError{err: errors.New("referenced IdentityProvider is deleting")}
		}
		if obj.Spec.AccountRef.Name != account.Name {
			return faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced IdentityProvider uses CloudflareAccount %q, want %q", obj.Spec.AccountRef.Name, account.Name))
		}
		if obj.Status.IDPID == "" {
			return accessValidationError{reason: "Pending", message: "referenced IdentityProvider is not ready"}
		}
		return checkStatus(targetNamespace, "IdentityProvider", obj.Generation, obj.Status.AppliedGeneration, obj.Status.AppliedAccountID, obj.Status.Conditions, authz.Request{PlatformObject: true})
	case rule.ServiceToken != nil:
		if rule.ServiceToken.TokenRef.ExternalID != "" {
			return authorizeAccessExternalReference(ctx, r.Client, namespace, account)
		}
		targetNamespace := referenceNamespace(namespace, rule.ServiceToken.TokenRef)
		if err := authorizeAccessReference(ctx, r.Client, namespace, targetNamespace, account, "ServiceToken"); err != nil {
			return err
		}
		var obj v1alpha1.ServiceToken
		if err := r.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: rule.ServiceToken.TokenRef.Name}, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				return accessDependencyDeletedError{err: fmt.Errorf("referenced ServiceToken %s/%s was not found", targetNamespace, rule.ServiceToken.TokenRef.Name)}
			}
			return err
		}
		if !obj.DeletionTimestamp.IsZero() {
			return accessDependencyDeletedError{err: errors.New("referenced ServiceToken is deleting")}
		}
		if obj.Spec.AccountRef.Name != account.Name {
			return faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced ServiceToken uses CloudflareAccount %q, want %q", obj.Spec.AccountRef.Name, account.Name))
		}
		if obj.Status.TokenID == "" {
			return accessValidationError{reason: "Pending", message: "referenced ServiceToken is not ready"}
		}
		return checkStatus(targetNamespace, "ServiceToken", obj.Generation, obj.Status.AppliedGeneration, obj.Status.AppliedAccountID, obj.Status.Conditions, authz.Request{Zone: obj.Spec.Zone, PlatformObject: true})
	case rule.DevicePosture != nil:
		if rule.DevicePosture.RuleRef.ExternalID != "" {
			return authorizeAccessExternalReference(ctx, r.Client, namespace, account)
		}
		targetNamespace := referenceNamespace(namespace, rule.DevicePosture.RuleRef)
		if err := authorizeAccessReference(ctx, r.Client, namespace, targetNamespace, account, "DevicePostureRule"); err != nil {
			return err
		}
		var obj v1alpha1.DevicePostureRule
		if err := r.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: rule.DevicePosture.RuleRef.Name}, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				return accessDependencyDeletedError{err: fmt.Errorf("referenced DevicePostureRule %s/%s was not found", targetNamespace, rule.DevicePosture.RuleRef.Name)}
			}
			return err
		}
		if !obj.DeletionTimestamp.IsZero() {
			return accessDependencyDeletedError{err: errors.New("referenced DevicePostureRule is deleting")}
		}
		if obj.Spec.AccountRef.Name != account.Name {
			return faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced DevicePostureRule uses CloudflareAccount %q, want %q", obj.Spec.AccountRef.Name, account.Name))
		}
		var postureAudit faults.Audit
		if obj.Status.RuleID == "" {
			recordAuditDependencyError(&postureAudit, bound, unacceptedDependencyFault("referenced DevicePostureRule is not ready", obj.Status.Conditions, "Pending"))
		} else {
			recordAuditDependencyError(&postureAudit, bound, checkStatus(targetNamespace, "DevicePostureRule", obj.Generation, obj.Status.AppliedGeneration, obj.Status.AppliedAccountID, obj.Status.Conditions, authz.Request{PlatformObject: true}))
		}
		if intRef := obj.Spec.Input.IntegrationRef; intRef != nil && intRef.ExternalID == "" {
			recordAuditDependencyError(&postureAudit, bound, r.validatePostureRuleIntegration(ctx, targetNamespace, account, obj.Spec.Type, intRef, checkStatus))
		}
		if dominant, ok := postureAudit.Dominant(); ok {
			return dominant
		}
		return nil
	}
	return nil
}

func (r *AccessApplicationReconciler) validatePostureRuleIntegration(
	ctx context.Context,
	ruleNamespace string,
	account *v1alpha1.CloudflareAccount,
	ruleType v1alpha1.DevicePostureRuleType,
	intRef *v1alpha1.DevicePostureIntegrationReference,
	checkStatus func(targetNamespace, kind string, generation, appliedGeneration int64, appliedAccountID string, conditions []metav1.Condition, authzReq authz.Request) error,
) error {
	if intRef.ObjectRef == nil {
		return accessValidationError{reason: "Invalid", message: "referenced DevicePostureRule has empty integration objectRef"}
	}
	integrationNamespace := ruleNamespace
	if intRef.ObjectRef.Namespace != "" {
		integrationNamespace = intRef.ObjectRef.Namespace
	}
	if err := authorizeAccessNamespacePlatformObject(ctx, r.Client, ruleNamespace, account, authz.Request{PlatformObject: true, DevicePostureIntegrationRef: integrationNamespace != ruleNamespace}); err != nil {
		return err
	}
	var integration v1alpha1.DevicePostureIntegration
	if err := r.Get(ctx, types.NamespacedName{Namespace: integrationNamespace, Name: intRef.ObjectRef.Name}, &integration); err != nil {
		if apierrors.IsNotFound(err) {
			return accessDependencyDeletedError{err: fmt.Errorf("referenced DevicePostureIntegration %s/%s was not found", integrationNamespace, intRef.ObjectRef.Name)}
		}
		return err
	}
	if !integration.DeletionTimestamp.IsZero() {
		return accessDependencyDeletedError{err: errors.New("referenced DevicePostureIntegration is deleting")}
	}
	if integration.Spec.AccountRef.Name != account.Name {
		return faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced DevicePostureIntegration uses CloudflareAccount %q, want %q", integration.Spec.AccountRef.Name, account.Name))
	}
	if integration.Status.IntegrationID == "" {
		return accessValidationError{reason: "Pending", message: "referenced DevicePostureIntegration is not ready"}
	}
	if expected, ok := devicePostureIntegrationTypeForRule(ruleType); ok && integration.Spec.Type != expected {
		return accessValidationError{reason: "Invalid", message: fmt.Sprintf("referenced DevicePostureIntegration type %q is not valid for %s; want %q", integration.Spec.Type, ruleType, expected)}
	}
	return checkStatus(integrationNamespace, "DevicePostureIntegration", integration.Generation, integration.Status.AppliedGeneration, integration.Status.AppliedAccountID, integration.Status.Conditions, authz.Request{PlatformObject: true})
}

func (r *AccessApplicationReconciler) validateLocalAccessListRule(ctx context.Context, namespace string, account *v1alpha1.CloudflareAccount, rule v1alpha1.AccessListRule, accountReady bool) error {
	if rule.ListID != "" {
		return authorizeAccessExternalReference(ctx, r.Client, namespace, account)
	}
	if rule.ListRef == nil {
		return accessValidationError{reason: "Invalid", message: "listId or listRef is required"}
	}
	targetNamespace := referenceNamespace(namespace, *rule.ListRef)
	if err := authorizeAccessReference(ctx, r.Client, namespace, targetNamespace, account, "ZeroTrustList"); err != nil {
		return err
	}
	var obj v1alpha1.ZeroTrustList
	if err := r.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: rule.ListRef.Name}, &obj); err != nil {
		if apierrors.IsNotFound(err) {
			return accessDependencyDeletedError{err: fmt.Errorf("referenced ZeroTrustList %s/%s was not found", targetNamespace, rule.ListRef.Name)}
		}
		return err
	}
	if !obj.DeletionTimestamp.IsZero() {
		return accessDependencyDeletedError{err: errors.New("referenced ZeroTrustList is deleting")}
	}
	if obj.Spec.AccountRef.Name != account.Name {
		return faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced ZeroTrustList uses CloudflareAccount %q, want %q", obj.Spec.AccountRef.Name, account.Name))
	}
	if obj.Status.ListID == "" {
		return accessValidationError{reason: "Pending", message: "referenced ZeroTrustList is not ready"}
	}
	return r.verifyAccessDependencyStatus(
		ctx, targetNamespace, account, authz.Request{PlatformObject: true},
		obj.Generation, obj.Status.AppliedGeneration, obj.Status.AppliedAccountID, obj.Status.Conditions, "Accepted",
		accessValidationError{reason: "Pending", message: "referenced ZeroTrustList is not Accepted"},
		accessDependencyPendingError{message: "referenced ZeroTrustList is recovering after account verification"},
		accountReady,
	)
}

// accessApplicationPoliciesEmbedded reports whether every attached policy in a
// listed application is embedded with its decision, which is how Cloudflare
// returns an attachment to a policy that still exists.
func accessApplicationPoliciesEmbedded(application flarecloudflare.AccessApplication) bool {
	for _, policy := range application.Policies {
		if policy.ID == "" || policy.Decision == "" {
			return false
		}
	}
	return true
}

// listedIdentityProviders reports whether every referenced identity provider
// appears in the sweep pass's provider listing. With no references it holds
// without a listing; with references, a pass that took no listing proves
// nothing and does not confirm.
func listedIdentityProviders(listing flarecloudflare.AccessApplicationListing, ids []string) bool {
	if len(ids) == 0 {
		return true
	}
	if listing.IdentityProviders == nil {
		return false
	}
	for _, id := range ids {
		if _, found := listing.IdentityProviders[id]; !found {
			return false
		}
	}
	return true
}

// listedCustomPages reports whether every referenced custom page appears in
// the sweep pass's custom page listing, still with at most one page per type,
// which is what the reconciler's own reference check requires.
func listedCustomPages(listing flarecloudflare.AccessApplicationListing, ids []string) bool {
	if len(ids) == 0 {
		return true
	}
	if listing.CustomPages == nil {
		return false
	}
	types := make(map[v1alpha1.AccessCustomPageType]struct{}, len(ids))
	for _, id := range ids {
		page, found := listing.CustomPages[id]
		if !found {
			return false
		}
		if _, duplicate := types[page.Type]; duplicate {
			return false
		}
		types[page.Type] = struct{}{}
	}
	return true
}

// remoteReferenceChecks queues confirmations that Cloudflare objects referenced
// by an AccessApplication still exist. The reference resolvers run before the
// freshness gate, so a remote read there would be paid on every pass, including
// the ones the gate lets skip Cloudflare entirely. The resolvers therefore take
// the referenced ID from the spec or the referenced object's status and queue
// the read; the reconciler runs the queue only on passes that go to Cloudflare
// anyway (closed gate, ObserveOnly, or a latched revocation).
type remoteReferenceChecks []func(context.Context) error

func (checks *remoteReferenceChecks) add(check func(context.Context) error) {
	*checks = append(*checks, check)
}

// run executes the queued checks in order and returns the first failure.
func (checks remoteReferenceChecks) run(ctx context.Context) error {
	for _, check := range checks {
		if err := check(ctx); err != nil {
			return err
		}
	}
	return nil
}

// runAudit executes every queued check into a faults.Audit so security faults
// always dominate non-security or transient failures regardless of order.
func (checks remoteReferenceChecks) runAudit(ctx context.Context) error {
	var audit faults.Audit
	for _, check := range checks {
		if err := check(ctx); err != nil {
			audit.RecordError(err, faults.ClassInvalid, accessValidationReason(err))
		}
	}
	if dominant, ok := audit.Dominant(); ok {
		return dominant
	}
	return nil
}

// confirmResolvedID rejects a remote read that answered with a different
// object than the one referenced; the referenced ID is already part of the
// desired input and the gate hash.
func confirmResolvedID(subject, want, got string) error {
	if got != want {
		return accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the %s %q resolved to a different remote object %q", subject, want, got)}
	}
	return nil
}

func unacceptedDependencyFault(message string, conditions []metav1.Condition, defaultReason string) error {
	unaccepted := unacceptedDependencyError(message, conditions, defaultReason)
	if unaccepted.reason == authz.ReasonRefNotPermitted {
		return faults.WrapMessage(faults.ClassGrantDenied, unaccepted.reason, unaccepted.message, unaccepted)
	}
	return unaccepted
}

func recordAuditDependencyError(audit *faults.Audit, bound bool, err error) {
	if err == nil {
		return
	}
	if f, ok := faults.Classify(err); ok && f.Class != faults.ClassNone {
		if bound && f.Class == faults.ClassInvalid && isAccessDependencyDeleted(err) {
			cause := f.Cause
			if cause == nil {
				cause = f
			}
			audit.RecordFault(faults.WrapMessage(faults.ClassBoundDepDeleted, "TargetNotFound", f.Error(), cause))
			return
		}
		audit.RecordFault(f)
		return
	}
	if isAccessDependencyPendingError(err) {
		audit.RecordFault(faults.WrapMessage(faults.ClassPending, "Pending", err.Error(), err))
		return
	}
	if isAccessDependencyDeleted(err) {
		class := faults.ClassInvalid
		if bound {
			class = faults.ClassBoundDepDeleted
		}
		audit.RecordFault(faults.WrapMessage(class, "TargetNotFound", err.Error(), err))
		return
	}
	var validation accessValidationError
	if _, disp, _ := classifyReconcileError(err, ""); disp == dispositionRetry && !errors.As(err, &validation) {
		audit.RecordFault(faults.WrapMessage(faults.ClassTransient, accessValidationReason(err), err.Error(), err))
		return
	}
	audit.RecordError(err, faults.ClassInvalid, accessValidationReason(err))
}

func canonicalAccessPolicyRefKey(defaultNamespace string, reference v1alpha1.AccessApplicationPolicyReference) string {
	switch {
	case reference.ExternalRef != nil && reference.ExternalRef.PolicyID != "":
		return "ext:" + reference.ExternalRef.PolicyID
	case reference.PolicyRef != nil && reference.PolicyRef.Name != "":
		ns := reference.PolicyRef.Namespace
		if ns == "" {
			ns = defaultNamespace
		}
		return "ref:" + ns + "/" + reference.PolicyRef.Name
	default:
		return ""
	}
}

func canonicalAccessPolicyRefs(defaultNamespace string, refs []v1alpha1.AccessApplicationPolicyReference) []string {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(refs))
	keys := make([]string, 0, len(refs))
	for _, ref := range refs {
		key := canonicalAccessPolicyRefKey(defaultNamespace, ref)
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func isAppliedPolicyReference(application *v1alpha1.AccessApplication, reference v1alpha1.AccessApplicationPolicyReference) bool {
	if application == nil || len(application.Status.AppliedPolicies) == 0 {
		return false
	}
	key := canonicalAccessPolicyRefKey(application.Namespace, reference)
	return key != "" && slices.Contains(application.Status.AppliedPolicies, key)
}

func (r *AccessApplicationReconciler) resolvePolicies(ctx context.Context, application *v1alpha1.AccessApplication, account *v1alpha1.CloudflareAccount, remote AccessApplicationCloudflareClient, checks *remoteReferenceChecks) ([]string, error) {
	ids := make([]string, 0, len(application.Spec.Policies))
	var namespace corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: application.Namespace}, &namespace); err != nil {
		return nil, classifyKubeLookupError(err, authz.ReasonRefNotPermitted, fmt.Sprintf("get AccessApplication namespace %q", application.Namespace))
	}
	var policyAudit faults.Audit
	bound := accessApplicationGenerationBound(application)
	specPolicyKeys := make(map[string]struct{}, len(application.Spec.Policies))
	for _, reference := range application.Spec.Policies {
		entryBound := bound || isAppliedPolicyReference(application, reference)
		if key := canonicalAccessPolicyRefKey(application.Namespace, reference); key != "" {
			specPolicyKeys[key] = struct{}{}
		}
		recordPolicyErr := func(err error) {
			recordAuditDependencyError(&policyAudit, entryBound, err)
		}
		if reference.ExternalRef != nil {
			if decision := authz.Evaluate(account, &namespace, authz.Request{PlatformObject: true}); !decision.Allowed {
				recordPolicyErr(faults.WrapMessage(faults.ClassGrantDenied, decision.Reason,
					fmt.Sprintf("external Access policy %q: %s", reference.ExternalRef.PolicyID, decision.Message),
					accessValidationError{reason: decision.Reason, message: decision.Message}))
				continue
			}
			policyID := reference.ExternalRef.PolicyID
			boundOrInitial := entryBound || application.Status.ObservedGeneration == 0
			if remote != nil {
				checks.add(func(ctx context.Context) error {
					policy, err := remote.GetAccessPolicy(ctx, policyID)
					if err != nil {
						if isRemoteNotFound(err) {
							class := faults.ClassInvalid
							if boundOrInitial {
								class = faults.ClassBoundDepDeleted
							}
							return newPollWaitFault(class, "TargetNotFound", externalRefNotFoundRequeue, err, "external Access policy %q could not be resolved: %v", policyID, err)
						}
						return fmt.Errorf("resolve external Access policy %q: %w", policyID, err)
					}
					if err := confirmResolvedID("external Access policy", policyID, policy.ID); err != nil {
						return err
					}
					if len(application.Spec.TargetRefs) > 0 &&
						application.Spec.OriginJWT.Mode != v1alpha1.AccessOriginJWTModeDisabled &&
						strings.EqualFold(policy.Decision, string(v1alpha1.AccessPolicyDecisionBypass)) &&
						r.Recorder != nil {
						r.Recorder.Eventf(application, nil, corev1.EventTypeWarning, "BypassPolicyWithOriginJWTRequired", "ReconcileAccessApplication",
							"External Access policy %q has decision Bypass while spec.originJWT.mode is Required; Cloudflare Edge Bypass requests carry no Cf-Access-Jwt-Assertion header and fail closed with 401 at Envoy unless spec.originJWT.mode=Disabled", policyID)
					}
					return nil
				})
			}
			ids = append(ids, policyID)
			continue
		}
		if reference.PolicyRef == nil {
			recordPolicyErr(accessValidationError{reason: "Invalid", message: "policy reference is empty"})
			continue
		}
		policyNamespace := reference.PolicyRef.Namespace
		if policyNamespace == "" {
			policyNamespace = application.Namespace
		}
		var policy v1alpha1.AccessPolicy
		if err := r.Get(ctx, types.NamespacedName{Namespace: policyNamespace, Name: reference.PolicyRef.Name}, &policy); err != nil {
			if apierrors.IsNotFound(err) {
				recordPolicyErr(accessDependencyDeletedError{
					err: accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the AccessPolicy %s/%s was not found", policyNamespace, reference.PolicyRef.Name)},
				})
				continue
			}
			recordPolicyErr(fmt.Errorf("get AccessPolicy %s/%s: %w", policyNamespace, reference.PolicyRef.Name, err))
			continue
		}
		if policy.Spec.AccountRef.Name != account.Name {
			recordPolicyErr(faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted,
				fmt.Sprintf("the AccessPolicy %s/%s uses CloudflareAccount %q, want %q", policyNamespace, policy.Name, policy.Spec.AccountRef.Name, account.Name)))
			continue
		}
		if policyNamespace != application.Namespace {
			if decision := authz.Evaluate(account, &namespace, authz.Request{AccessPolicyRef: true}); !decision.Allowed {
				recordPolicyErr(faults.WrapMessage(faults.ClassGrantDenied, decision.Reason,
					fmt.Sprintf("the AccessPolicy %s/%s: %s", policyNamespace, policy.Name, decision.Message),
					accessValidationError{
						reason:  decision.Reason,
						message: fmt.Sprintf("the AccessPolicy %s/%s: %s", policyNamespace, policy.Name, decision.Message),
					}))
				continue
			}
		}
		if !policy.DeletionTimestamp.IsZero() {
			recordPolicyErr(accessDependencyDeletedError{
				err: fmt.Errorf("the AccessPolicy %s/%s is deleting", policyNamespace, policy.Name),
			})
			continue
		}
		if policy.Status.PolicyID == "" {
			recordPolicyErr(unacceptedDependencyFault(fmt.Sprintf("the AccessPolicy %s/%s is not accepted", policyNamespace, policy.Name), policy.Status.Conditions, "Pending"))
			recordPolicyErr(r.validateLocalAccessPolicyRules(ctx, policyNamespace, account, remote != nil, entryBound, nil, policy.Spec.Include, policy.Spec.Require, policy.Spec.Exclude))
			continue
		}
		statusErr := r.verifyAccessDependencyStatus(
			ctx, policyNamespace, account, authz.Request{PlatformObject: true},
			policy.Generation, policy.Status.AppliedGeneration, policy.Status.AppliedAccountID, policy.Status.Conditions, accessApplicationConditionAccepted,
			accessValidationError{reason: "Pending", message: fmt.Sprintf("the AccessPolicy %s/%s is not accepted", policyNamespace, policy.Name)},
			accessDependencyPendingError{message: fmt.Sprintf("the AccessPolicy %s/%s is recovering after account verification", policyNamespace, policy.Name)},
			remote != nil,
		)
		recordPolicyErr(statusErr)
		ruleErr := r.validateLocalAccessPolicyRules(ctx, policyNamespace, account, remote != nil, entryBound, nil, policy.Spec.Include, policy.Spec.Require, policy.Spec.Exclude)
		recordPolicyErr(ruleErr)
		policyID := policy.Status.PolicyID
		if remote != nil && effectiveManagementPolicy(policy.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly &&
			!faults.ClassOf(statusErr).IsSecurity() && !faults.ClassOf(ruleErr).IsSecurity() {
			policyName := policy.Name
			boundOrInitial := entryBound || application.Status.ObservedGeneration == 0
			checks.add(func(ctx context.Context) error {
				observed, err := remote.GetAccessPolicy(ctx, policyID)
				if err != nil {
					if isRemoteNotFound(err) {
						class := faults.ClassInvalid
						if boundOrInitial {
							class = faults.ClassBoundDepDeleted
						}
						return newPollWaitFault(class, "TargetNotFound", externalRefNotFoundRequeue, err, "the AccessPolicy %s/%s remote policy could not be resolved: %v", policyNamespace, policyName, err)
					}
					return fmt.Errorf("resolve AccessPolicy %s/%s remote policy: %w", policyNamespace, policyName, err)
				}
				return confirmResolvedID("AccessPolicy "+policyNamespace+"/"+policyName, policyID, observed.ID)
			})
		}
		if statusErr != nil || ruleErr != nil {
			continue
		}
		if len(application.Spec.TargetRefs) > 0 &&
			application.Spec.OriginJWT.Mode != v1alpha1.AccessOriginJWTModeDisabled &&
			policy.Spec.Decision == v1alpha1.AccessPolicyDecisionBypass &&
			r.Recorder != nil {
			r.Recorder.Eventf(application, nil, corev1.EventTypeWarning, "BypassPolicyWithOriginJWTRequired", "ReconcileAccessApplication",
				"AccessPolicy %s/%s has decision Bypass while spec.originJWT.mode is Required; Cloudflare Edge Bypass requests carry no Cf-Access-Jwt-Assertion header and fail closed with 401 at Envoy unless spec.originJWT.mode=Disabled", policyNamespace, policy.Name)
		}
		ids = append(ids, policyID)
	}
	if !bound && application.Status.ApplicationID != "" {
		for _, appliedKey := range application.Status.AppliedPolicies {
			if _, stillInSpec := specPolicyKeys[appliedKey]; stillInSpec {
				continue
			}
			switch {
			case strings.HasPrefix(appliedKey, "ext:"):
				if remote == nil {
					continue
				}
				policyID := strings.TrimPrefix(appliedKey, "ext:")
				checks.add(func(ctx context.Context) error {
					policy, err := remote.GetAccessPolicy(ctx, policyID)
					if err != nil {
						if isRemoteNotFound(err) {
							return faults.WrapMessage(faults.ClassBoundDepDeleted, "TargetNotFound",
								fmt.Sprintf("applied external Access policy %q could not be resolved: %v", policyID, err),
								accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("applied external Access policy %q could not be resolved: %v", policyID, err)})
						}
						return fmt.Errorf("resolve applied external Access policy %q: %w", policyID, err)
					}
					return confirmResolvedID("applied external Access policy", policyID, policy.ID)
				})
			case strings.HasPrefix(appliedKey, "ref:"):
				rest := strings.TrimPrefix(appliedKey, "ref:")
				policyNS, policyName, ok := strings.Cut(rest, "/")
				if !ok || policyNS == "" || policyName == "" {
					continue
				}
				var appliedPolicy v1alpha1.AccessPolicy
				if err := r.Get(ctx, types.NamespacedName{Namespace: policyNS, Name: policyName}, &appliedPolicy); err != nil {
					if apierrors.IsNotFound(err) {
						recordAuditDependencyError(&policyAudit, true, accessDependencyDeletedError{
							err: accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("applied AccessPolicy %s/%s was not found", policyNS, policyName)},
						})
						continue
					}
					recordAuditDependencyError(&policyAudit, true, fmt.Errorf("get applied AccessPolicy %s/%s: %w", policyNS, policyName, err))
					continue
				}
				if !appliedPolicy.DeletionTimestamp.IsZero() {
					recordAuditDependencyError(&policyAudit, true, accessDependencyDeletedError{
						err: fmt.Errorf("applied AccessPolicy %s/%s is deleting", policyNS, policyName),
					})
					continue
				}
				recordAuditDependencyError(&policyAudit, true, r.validateLocalAccessPolicyRules(ctx, policyNS, account, remote != nil, true, nil, appliedPolicy.Spec.Include, appliedPolicy.Spec.Require, appliedPolicy.Spec.Exclude))
				if remote != nil && effectiveManagementPolicy(appliedPolicy.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly && appliedPolicy.Status.PolicyID != "" {
					policyID := appliedPolicy.Status.PolicyID
					checks.add(func(ctx context.Context) error {
						observed, err := remote.GetAccessPolicy(ctx, policyID)
						if err != nil {
							if isRemoteNotFound(err) {
								return faults.WrapMessage(faults.ClassBoundDepDeleted, "TargetNotFound",
									fmt.Sprintf("applied AccessPolicy %s/%s remote policy could not be resolved: %v", policyNS, policyName, err),
									accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("applied AccessPolicy %s/%s remote policy could not be resolved: %v", policyNS, policyName, err)})
							}
							return fmt.Errorf("resolve applied AccessPolicy %s/%s remote policy: %w", policyNS, policyName, err)
						}
						return confirmResolvedID("applied AccessPolicy "+policyNS+"/"+policyName, policyID, observed.ID)
					})
				}
			}
		}
	}
	if dominant, ok := policyAudit.Dominant(); ok {
		return nil, dominant
	}
	return ids, nil
}
func (r *AccessApplicationReconciler) resolveIdentityProviders(ctx context.Context, application *v1alpha1.AccessApplication, account *v1alpha1.CloudflareAccount, remote AccessApplicationCloudflareClient, checks *remoteReferenceChecks) ([]string, error) {
	ids := make([]string, 0, len(application.Spec.Application.AllowedIDPRefs))
	var idpAudit faults.Audit
	bound := accessApplicationGenerationBound(application)
	boundOrInitial := bound || application.Status.ObservedGeneration == 0
	for _, reference := range application.Spec.Application.AllowedIDPRefs {
		id, err := r.resolveIdentityProviderReference(ctx, application.Namespace, reference, account, remote, checks, boundOrInitial)
		if err != nil {
			f, fOk := faults.Classify(err)
			var validation accessValidationError
			switch {
			case fOk && f.Class != faults.ClassNone:
				if bound && f.Class == faults.ClassInvalid && isAccessDependencyDeleted(err) {
					cause := f.Cause
					if cause == nil {
						cause = f
					}
					idpAudit.RecordFault(faults.WrapMessage(faults.ClassBoundDepDeleted, "TargetNotFound", f.Error(), cause))
				} else {
					idpAudit.RecordFault(f)
				}
			case isAccessDependencyPendingError(err):
				idpAudit.RecordFault(faults.WrapMessage(faults.ClassPending, "Pending", err.Error(), err))
			case isAccessDependencyDeleted(err):
				class := faults.ClassInvalid
				if bound {
					class = faults.ClassBoundDepDeleted
				}
				idpAudit.RecordFault(faults.WrapMessage(class, "TargetNotFound", err.Error(), err))
			default:
				if _, disp, _ := classifyReconcileError(err, ""); disp == dispositionRetry && !errors.As(err, &validation) {
					idpAudit.RecordFault(faults.WrapMessage(faults.ClassTransient, accessValidationReason(err), err.Error(), err))
				} else {
					idpAudit.RecordError(err, faults.ClassInvalid, accessValidationReason(err))
				}
			}
			continue
		}
		ids = append(ids, id)
	}
	if dominant, ok := idpAudit.Dominant(); ok {
		return nil, dominant
	}
	return ids, nil
}

func (r *AccessApplicationReconciler) resolveIdentityProviderReference(
	ctx context.Context,
	namespace string,
	reference v1alpha1.AccessIdentityProviderReference,
	account *v1alpha1.CloudflareAccount,
	remote AccessApplicationCloudflareClient,
	checks *remoteReferenceChecks,
	boundOrInitial bool,
) (string, error) {
	if reference.ExternalID != "" {
		if err := authorizeAccessExternalReference(ctx, r.Client, namespace, account); err != nil {
			return "", err
		}
		providerID := reference.ExternalID
		if remote != nil {
			checks.add(func(ctx context.Context) error {
				provider, err := remote.GetIdentityProvider(ctx, providerID)
				if err != nil {
					if isRemoteNotFound(err) {
						class := faults.ClassInvalid
						if boundOrInitial {
							class = faults.ClassBoundDepDeleted
						}
						return newPollWaitFault(class, "TargetNotFound", externalRefNotFoundRequeue, err, "external IdentityProvider %q could not be resolved: %v", providerID, err)
					}
					return fmt.Errorf("resolve external IdentityProvider %q: %w", providerID, err)
				}
				return confirmResolvedID("external IdentityProvider", providerID, provider.ID)
			})
		}
		return providerID, nil
	}
	var provider v1alpha1.IdentityProvider
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: reference.Name}, &provider); err != nil {
		if apierrors.IsNotFound(err) {
			return "", accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the IdentityProvider %s/%s was not found", namespace, reference.Name)}
		}
		return "", fmt.Errorf("get IdentityProvider %s/%s: %w", namespace, reference.Name, err)
	}
	if !provider.DeletionTimestamp.IsZero() {
		return "", accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the IdentityProvider %s/%s is deleting", namespace, provider.Name)}
	}
	if provider.Spec.AccountRef.Name != account.Name {
		return "", faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("the IdentityProvider %s/%s uses CloudflareAccount %q, want %q", namespace, provider.Name, provider.Spec.AccountRef.Name, account.Name))
	}
	if provider.Status.IDPID == "" {
		return "", unacceptedDependencyFault(fmt.Sprintf("the IdentityProvider %s/%s is not accepted", namespace, provider.Name), provider.Status.Conditions, "Pending")
	}
	if err := r.verifyAccessDependencyStatus(
		ctx, namespace, account, authz.Request{PlatformObject: true},
		provider.Generation, provider.Status.AppliedGeneration, provider.Status.AppliedAccountID, provider.Status.Conditions, accessApplicationConditionAccepted,
		accessValidationError{reason: "Pending", message: fmt.Sprintf("the IdentityProvider %s/%s is not accepted", namespace, provider.Name)},
		accessDependencyPendingError{message: fmt.Sprintf("the IdentityProvider %s/%s is recovering after account verification", namespace, provider.Name)},
		remote != nil,
	); err != nil {
		return "", err
	}
	providerID := provider.Status.IDPID
	if remote != nil && effectiveManagementPolicy(provider.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
		providerName := provider.Name
		checks.add(func(ctx context.Context) error {
			observed, err := remote.GetIdentityProvider(ctx, providerID)
			if err != nil {
				if isRemoteNotFound(err) {
					class := faults.ClassInvalid
					if boundOrInitial {
						class = faults.ClassBoundDepDeleted
					}
					return newPollWaitFault(class, "TargetNotFound", externalRefNotFoundRequeue, err, "the IdentityProvider %s/%s remote provider could not be resolved: %v", namespace, providerName, err)
				}
				return fmt.Errorf("resolve IdentityProvider %s/%s remote provider: %w", namespace, providerName, err)
			}
			return confirmResolvedID("IdentityProvider "+namespace+"/"+providerName, providerID, observed.ID)
		})
	}
	return providerID, nil
}

func (r *AccessApplicationReconciler) resolveApplicationSCIMConfig(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	account *v1alpha1.CloudflareAccount,
	remote AccessApplicationCloudflareClient,
	checks *remoteReferenceChecks,
) (*flarecloudflare.AccessSCIMConfigInput, error) {
	config := application.Spec.Application.SCIMConfig
	if config == nil {
		return nil, nil
	}
	var audit faults.Audit
	idpID, err := r.resolveIdentityProviderReference(ctx, application.Namespace, config.IDPRef, account, remote, checks, false)
	recordAuditDependencyError(&audit, false, err)
	authentication, err := r.resolveSCIMAuthentication(ctx, application, account, config.Authentication, remote != nil)
	recordAuditDependencyError(&audit, false, err)
	if dominant, ok := audit.Dominant(); ok {
		return nil, dominant
	}
	mappings := make([]flarecloudflare.AccessSCIMMapping, 0, len(config.Mappings))
	for _, mapping := range config.Mappings {
		var operations *flarecloudflare.AccessSCIMMappingOperations
		if mapping.Operations != nil {
			operations = &flarecloudflare.AccessSCIMMappingOperations{
				Create: mapping.Operations.Create,
				Update: mapping.Operations.Update,
				Delete: mapping.Operations.Delete,
			}
		}
		mappings = append(mappings, flarecloudflare.AccessSCIMMapping{
			Schema: mapping.Schema, Enabled: mapping.Enabled, Filter: mapping.Filter, Operations: operations,
			Strictness:       flarecloudflare.AccessSCIMMappingStrictness(mapping.Strictness),
			TransformJSONata: mapping.TransformJSONata,
		})
	}
	return &flarecloudflare.AccessSCIMConfigInput{
		IdentityProviderUID: idpID,
		RemoteURI:           config.RemoteURI,
		Authentication:      authentication,
		DeactivateOnDelete:  config.DeactivateOnDelete,
		Enabled:             config.Enabled,
		Mappings:            mappings,
	}, nil
}

func (r *AccessApplicationReconciler) resolveSCIMAuthentication(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	account *v1alpha1.CloudflareAccount,
	authentication *v1alpha1.AccessSCIMAuthentication,
	accountReady bool,
) ([]flarecloudflare.AccessSCIMAuthenticationInput, error) {
	if authentication == nil {
		return nil, nil
	}
	if len(authentication.Multiple) > 0 {
		result := make([]flarecloudflare.AccessSCIMAuthenticationInput, 0, len(authentication.Multiple))
		var audit faults.Audit
		for _, method := range authentication.Multiple {
			resolved, err := r.resolveSCIMAuthenticationMethod(ctx, application, account, method, accountReady)
			recordAuditDependencyError(&audit, false, err)
			result = append(result, resolved)
		}
		if dominant, ok := audit.Dominant(); ok {
			return nil, dominant
		}
		return result, nil
	}
	method := v1alpha1.AccessSCIMAuthenticationMethod{
		HTTPBasic: authentication.HTTPBasic, OAuthBearerToken: authentication.OAuthBearerToken,
		OAuth2: authentication.OAuth2, AccessServiceToken: authentication.AccessServiceToken,
	}
	resolved, err := r.resolveSCIMAuthenticationMethod(ctx, application, account, method, accountReady)
	if err != nil {
		return nil, err
	}
	return []flarecloudflare.AccessSCIMAuthenticationInput{resolved}, nil
}

func (r *AccessApplicationReconciler) resolveSCIMAuthenticationMethod(
	ctx context.Context,
	application *v1alpha1.AccessApplication,
	account *v1alpha1.CloudflareAccount,
	method v1alpha1.AccessSCIMAuthenticationMethod,
	accountReady bool,
) (flarecloudflare.AccessSCIMAuthenticationInput, error) {
	switch {
	case method.HTTPBasic != nil:
		password, err := r.readAccessApplicationSecret(ctx, application.Namespace, method.HTTPBasic.PasswordSecretRef)
		return flarecloudflare.AccessSCIMAuthenticationInput{
			Scheme: flarecloudflare.AccessSCIMAuthenticationSchemeHTTPBasic,
			User:   method.HTTPBasic.User, Password: password,
		}, err
	case method.OAuthBearerToken != nil:
		token, err := r.readAccessApplicationSecret(ctx, application.Namespace, method.OAuthBearerToken.TokenSecretRef)
		return flarecloudflare.AccessSCIMAuthenticationInput{
			Scheme: flarecloudflare.AccessSCIMAuthenticationSchemeOAuthBearerToken, Token: token,
		}, err
	case method.OAuth2 != nil:
		clientSecret, err := r.readAccessApplicationSecret(ctx, application.Namespace, method.OAuth2.ClientSecretRef)
		return flarecloudflare.AccessSCIMAuthenticationInput{
			Scheme:           flarecloudflare.AccessSCIMAuthenticationSchemeOAuth2,
			AuthorizationURL: method.OAuth2.AuthorizationURL, ClientID: method.OAuth2.ClientID,
			ClientSecret: clientSecret, TokenURL: method.OAuth2.TokenURL, Scopes: slices.Clone(method.OAuth2.Scopes),
		}, err
	case method.AccessServiceToken != nil:
		ref := method.AccessServiceToken.ServiceTokenRef
		targetNamespace := ref.Namespace
		if targetNamespace == "" {
			targetNamespace = application.Namespace
		}
		return resolveSCIMServiceTokenCredentials(ctx, r.Client, "AccessApplication", application.Namespace, account, ref, func(ctx context.Context, token *v1alpha1.ServiceToken) error {
			return r.verifyAccessDependencyStatus(
				ctx, targetNamespace, account, authz.Request{Zone: token.Spec.Zone, PlatformObject: true},
				token.Generation, token.Status.AppliedGeneration, token.Status.AppliedAccountID, token.Status.Conditions, accessApplicationConditionAccepted,
				accessValidationError{
					reason: "TargetNotFound", message: fmt.Sprintf("the ServiceToken %s/%s is not accepted for CloudflareAccount %q", targetNamespace, token.Name, account.Name),
				},
				accessDependencyPendingError{
					message: fmt.Sprintf("the ServiceToken %s/%s is recovering after account verification", targetNamespace, token.Name),
				},
				accountReady,
			)
		})
	default:
		return flarecloudflare.AccessSCIMAuthenticationInput{}, accessValidationError{reason: "Invalid", message: "the SCIM authentication method is empty"}
	}
}

func (r *AccessApplicationReconciler) readAccessApplicationSecret(ctx context.Context, namespace string, reference v1alpha1.AccessApplicationSecretKeyReference) (string, error) {
	var secret corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: reference.Name}, &secret); err != nil {
		return "", fmt.Errorf("get Secret %s/%s for Access application: %w", namespace, reference.Name, err)
	}
	value, found := secret.Data[reference.Key]
	if !found || len(value) == 0 {
		return "", accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the Secret %s/%s key %q is empty", namespace, reference.Name, reference.Key)}
	}
	return string(value), nil
}

type accessValidationError struct {
	reason       string
	message      string
	disp         errorDisposition
	requeueAfter time.Duration
	cause        error
}

func (err accessValidationError) Error() string { return err.message }

func (err accessValidationError) Unwrap() error { return err.cause }

func (err accessValidationError) reconcileErrorClass() (string, errorDisposition, time.Duration) {
	if err.disp != dispositionRetry {
		return err.reason, err.disp, err.requeueAfter
	}
	if isWatchDrivenReason(err.reason) {
		return err.reason, dispositionWaitWatch, 0
	}
	return err.reason, dispositionTerminal, 0
}

type accessDependencyDeletedError struct {
	err error
}

func (e accessDependencyDeletedError) Error() string { return e.err.Error() }
func (e accessDependencyDeletedError) Unwrap() error { return e.err }

func isAccessDependencyDeleted(err error) bool {
	if apierrors.IsNotFound(err) {
		return true
	}
	var deleted accessDependencyDeletedError
	return errors.As(err, &deleted)
}

func accessValidationReason(err error) string {
	if f, ok := faults.Classify(err); ok && f.Reason != "" {
		return f.Reason
	}
	var validation accessValidationError
	if errors.As(err, &validation) {
		return validation.reason
	}
	if faults.IsTransient(err) {
		return "CloudflareError"
	}
	if reason, disp, _ := classifyReconcileError(err, ""); disp != dispositionRetry && reason != "" {
		return reason
	}
	if apierrors.IsNotFound(err) || isAccessDependencyDeleted(err) {
		return "TargetNotFound"
	}
	return "Pending"
}

func remoteApplicationInput(
	application *v1alpha1.AccessApplication,
	destinations []gatewayapi.AccessDestination,
	policyIDs, idpIDs, customPageIDs []string,
	scimConfig *flarecloudflare.AccessSCIMConfigInput,
	ownerTag string,
) flarecloudflare.AccessApplicationInput {
	remoteDestinations := make([]flarecloudflare.AccessApplicationDestination, 0, len(destinations))
	domain := ""
	privateDomain := ""
	privateOnly := len(destinations) > 0
	for _, destination := range destinations {
		protocol := flarecloudflare.AccessApplicationL4Protocol("")
		if destination.L4Protocol != nil {
			protocol = flarecloudflare.AccessApplicationL4Protocol(*destination.L4Protocol)
		}
		remoteDestinations = append(remoteDestinations, flarecloudflare.AccessApplicationDestination{
			Type: flarecloudflare.AccessApplicationDestinationType(destination.Type),
			URI:  destination.URI, Hostname: destination.Hostname, CIDR: destination.CIDR,
			PortRange: destination.PortRange, L4Protocol: protocol, VNetID: destination.VNetID,
			MCPServerID: destination.MCPServerID, WorkerID: destination.WorkerID,
		})
		if domain == "" && destination.Type == v1alpha1.AccessApplicationDestinationPublic {
			domain = destination.URI
		}
		if privateDomain == "" && destination.Type == v1alpha1.AccessApplicationDestinationPrivate && destination.Hostname != "" {
			privateDomain = destination.Hostname
		}
		if destination.Type != v1alpha1.AccessApplicationDestinationPrivate {
			privateOnly = false
		}
	}
	// Cloudflare rejects a synthetic top-level domain that is not one of the
	// public destinations; omit domain whenever no public or private-host domain exists.
	if domain == "" && !privateOnly {
		domain = privateDomain
	}
	policies := make([]flarecloudflare.AccessApplicationPolicyAttachment, len(policyIDs))
	for index, id := range policyIDs {
		policies[index] = flarecloudflare.AccessApplicationPolicyAttachment{ID: id, Precedence: int64(index + 1)}
	}
	applicationType := flarecloudflare.AccessApplicationType(application.Spec.Type)
	name := accessApplicationRemoteName(application)
	if applicationType == flarecloudflare.AccessApplicationTypeWARP {
		name = ""
	}
	var tags []string
	if applicationType != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		tags = append([]string(nil), application.Spec.Application.Tags...)
		tags = append(tags, ownerTag, accessManagedTag)
		slices.Sort(tags)
		tags = slices.Compact(tags)
	}
	settings := application.Spec.Application
	input := flarecloudflare.AccessApplicationInput{
		Type:   applicationType,
		Domain: domain, Name: name, Destinations: remoteDestinations, Policies: policies, AllowedIDPs: slices.Clone(idpIDs),
		SessionDuration: settings.SessionDuration, AllowAuthenticateViaWARP: settings.AllowAuthenticateViaWARP,
		AllowIframe: settings.AllowIframe, SkipInterstitial: settings.SkipInterstitial,
		AutoRedirectToIdentity: settings.AutoRedirectToIdentity,
		AppLauncherVisible:     settings.AppLauncherVisible, ServiceAuth401Redirect: settings.ServiceAuth401Redirect,
		EnableBindingCookie: settings.EnableBindingCookie, EagerRedirectCookieSetting: settings.EagerRedirectCookieSetting,
		HTTPOnlyCookieAttribute: settings.HTTPOnlyCookieAttribute,
		SameSiteCookieAttribute: settings.SameSiteCookieAttribute, PathCookieAttribute: settings.PathCookieAttribute,
		OptionsPreflightBypass: settings.OptionsPreflightBypass, CORSHeaders: settings.CORSHeaders,
		ReadServiceTokensFromHeader: settings.ReadServiceTokensFromHeader,
		CustomDenyMessage:           settings.CustomDenyMessage, CustomDenyURL: settings.CustomDenyURL,
		CustomNonIdentityDenyURL: settings.CustomNonIdentityDenyURL,
		CustomPages:              slices.Clone(customPageIDs), Tags: tags, LogoURL: settings.LogoURL,
		UseClientlessIsolationAppLauncherURL: settings.UseClientlessIsolationAppLauncherURL,
		MFAConfig:                            mfaApplicationInput(settings.MFAConfig),
		OAuthConfiguration:                   oauthApplicationInput(settings.OAuthConfiguration),
		SCIMConfig:                           scimConfig,
	}
	if application.Spec.RDP != nil {
		input.TargetCriteria = make([]flarecloudflare.AccessApplicationTargetCriterion, 0, len(application.Spec.RDP.TargetCriteria))
		for _, criterion := range application.Spec.RDP.TargetCriteria {
			input.TargetCriteria = append(input.TargetCriteria, flarecloudflare.AccessApplicationTargetCriterion{
				Port: int64(criterion.Port), Protocol: flarecloudflare.AccessApplicationTargetProtocol(criterion.Protocol),
				TargetAttributes: cloneStringSliceMap(criterion.TargetAttributes),
			})
		}
	}
	return input
}

func mfaApplicationInput(value *v1alpha1.AccessApplicationMFAConfig) *flarecloudflare.AccessApplicationMFAConfig {
	if value == nil {
		return nil
	}
	authenticators := make([]flarecloudflare.AccessApplicationMFAAuthenticator, len(value.AllowedAuthenticators))
	for index := range value.AllowedAuthenticators {
		authenticators[index] = flarecloudflare.AccessApplicationMFAAuthenticator(value.AllowedAuthenticators[index])
	}
	return &flarecloudflare.AccessApplicationMFAConfig{
		AllowedAuthenticators: authenticators,
		Disabled:              value.MFADisabled,
		SessionDuration:       value.SessionDuration,
	}
}

func oauthApplicationInput(value *v1alpha1.AccessApplicationOAuthConfiguration) *flarecloudflare.AccessApplicationOAuthConfiguration {
	if value == nil {
		return nil
	}
	result := &flarecloudflare.AccessApplicationOAuthConfiguration{Enabled: value.Enabled}
	if value.DynamicClientRegistration != nil {
		result.DynamicClientRegistration = &flarecloudflare.AccessApplicationOAuthDynamicClientRegistration{
			Enabled:             value.DynamicClientRegistration.Enabled,
			AllowAnyOnLocalhost: value.DynamicClientRegistration.AllowAnyOnLocalhost,
			AllowAnyOnLoopback:  value.DynamicClientRegistration.AllowAnyOnLoopback,
			AllowedURIs:         slices.Clone(value.DynamicClientRegistration.AllowedURIs),
		}
	}
	if value.Grant != nil {
		result.Grant = &flarecloudflare.AccessApplicationOAuthGrant{
			AccessTokenLifetime: value.Grant.AccessTokenLifetime,
			SessionDuration:     value.Grant.SessionDuration,
		}
	}
	return result
}

func cloneStringSliceMap(values map[string][]string) map[string][]string {
	if values == nil {
		return nil
	}
	result := make(map[string][]string, len(values))
	for key, value := range values {
		result[key] = slices.Clone(value)
	}
	return result
}

func accessApplicationMatchesInput(observed flarecloudflare.AccessApplication, desired flarecloudflare.AccessApplicationInput) bool {
	return flarecloudflare.AccessApplicationMatchesInput(observed, desired)
}

func accessApplicationInputFromObserved(observed flarecloudflare.AccessApplication) flarecloudflare.AccessApplicationInput {
	policies := make([]flarecloudflare.AccessApplicationPolicyAttachment, 0, len(observed.Policies))
	for _, policy := range observed.Policies {
		policies = append(policies, flarecloudflare.AccessApplicationPolicyAttachment{ID: policy.ID, Precedence: policy.Precedence})
	}
	return flarecloudflare.AccessApplicationInput{
		Type: observed.Type, Domain: observed.Domain, Name: observed.Name,
		Destinations: slices.Clone(observed.Destinations), Policies: policies, AllowedIDPs: slices.Clone(observed.AllowedIDPs),
		SessionDuration: observed.SessionDuration, AllowAuthenticateViaWARP: observed.AllowAuthenticateViaWARP,
		AllowIframe: observed.AllowIframe, SkipInterstitial: observed.SkipInterstitial,
		AutoRedirectToIdentity: observed.AutoRedirectToIdentity, AppLauncherVisible: observed.AppLauncherVisible,
		ServiceAuth401Redirect: observed.ServiceAuth401Redirect, EnableBindingCookie: observed.EnableBindingCookie,
		EagerRedirectCookieSetting: observed.EagerRedirectCookieSetting,
		HTTPOnlyCookieAttribute:    observed.HTTPOnlyCookieAttribute, SameSiteCookieAttribute: observed.SameSiteCookieAttribute,
		PathCookieAttribute: observed.PathCookieAttribute, OptionsPreflightBypass: observed.OptionsPreflightBypass,
		CORSHeaders: accessCORSHeadersFromObserved(observed.CORSHeaders), ReadServiceTokensFromHeader: observed.ReadServiceTokensFromHeader,
		CustomDenyMessage: observed.CustomDenyMessage, CustomDenyURL: observed.CustomDenyURL,
		CustomNonIdentityDenyURL: observed.CustomNonIdentityDenyURL, CustomPages: slices.Clone(observed.CustomPages),
		Tags: slices.Clone(observed.Tags), LogoURL: observed.LogoURL,
		UseClientlessIsolationAppLauncherURL: observed.UseClientlessIsolationAppLauncherURL,
		MFAConfig:                            observed.MFAConfig, OAuthConfiguration: observed.OAuthConfiguration,
		TargetCriteria:     slices.Clone(observed.TargetCriteria),
		AppLauncherLogoURL: observed.AppLauncherLogoURL, BackgroundColor: observed.BackgroundColor,
		FooterLinks: slices.Clone(observed.FooterLinks), HeaderBackgroundColor: observed.HeaderBackgroundColor,
		LandingPageDesign: observed.LandingPageDesign, SkipAppLauncherLoginPage: observed.SkipAppLauncherLoginPage,
	}
}

func accessCORSHeadersFromObserved(value *flarecloudflare.AccessApplicationCORSHeaders) *v1alpha1.AccessCORSHeaders {
	if value == nil {
		return nil
	}
	return &v1alpha1.AccessCORSHeaders{
		AllowAllHeaders: value.AllowAllHeaders, AllowAllMethods: value.AllowAllMethods,
		AllowAllOrigins: value.AllowAllOrigins, AllowCredentials: value.AllowCredentials,
		AllowedHeaders: slices.Clone(value.AllowedHeaders), AllowedMethods: slices.Clone(value.AllowedMethods),
		AllowedOrigins: slices.Clone(value.AllowedOrigins), MaxAge: value.MaxAge,
	}
}

func canonicalStrings(values []string) []string {
	result := slices.Clone(values)
	slices.Sort(result)
	return slices.Compact(result)
}

func cloneAccessL4Protocol(value *v1alpha1.AccessL4Protocol) *v1alpha1.AccessL4Protocol {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func accessApplicationRemoteName(application *v1alpha1.AccessApplication) string {
	if application.Spec.Application.Name != "" {
		return application.Spec.Application.Name
	}
	return application.Namespace + "/" + application.Name
}

func accessDestinationStatuses(destinations []gatewayapi.AccessDestination) []v1alpha1.AccessApplicationDestinationStatus {
	result := make([]v1alpha1.AccessApplicationDestinationStatus, 0, len(destinations))
	for _, destination := range destinations {
		result = append(result, v1alpha1.AccessApplicationDestinationStatus{
			Type: destination.Type, URI: destination.URI, Hostname: destination.Hostname, CIDR: destination.CIDR,
			PortRange: destination.PortRange, L4Protocol: cloneAccessL4Protocol(destination.L4Protocol),
			VNetID: destination.VNetID, MCPServerID: destination.MCPServerID, WorkerID: destination.WorkerID,
		})
	}
	return result
}

func mergeAccessCompilation(target *gatewayapi.AccessApplicationCompilation, source gatewayapi.AccessApplicationCompilation) {
	target.Destinations = append(target.Destinations, source.Destinations...)
	target.DataPlanes = append(target.DataPlanes, source.DataPlanes...)
	target.Bypass = append(target.Bypass, source.Bypass...)
	target.Ancestors = append(target.Ancestors, source.Ancestors...)
	target.OriginJWTEnforced = target.OriginJWTEnforced || source.OriginJWTEnforced
	target.GrantDenied = target.GrantDenied || source.GrantDenied
	if !source.Accepted {
		target.Accepted = false
		target.Reason = source.Reason
		target.Message = source.Message
	}
	dedupeAccessCompilation(target)
}

func dedupeAccessCompilation(compilation *gatewayapi.AccessApplicationCompilation) {
	slices.SortFunc(compilation.Destinations, func(left, right gatewayapi.AccessDestination) int {
		return strings.Compare(gatewayAccessDestinationKey(left), gatewayAccessDestinationKey(right))
	})
	compilation.Destinations = compactGatewayAccessDestinations(compilation.Destinations)
	slices.SortFunc(compilation.DataPlanes, func(left, right gatewayapi.AccessDataPlane) int {
		return strings.Compare(fmt.Sprintf("%s\x00%s\x00%s\x00%d", left.Tunnel, left.Listener, left.ProtectionDomain, left.EnvoyPort), fmt.Sprintf("%s\x00%s\x00%s\x00%d", right.Tunnel, right.Listener, right.ProtectionDomain, right.EnvoyPort))
	})
	compilation.DataPlanes = slices.Compact(compilation.DataPlanes)
	slices.SortFunc(compilation.Bypass, func(left, right gatewayapi.AccessBypass) int {
		return strings.Compare(left.Hostname+"\x00"+left.Path, right.Hostname+"\x00"+right.Path)
	})
	compilation.Bypass = slices.Compact(compilation.Bypass)
	slices.SortFunc(compilation.Ancestors, func(left, right gatewayapi.AccessAncestor) int {
		return strings.Compare(strings.Join([]string{left.Group, left.Kind, left.Namespace, left.Name}, "\x00"), strings.Join([]string{right.Group, right.Kind, right.Namespace, right.Name}, "\x00"))
	})
	compilation.Ancestors = slices.Compact(compilation.Ancestors)
}

func gatewayAccessDestinationKey(destination gatewayapi.AccessDestination) string {
	protocol := ""
	if destination.L4Protocol != nil {
		protocol = string(*destination.L4Protocol)
	}
	return strings.Join([]string{
		string(destination.Type), destination.URI, destination.Hostname, destination.CIDR, destination.PortRange,
		protocol, destination.VNetID, destination.MCPServerID, destination.WorkerID,
	}, "\x00")
}

func compactGatewayAccessDestinations(values []gatewayapi.AccessDestination) []gatewayapi.AccessDestination {
	if len(values) < 2 {
		return values
	}
	result := values[:0]
	lastKey := ""
	for index, value := range values {
		key := gatewayAccessDestinationKey(value)
		if index == 0 || key != lastKey {
			result = append(result, value)
			lastKey = key
		}
	}
	return result
}
