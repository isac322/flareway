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
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/gatewayapi"
	statusutil "github.com/isac322/flareway/internal/gatewayapi/status"
)

const accessAccountIndex = ".spec.accountRef.name"

// cloudflareAccountNotReadyError reports a referenced CloudflareAccount that is
// not Accepted with valid credentials. Callers that can only wait for the
// account treat it as a dependency wait rather than a reconcile failure: the
// CloudflareAccount watches requeue dependents when the account recovers.
type cloudflareAccountNotReadyError struct {
	account   string
	detail    string
	secretLag bool
}

func (e *cloudflareAccountNotReadyError) Error() string {
	if e.detail != "" {
		return e.detail
	}
	return fmt.Sprintf("the CloudflareAccount %q is not ready", e.account)
}

func (e *cloudflareAccountNotReadyError) Unwrap() error {
	return errCloudflareAccountUnavailable
}

func (e *cloudflareAccountNotReadyError) reconcileErrorClass() (string, errorDisposition, time.Duration) {
	if e.secretLag {
		return "Pending", dispositionWaitPoll, accessApplicationRequeue
	}
	return "Pending", dispositionWaitWatch, 0
}

type cloudflareAccountNotFoundError struct {
	account string
	cause   error
}

func (e *cloudflareAccountNotFoundError) Error() string {
	return fmt.Sprintf("get CloudflareAccount %q: %v", e.account, e.cause)
}

func (e *cloudflareAccountNotFoundError) Unwrap() error { return e.cause }

func (e *cloudflareAccountNotFoundError) reconcileErrorClass() (string, errorDisposition, time.Duration) {
	return "Pending", dispositionWaitWatch, 0
}

// cloudflareAccountNotReady returns the account name when err reports an
// unready CloudflareAccount.
func cloudflareAccountNotReady(err error) (string, bool) {
	var notReady *cloudflareAccountNotReadyError
	if !errors.As(err, &notReady) {
		return "", false
	}
	return notReady.account, true
}

// requireCloudflareAccountReady returns a cloudflareAccountNotReadyError unless
// the account is Accepted with valid credentials.
func requireCloudflareAccountReady(account *v1alpha1.CloudflareAccount) error {
	if !cloudflareAccountReady(account) {
		name := ""
		if account != nil {
			name = account.Name
		}
		return &cloudflareAccountNotReadyError{account: name}
	}
	return nil
}

// NewAccessCloudflareClient constructs an account-scoped M3 Access client.
type NewAccessCloudflareClient func(token, accountID string) (flarecloudflare.AccessAPI, error)

// AccessClientFromFactory adapts the shared production Cloudflare factory.
func AccessClientFromFactory(factory flarecloudflare.ClientFactory) NewAccessCloudflareClient {
	return func(token, accountID string) (flarecloudflare.AccessAPI, error) {
		if factory == nil {
			return nil, errors.New("cloudflare client factory is nil")
		}
		return factory.Client(token, accountID), nil
	}
}

var (
	errRecordedZoneNotVerified   = faults.New(faults.ClassInvalid, "Invalid", "recorded zone ID is not verified")
	errRecordedAccountMismatch   = faults.New(faults.ClassAccountMismatch, "Conflict", "recorded Cloudflare account ID does not match selected CloudflareAccount")
	errAmbiguousAccountScoped404 = errors.New("remote resource not found in selected account while spec.zone differs from recorded account scope and original account ID is unrecorded")
)

func verifyRecordedAccountID(account *v1alpha1.CloudflareAccount, recordedAccountID string) error {
	if recordedAccountID == "" || account.Spec.AccountID == recordedAccountID {
		return nil
	}
	return fmt.Errorf("%w: recorded account ID %q does not match CloudflareAccount %q (%q)", errRecordedAccountMismatch, recordedAccountID, account.Name, account.Spec.AccountID)
}

func ignoreRecordedScopeDeleteNotFound(err error, recordedZoneID, recordedAccountID, specZone string) error {
	if err == nil {
		return nil
	}
	if flarecloudflare.IsNotFound(err) && recordedZoneID == "" && recordedAccountID == "" && specZone != "" {
		return fmt.Errorf("%w (spec.zone=%q): %w", errAmbiguousAccountScoped404, specZone, err)
	}
	return ignoreRemoteNotFound(err)
}

func verifiedZoneNameForID(account *v1alpha1.CloudflareAccount, zoneID string) (string, error) {
	if zoneID == "" {
		return "", nil
	}
	foundName := ""
	foundNorm := ""
	for _, zone := range account.Status.Verified.Zones {
		if zone.ID == "" || zone.ID != zoneID {
			continue
		}
		trimmed := strings.TrimSpace(zone.Name)
		norm := strings.TrimSuffix(strings.ToLower(trimmed), ".")
		if norm == "" {
			return "", fmt.Errorf("%w: zone ID %q has an empty verified name on CloudflareAccount %q", errRecordedZoneNotVerified, zoneID, account.Name)
		}
		if foundNorm != "" && norm != foundNorm {
			return "", fmt.Errorf("%w: zone ID %q has conflicting verified names on CloudflareAccount %q", errRecordedZoneNotVerified, zoneID, account.Name)
		}
		foundName = trimmed
		foundNorm = norm
	}
	if foundName == "" {
		return "", fmt.Errorf("%w: zone ID %q is not present in CloudflareAccount %q status.verified.zones", errRecordedZoneNotVerified, zoneID, account.Name)
	}
	return foundName, nil
}

func accessClientForAccount(
	ctx context.Context,
	reader client.Reader,
	namespaceName string,
	accountName string,
	operation authz.Request,
	factory NewAccessCloudflareClient,
) (flarecloudflare.AccessAPI, *v1alpha1.CloudflareAccount, error) {
	if namespaceName == "" {
		return nil, nil, errors.New("request namespace is required")
	}
	return accessAccountAndClient(ctx, reader, accountName, factory, func(account *v1alpha1.CloudflareAccount) error {
		return authorizeAccessAccountNamespace(ctx, reader, account, namespaceName, operation)
	}, nil)
}

func accessClientForRecordedZoneAccount(
	ctx context.Context,
	reader client.Reader,
	namespaceName string,
	accountName string,
	recordedZoneID string,
	recordedAccountID string,
	operation authz.Request,
	factory NewAccessCloudflareClient,
) (flarecloudflare.AccessAPI, *v1alpha1.CloudflareAccount, error) {
	if namespaceName == "" {
		return nil, nil, errors.New("request namespace is required")
	}
	return accessAccountAndClient(ctx, reader, accountName, factory, func(account *v1alpha1.CloudflareAccount) error {
		return authorizeAccessAccountNamespace(ctx, reader, account, namespaceName, operation)
	}, func(account *v1alpha1.CloudflareAccount) error {
		if err := verifyRecordedAccountID(account, recordedAccountID); err != nil {
			return err
		}
		if recordedZoneID == "" {
			return nil
		}
		_, err := verifiedZoneNameForID(account, recordedZoneID)
		return err
	})
}

func accessClientForRecordedZone(
	ctx context.Context,
	reader client.Reader,
	namespaceName string,
	accountName string,
	recordedZoneID string,
	recordedAccountID string,
	operation authz.Request,
	factory NewAccessCloudflareClient,
) (flarecloudflare.AccessAPI, *v1alpha1.CloudflareAccount, error) {
	if namespaceName == "" {
		return nil, nil, errors.New("request namespace is required")
	}
	var pendingZoneErr error
	return accessAccountAndClient(ctx, reader, accountName, factory, func(account *v1alpha1.CloudflareAccount) error {
		req := operation
		if recordedZoneID == "" {
			req.Zone = ""
		} else {
			zoneName, zoneErr := verifiedZoneNameForID(account, recordedZoneID)
			if zoneErr == nil {
				req.Zone = zoneName
			} else {
				// Evaluate non-zone gates (namespace match, platformObjects) before account readiness
				// so grant denials still beat AccountUnavailable when verified.zones is empty.
				req.Zone = ""
				pendingZoneErr = zoneErr
			}
		}
		return authorizeAccessAccountNamespace(ctx, reader, account, namespaceName, req)
	}, func(account *v1alpha1.CloudflareAccount) error {
		if err := verifyRecordedAccountID(account, recordedAccountID); err != nil {
			return err
		}
		return pendingZoneErr
	})
}

func authorizeAccessAccountNamespace(
	ctx context.Context,
	reader client.Reader,
	account *v1alpha1.CloudflareAccount,
	namespaceName string,
	operation authz.Request,
) error {
	namespace := new(corev1.Namespace)
	if err := reader.Get(ctx, types.NamespacedName{Name: namespaceName}, namespace); err != nil {
		return classifyKubeLookupError(err, authz.ReasonRefNotPermitted, fmt.Sprintf("get request Namespace %q", namespaceName))
	}
	decision := authz.Evaluate(account, namespace, operation)
	if !decision.Allowed {
		return privateInvalid(decision.Reason, "%s", decision.Message)
	}
	return nil
}

func accessClientForVerifiedCleanup(
	ctx context.Context,
	reader client.Reader,
	accountName string,
	ownershipVerified bool,
	factory NewAccessCloudflareClient,
) (flarecloudflare.AccessAPI, *v1alpha1.CloudflareAccount, error) {
	if !ownershipVerified {
		return nil, nil, privateInvalid(authz.ReasonRefNotPermitted, "ownership is not verified for grant-exempt cleanup")
	}
	return accessAccountAndClient(ctx, reader, accountName, factory, nil, nil)
}

func accessAccountAndClient(
	ctx context.Context,
	reader client.Reader,
	accountName string,
	factory NewAccessCloudflareClient,
	authorize func(account *v1alpha1.CloudflareAccount) error,
	postReady func(account *v1alpha1.CloudflareAccount) error,
) (flarecloudflare.AccessAPI, *v1alpha1.CloudflareAccount, error) {
	if accountName == "" {
		return nil, nil, privateInvalid("InvalidAccountRef", "accountRef.name is required")
	}
	if factory == nil {
		return nil, nil, errors.New("cloudflare Access client factory is required")
	}
	account := new(v1alpha1.CloudflareAccount)
	if err := reader.Get(ctx, types.NamespacedName{Name: accountName}, account); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, &cloudflareAccountNotFoundError{account: accountName, cause: err}
		}
		return nil, nil, fmt.Errorf("get CloudflareAccount %q: %w", accountName, err)
	}
	if authorize != nil {
		if err := authorize(account); err != nil {
			return nil, nil, err
		}
	}
	if err := requireCloudflareAccountReady(account); err != nil {
		return nil, nil, err
	}
	if postReady != nil {
		if err := postReady(account); err != nil {
			return nil, nil, err
		}
	}

	ref := account.Spec.Credentials.APITokenSecretRef
	secret := new(corev1.Secret)
	if err := reader.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, &cloudflareAccountNotReadyError{
				account:   account.Name,
				detail:    fmt.Sprintf("get Cloudflare API token Secret %s/%s: %v", ref.Namespace, ref.Name, err),
				secretLag: true,
			}
		}
		return nil, nil, fmt.Errorf("get Cloudflare API token Secret %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	if verifiedRV := account.Status.Verified.SecretResourceVersion; verifiedRV != "" && secret.ResourceVersion != verifiedRV {
		return nil, nil, &cloudflareAccountNotReadyError{
			account:   account.Name,
			secretLag: true,
			detail:    fmt.Sprintf("cloudflare API token Secret %s/%s revision %q is not yet verified", ref.Namespace, ref.Name, secret.ResourceVersion),
		}
	}
	key := ref.Key
	if key == "" {
		key = "token"
	}
	token := secret.Data[key]
	if len(token) == 0 {
		return nil, nil, &cloudflareAccountNotReadyError{
			account:   account.Name,
			detail:    fmt.Sprintf("cloudflare API token Secret %s/%s has no non-empty %q key", ref.Namespace, ref.Name, key),
			secretLag: true,
		}
	}
	api, err := factory(string(token), account.Spec.AccountID)
	if err != nil {
		return nil, nil, err
	}
	return api, account, nil
}

var errCloudflareAccountUnavailable = errors.New("cloudflare account is unavailable")

type accessReferencePendingError struct {
	message string
}

func (e accessReferencePendingError) Error() string { return e.message }

func (e accessReferencePendingError) reconcileErrorClass() (string, errorDisposition, time.Duration) {
	return "Pending", dispositionWaitPoll, accessApplicationRequeue
}

func cloudflareAccountReady(account *v1alpha1.CloudflareAccount) bool {
	return account != nil &&
		cloudflareAccountConditionCurrentTrue(account, v1alpha1.CloudflareAccountConditionAccepted) &&
		cloudflareAccountConditionCurrentTrue(account, v1alpha1.CloudflareAccountConditionCredentialsValid)
}

// cloudflareAccountOrganizationOutage reports whether the independent
// Zero Trust organization probe says the Access organization is unusable.
// An absent condition (legacy status) is not an outage. Any Unknown,
// including a persisted ControllersDisabled marker, means the organization
// has not been observed and blocks active Access provisioning until the
// account controller re-probes.
func cloudflareAccountOrganizationOutage(account *v1alpha1.CloudflareAccount) bool {
	if account == nil {
		return false
	}
	cond := meta.FindStatusCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionOrganizationObserved)
	if cond == nil {
		return false
	}
	switch cond.Status {
	case metav1.ConditionFalse:
		return true
	case metav1.ConditionUnknown:
		return true
	case metav1.ConditionTrue:
		return cond.ObservedGeneration != account.Generation
	}
	return false
}

// cloudflareAccountZonesReady reports whether status.verified.zones is
// current enough to authorize new zone-scoped writes. An absent condition
// (legacy status) falls back to the existing zone presence checks.
func cloudflareAccountZonesReady(account *v1alpha1.CloudflareAccount) bool {
	if account == nil {
		return false
	}
	cond := meta.FindStatusCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionZonesObserved)
	if cond == nil {
		return true
	}
	return cond.Status == metav1.ConditionTrue && cond.ObservedGeneration == account.Generation
}

func cloudflareAccountConditionCurrentTrue(account *v1alpha1.CloudflareAccount, conditionType string) bool {
	for i := range account.Status.Conditions {
		condition := account.Status.Conditions[i]
		if condition.Type != conditionType {
			continue
		}
		if condition.Status != metav1.ConditionTrue {
			return false
		}
		if account.Generation > 0 &&
			(condition.ObservedGeneration > 0 || account.Status.Verified.SecretResourceVersion != "") &&
			condition.ObservedGeneration != account.Generation {
			return false
		}
		return true
	}
	return false
}

func conditionPending(conditions []metav1.Condition, conditionType string) bool {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return conditions[i].Status == metav1.ConditionFalse && conditions[i].Reason == "Pending"
		}
	}
	return false
}

func metaConditionTrue(conditions []metav1.Condition, conditionType string) bool {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return conditions[i].Status == metav1.ConditionTrue
		}
	}
	return false
}

func accessRemoteName(ctx context.Context, kube client.Client, namespace, name string) (string, error) {
	clusterNamespace := new(corev1.Namespace)
	if err := kube.Get(ctx, types.NamespacedName{Name: "kube-system"}, clusterNamespace); err != nil {
		return "", fmt.Errorf("read cluster ID from kube-system Namespace UID: %w", err)
	}
	if clusterNamespace.UID == "" {
		return "", errors.New("kube-system Namespace has no UID")
	}
	return fmt.Sprintf("flareway/%s/%s/%s", clusterNamespace.UID, namespace, name), nil
}

func accessCondition(generation int64, conditionType string, status metav1.ConditionStatus, reason, message string) metav1.Condition {
	return metav1.Condition{Type: conditionType, Status: status, Reason: reason, Message: message, ObservedGeneration: generation}
}

func mergeAccessConditions(existing []metav1.Condition, now time.Time, conditions ...metav1.Condition) []metav1.Condition {
	return statusutil.MergeConditions(existing, metav1.NewTime(now), conditions...)
}

func preserveAcceptedCondition(existing []metav1.Condition, generation int64, acceptedType, readyType, reason, message string, err error, now time.Time) []metav1.Condition {
	ready := accessCondition(generation, readyType, metav1.ConditionFalse, reason, message)
	if !flarecloudflare.IsNotFound(err) && reason != "RemoteMissing" && metaConditionTrue(existing, acceptedType) {
		return mergeAccessConditions(existing, now, ready)
	}
	return mergeAccessConditions(existing, now,
		accessCondition(generation, acceptedType, metav1.ConditionFalse, reason, message),
		ready,
	)
}

func referenceNamespace(namespace string, ref v1alpha1.AccessObjectReference) string {
	if ref.Namespace != "" {
		return ref.Namespace
	}
	return namespace
}

func resolveAccessRules(ctx context.Context, kube client.Client, namespace string, account *v1alpha1.CloudflareAccount, api flarecloudflare.AccessAPI, rules []v1alpha1.AccessRule) ([]flarecloudflare.ResolvedAccessRule, error) {
	result := make([]flarecloudflare.ResolvedAccessRule, 0, len(rules))
	var pendingErr error
	for i := range rules {
		resolved, err := resolveAccessRule(ctx, kube, namespace, account, api, rules[i])
		if err != nil {
			var pending accessReferencePendingError
			if errors.As(err, &pending) {
				if pendingErr == nil {
					pendingErr = fmt.Errorf("resolve Access rule %d: %w", i, err)
				}
				continue
			}
			return nil, fmt.Errorf("resolve Access rule %d: %w", i, err)
		}
		result = append(result, resolved)
	}
	if pendingErr != nil {
		return nil, pendingErr
	}
	return result, nil
}

func resolveAccessRule(ctx context.Context, kube client.Client, namespace string, account *v1alpha1.CloudflareAccount, api flarecloudflare.AccessAPI, rule v1alpha1.AccessRule) (flarecloudflare.ResolvedAccessRule, error) {
	set := 0
	for _, present := range []bool{rule.Email != nil, rule.EmailDomain != nil, rule.EmailList != nil, rule.Everyone != nil, rule.IP != nil, rule.IPList != nil, rule.Certificate != nil, rule.CommonName != nil, rule.Group != nil, rule.AzureAD != nil, rule.GitHubOrganization != nil, rule.GSuite != nil, rule.Okta != nil, rule.SAML != nil, rule.OIDC != nil, rule.ServiceToken != nil, rule.AnyValidServiceToken != nil, rule.ExternalEvaluation != nil, rule.Geo != nil, rule.AuthMethod != nil, rule.DevicePosture != nil, rule.LoginMethod != nil, rule.AuthContext != nil, rule.LinkedAppToken != nil, rule.UserRiskScore != nil, rule.CloudflareAccountMember != nil} {
		if present {
			set++
		}
	}
	if set != 1 {
		return flarecloudflare.ResolvedAccessRule{}, privateInvalid("Invalid", "expected exactly one rule field, got %d", set)
	}
	switch {
	case rule.Email != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "email", Value: rule.Email.Email}, nil
	case rule.EmailDomain != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "emailDomain", Value: rule.EmailDomain.Domain}, nil
	case rule.EmailList != nil:
		id, err := resolveListID(ctx, kube, namespace, account, *rule.EmailList)
		return flarecloudflare.ResolvedAccessRule{Kind: "emailList", ID: id}, err
	case rule.Everyone != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "everyone"}, nil
	case rule.IP != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "ip", Value: rule.IP.IP}, nil
	case rule.IPList != nil:
		id, err := resolveListID(ctx, kube, namespace, account, *rule.IPList)
		return flarecloudflare.ResolvedAccessRule{Kind: "ipList", ID: id}, err
	case rule.Certificate != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "certificate"}, nil
	case rule.CommonName != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "commonName", Value: rule.CommonName.CommonName}, nil
	case rule.Group != nil:
		id, err := resolveGroupID(ctx, kube, namespace, account, api, rule.Group.GroupRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "group", ID: id}, err
	case rule.AzureAD != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.AzureAD.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "azureAD", ID: rule.AzureAD.ID, IdentityProviderID: id}, err
	case rule.GitHubOrganization != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.GitHubOrganization.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "githubOrganization", Value: rule.GitHubOrganization.Name, Value2: rule.GitHubOrganization.Team, IdentityProviderID: id}, err
	case rule.GSuite != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.GSuite.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "gsuite", Value: rule.GSuite.Email, IdentityProviderID: id}, err
	case rule.Okta != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.Okta.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "okta", Value: rule.Okta.Name, IdentityProviderID: id}, err
	case rule.SAML != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.SAML.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "saml", Value: rule.SAML.AttributeName, Value2: rule.SAML.AttributeValue, IdentityProviderID: id}, err
	case rule.OIDC != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.OIDC.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "oidc", Value: rule.OIDC.ClaimName, Value2: rule.OIDC.ClaimValue, IdentityProviderID: id}, err
	case rule.ServiceToken != nil:
		id, err := resolveServiceTokenID(ctx, kube, namespace, account, api, rule.ServiceToken.TokenRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "serviceToken", ID: id}, err
	case rule.AnyValidServiceToken != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "anyValidServiceToken"}, nil
	case rule.ExternalEvaluation != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "externalEvaluation", Value: rule.ExternalEvaluation.EvaluateURL, Value2: rule.ExternalEvaluation.KeysURL}, nil
	case rule.Geo != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "geo", Value: rule.Geo.CountryCode}, nil
	case rule.AuthMethod != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "authMethod", Value: rule.AuthMethod.AuthMethod}, nil
	case rule.DevicePosture != nil:
		id, err := resolvePostureID(ctx, kube, namespace, account, api, rule.DevicePosture.RuleRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "devicePosture", ID: id, AccountID: account.Spec.AccountID}, err
	case rule.LoginMethod != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.LoginMethod.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "loginMethod", IdentityProviderID: id}, err
	case rule.AuthContext != nil:
		id, err := resolveIDPID(ctx, kube, namespace, account, api, rule.AuthContext.IdentityProviderRef)
		return flarecloudflare.ResolvedAccessRule{Kind: "authContext", Value: rule.AuthContext.ID, Value2: rule.AuthContext.ACID, IdentityProviderID: id}, err
	case rule.LinkedAppToken != nil:
		return flarecloudflare.ResolvedAccessRule{Kind: "linkedAppToken", ID: rule.LinkedAppToken.AppID}, nil
	case rule.UserRiskScore != nil:
		values := make([]string, len(rule.UserRiskScore.Levels))
		for i := range rule.UserRiskScore.Levels {
			values[i] = string(rule.UserRiskScore.Levels[i])
		}
		return flarecloudflare.ResolvedAccessRule{Kind: "userRiskScore", Values: values}, nil
	default:
		id := rule.CloudflareAccountMember.AccountID
		if id == "" {
			id = account.Spec.AccountID
		}
		return flarecloudflare.ResolvedAccessRule{Kind: "cloudflareAccountMember", AccountID: id}, nil
	}
}

func authorizeAccessExternalReference(ctx context.Context, kube client.Reader, namespaceName string, account *v1alpha1.CloudflareAccount) error {
	if account == nil || kube == nil {
		return nil
	}
	var namespace corev1.Namespace
	if err := kube.Get(ctx, types.NamespacedName{Name: namespaceName}, &namespace); err != nil {
		return classifyKubeLookupError(err, authz.ReasonRefNotPermitted, fmt.Sprintf("get Namespace %q", namespaceName))
	}
	decision := authz.Evaluate(account, &namespace, authz.Request{PlatformObject: true})
	if !decision.Allowed {
		return faults.WrapMessage(faults.ClassGrantDenied, decision.Reason, decision.Message, privateInvalid(decision.Reason, "%s", decision.Message))
	}
	return nil
}

func authorizeCrossNamespaceServiceTokenCredentialRef(ctx context.Context, kube client.Reader, fromKind, fromNamespace, targetNamespace, targetName string) error {
	if targetNamespace == fromNamespace {
		return nil
	}
	var grants gatewayv1.ReferenceGrantList
	if err := kube.List(ctx, &grants, client.InNamespace(targetNamespace)); err != nil {
		return fmt.Errorf("list ReferenceGrants in namespace %q: %w", targetNamespace, err)
	}
	permitted := gatewayapi.IsCrossNamespaceReferencePermitted(
		gatewayapi.ReferenceSource{
			Group:     gatewayv1.Group(v1alpha1.Group),
			Kind:      gatewayv1.Kind(fromKind),
			Namespace: gatewayv1.Namespace(fromNamespace),
		},
		gatewayapi.ReferenceTarget{
			Group:     gatewayv1.Group(v1alpha1.Group),
			Kind:      "ServiceToken",
			Namespace: gatewayv1.Namespace(targetNamespace),
			Name:      gatewayv1.ObjectName(targetName),
		},
		grants.Items,
	)
	if !permitted {
		msg := fmt.Sprintf("cross-namespace ServiceToken %s/%s SCIM credential reference from %s in %q is not permitted by a ReferenceGrant", targetNamespace, targetName, fromKind, fromNamespace)
		return faults.WrapMessage(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, msg, privateInvalid(authz.ReasonRefNotPermitted, "%s", msg))
	}
	return nil
}

func resolveSCIMServiceTokenCredentials(
	ctx context.Context,
	kube client.Reader,
	fromKind string,
	fromNamespace string,
	account *v1alpha1.CloudflareAccount,
	ref v1alpha1.NamespacedLocalObjectReference,
	checkStatus func(ctx context.Context, token *v1alpha1.ServiceToken) error,
) (flarecloudflare.AccessSCIMAuthenticationInput, error) {
	targetNamespace := ref.Namespace
	if targetNamespace == "" {
		targetNamespace = fromNamespace
	}
	if err := authorizeAccessReference(ctx, kube, fromNamespace, targetNamespace, account, "ServiceToken"); err != nil {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, err
	}
	if err := authorizeCrossNamespaceServiceTokenCredentialRef(ctx, kube, fromKind, fromNamespace, targetNamespace, ref.Name); err != nil {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, err
	}
	var token v1alpha1.ServiceToken
	if err := kube.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: ref.Name}, &token); err != nil {
		if apierrors.IsNotFound(err) {
			return flarecloudflare.AccessSCIMAuthenticationInput{}, accessValidationError{
				reason: "TargetNotFound", message: fmt.Sprintf("the ServiceToken %s/%s was not found", targetNamespace, ref.Name),
			}
		}
		return flarecloudflare.AccessSCIMAuthenticationInput{}, fmt.Errorf("get ServiceToken %s/%s: %w", targetNamespace, ref.Name, err)
	}
	if !token.DeletionTimestamp.IsZero() {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, accessValidationError{
			reason: "TargetNotFound", message: fmt.Sprintf("the ServiceToken %s/%s is deleting", targetNamespace, token.Name),
		}
	}
	if token.Spec.AccountRef.Name != account.Name {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, faults.WrapMessage(
			faults.ClassGrantDenied, authz.ReasonRefNotPermitted,
			fmt.Sprintf("the ServiceToken %s/%s uses CloudflareAccount %q, want %q", targetNamespace, token.Name, token.Spec.AccountRef.Name, account.Name),
			accessValidationError{reason: authz.ReasonRefNotPermitted, message: fmt.Sprintf("the ServiceToken %s/%s uses CloudflareAccount %q, want %q", targetNamespace, token.Name, token.Spec.AccountRef.Name, account.Name)},
		)
	}
	if token.Status.TokenID == "" || token.Status.ClientID == "" {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, unacceptedDependencyFault(
			fmt.Sprintf("the ServiceToken %s/%s is not accepted for CloudflareAccount %q", targetNamespace, token.Name, account.Name),
			token.Status.Conditions, "TargetNotFound",
		)
	}
	var pendingErr error
	if checkStatus != nil {
		if err := checkStatus(ctx, &token); err != nil {
			if isAccessDependencyPendingError(err) {
				pendingErr = err
			} else {
				return flarecloudflare.AccessSCIMAuthenticationInput{}, err
			}
		}
	} else if err := validateAccessReference(fromNamespace, targetNamespace, "ServiceToken", account.Name, token.DeletionTimestamp, token.Status.Conditions, token.Spec.AccountRef.Name); err != nil {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, err
	}
	var secret corev1.Secret
	if err := kube.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: token.Spec.SecretRef.Name}, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return flarecloudflare.AccessSCIMAuthenticationInput{}, accessValidationError{
				reason: "TargetNotFound", message: fmt.Sprintf("the ServiceToken Secret %s/%s was not found", targetNamespace, token.Spec.SecretRef.Name),
			}
		}
		return flarecloudflare.AccessSCIMAuthenticationInput{}, fmt.Errorf("get ServiceToken Secret %s/%s: %w", targetNamespace, token.Spec.SecretRef.Name, err)
	}
	if (len(secret.OwnerReferences) > 0 && !metav1.IsControlledBy(&secret, &token)) ||
		(secret.Annotations[v1alpha1.ServiceTokenIDAnnotation] != "" && secret.Annotations[v1alpha1.ServiceTokenIDAnnotation] != token.Status.TokenID) {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, faults.New(
			faults.ClassOwnershipConflict, "Conflict",
			fmt.Sprintf("the ServiceToken Secret %s/%s is not owned by ServiceToken %s/%s", targetNamespace, token.Spec.SecretRef.Name, targetNamespace, token.Name),
		)
	}
	clientID := string(secret.Data[v1alpha1.ServiceTokenClientIDKey])
	clientSecret := string(secret.Data[v1alpha1.ServiceTokenClientSecretKey])
	if clientID == "" || clientSecret == "" || clientID != token.Status.ClientID {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, accessValidationError{
			reason: "TargetNotFound", message: fmt.Sprintf("the ServiceToken Secret %s/%s does not contain the current credentials", targetNamespace, token.Spec.SecretRef.Name),
		}
	}
	if pendingErr != nil {
		return flarecloudflare.AccessSCIMAuthenticationInput{}, pendingErr
	}
	return flarecloudflare.AccessSCIMAuthenticationInput{
		Scheme:   flarecloudflare.AccessSCIMAuthenticationSchemeAccessServiceToken,
		ClientID: clientID, ClientSecret: clientSecret,
	}, nil
}

type accessNamedCandidate struct {
	key        types.NamespacedName
	uid        types.UID
	deleting   bool
	account    string
	zone       string
	remoteID   string
	remoteName string
	created    metav1.Time
}

func sameAccessZone(left, right string) bool {
	if left == "" || right == "" {
		return left == right
	}
	return flarecloudflare.DNSHostnamesEqual(left, right)
}

func hasSameNamespaceAccessNameCollision(current accessNamedCandidate, candidates []accessNamedCandidate) (accessNamedCandidate, bool) {
	for _, other := range candidates {
		if other.uid == current.uid || other.deleting {
			continue
		}
		if other.account != current.account || !sameAccessZone(other.zone, current.zone) || other.remoteName != current.remoteName {
			continue
		}
		if other.remoteID != "" && current.remoteID == "" {
			return other, true
		}
		if (other.remoteID != "") == (current.remoteID != "") &&
			privateObjectPrecedes(other.created, other.key, current.created, current.key) {
			return other, true
		}
	}
	return accessNamedCandidate{}, false
}

func authorizeAccessReference(ctx context.Context, kube client.Reader, sourceNamespace, targetNamespace string, account *v1alpha1.CloudflareAccount, kind string) error {
	if targetNamespace == sourceNamespace {
		return nil
	}
	namespace := new(corev1.Namespace)
	if err := kube.Get(ctx, types.NamespacedName{Name: sourceNamespace}, namespace); err != nil {
		return classifyKubeLookupError(err, authz.ReasonRefNotPermitted, fmt.Sprintf("get source Namespace %q", sourceNamespace))
	}
	var request authz.Request
	switch kind {
	case "AccessCustomPage":
		request.AccessCustomPageRef = true
	case "DevicePostureIntegration":
		request.PlatformObject = true
		request.DevicePostureIntegrationRef = true
	default:
		request.AccessPolicyRef = true
	}
	decision := authz.Evaluate(account, namespace, request)
	if !decision.Allowed {
		return faults.WrapMessage(faults.ClassGrantDenied, decision.Reason, decision.Message, privateInvalid(decision.Reason, "%s", decision.Message))
	}
	return nil
}

func unacceptedDependencyError(base string, conditions []metav1.Condition, fallbackReason string) accessValidationError {
	accepted := statusutil.FindCondition(conditions, "Accepted")
	if accepted != nil && accepted.Status == metav1.ConditionFalse {
		reason := accepted.Reason
		if reason == "" {
			reason = fallbackReason
		}
		switch {
		case accepted.Reason != "" && accepted.Message != "":
			return accessValidationError{reason: reason, message: fmt.Sprintf("%s: %s: %s", base, accepted.Reason, accepted.Message)}
		case accepted.Message != "":
			return accessValidationError{reason: reason, message: fmt.Sprintf("%s: %s", base, accepted.Message)}
		case accepted.Reason != "":
			return accessValidationError{reason: reason, message: fmt.Sprintf("%s: %s", base, accepted.Reason)}
		}
	}
	return accessValidationError{reason: fallbackReason, message: base}
}

func validateAccessReference(_, _, kind, accountName string, deletionTimestamp *metav1.Time, conditions []metav1.Condition, referencedAccount string) error {
	if deletionTimestamp != nil && !deletionTimestamp.IsZero() {
		return faults.New(faults.ClassInvalid, "TargetNotFound", fmt.Sprintf("referenced %s is deleting", kind))
	}
	if referencedAccount != accountName {
		return faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced %s uses CloudflareAccount %q, want %q", kind, referencedAccount, accountName))
	}
	if !metaConditionTrue(conditions, "Accepted") {
		if conditionPending(conditions, "Accepted") {
			return accessReferencePendingError{message: fmt.Sprintf("referenced %s is pending", kind)}
		}
		unaccepted := unacceptedDependencyError(fmt.Sprintf("referenced %s is not Accepted", kind), conditions, "Pending")
		class := faults.ClassPending
		if unaccepted.reason == authz.ReasonRefNotPermitted {
			class = faults.ClassGrantDenied
		}
		return faults.WrapMessage(class, unaccepted.reason, unaccepted.message, unaccepted)
	}
	return nil
}

func accessReferenceErrorReason(err error) string {
	var pendingErr accessReferencePendingError
	if errors.As(err, &pendingErr) {
		return "Pending"
	}
	if faults.IsTransient(err) {
		return "CloudflareError"
	}
	if f, ok := faults.Classify(err); ok && f.Reason != "" {
		return f.Reason
	}
	if privateIsValidationError(err) {
		return privateErrorReason(err)
	}
	if apierrors.IsNotFound(err) {
		return "TargetNotFound"
	}
	return "Invalid"
}

func resolveGroupID(ctx context.Context, kube client.Client, namespace string, account *v1alpha1.CloudflareAccount, api flarecloudflare.AccessAPI, ref v1alpha1.AccessObjectReference) (string, error) {
	if ref.ExternalID != "" {
		if err := authorizeAccessExternalReference(ctx, kube, namespace, account); err != nil {
			return "", err
		}
		if _, err := api.GetAccessGroup(ctx, flarecloudflare.AccessScope{}, ref.ExternalID); err != nil {
			return "", classifyRemoteRefError(err, "TargetNotFound", externalRefNotFoundRequeue, fmt.Sprintf("validate external AccessGroup %q", ref.ExternalID))
		}
		return ref.ExternalID, nil
	}
	targetNamespace := referenceNamespace(namespace, ref)
	if err := authorizeAccessReference(ctx, kube, namespace, targetNamespace, account, "AccessGroup"); err != nil {
		return "", err
	}
	var object v1alpha1.AccessGroup
	if err := kube.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: ref.Name}, &object); err != nil {
		return "", classifyKubeLookupError(err, "TargetNotFound", fmt.Sprintf("get AccessGroup %s/%s", targetNamespace, ref.Name))
	}
	if err := validateAccessReference(namespace, targetNamespace, "AccessGroup", account.Name, object.DeletionTimestamp, object.Status.Conditions, object.Spec.AccountRef.Name); err != nil {
		return "", err
	}
	if object.Status.GroupID == "" {
		return "", accessReferencePendingError{message: "referenced AccessGroup is not ready"}
	}
	return object.Status.GroupID, nil
}

func resolveIDPID(ctx context.Context, kube client.Client, namespace string, account *v1alpha1.CloudflareAccount, api flarecloudflare.AccessAPI, ref v1alpha1.AccessObjectReference) (string, error) {
	if ref.ExternalID != "" {
		if err := authorizeAccessExternalReference(ctx, kube, namespace, account); err != nil {
			return "", err
		}
		if _, err := api.GetIdentityProvider(ctx, ref.ExternalID); err != nil {
			return "", classifyRemoteRefError(err, "TargetNotFound", externalRefNotFoundRequeue, fmt.Sprintf("validate external IdentityProvider %q", ref.ExternalID))
		}
		return ref.ExternalID, nil
	}
	targetNamespace := referenceNamespace(namespace, ref)
	if err := authorizeAccessReference(ctx, kube, namespace, targetNamespace, account, "IdentityProvider"); err != nil {
		return "", err
	}
	var object v1alpha1.IdentityProvider
	if err := kube.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: ref.Name}, &object); err != nil {
		return "", classifyKubeLookupError(err, "TargetNotFound", fmt.Sprintf("get IdentityProvider %s/%s", targetNamespace, ref.Name))
	}
	if err := validateAccessReference(namespace, targetNamespace, "IdentityProvider", account.Name, object.DeletionTimestamp, object.Status.Conditions, object.Spec.AccountRef.Name); err != nil {
		return "", err
	}
	if object.Status.IDPID == "" {
		return "", accessReferencePendingError{message: "referenced IdentityProvider is not ready"}
	}
	return object.Status.IDPID, nil
}

func resolveServiceTokenID(ctx context.Context, kube client.Client, namespace string, account *v1alpha1.CloudflareAccount, api flarecloudflare.AccessAPI, ref v1alpha1.AccessObjectReference) (string, error) {
	if ref.ExternalID != "" {
		if err := authorizeAccessExternalReference(ctx, kube, namespace, account); err != nil {
			return "", err
		}
		if _, err := api.GetServiceToken(ctx, flarecloudflare.AccessScope{}, ref.ExternalID); err != nil {
			return "", classifyRemoteRefError(err, "TargetNotFound", externalRefNotFoundRequeue, fmt.Sprintf("validate external ServiceToken %q", ref.ExternalID))
		}
		return ref.ExternalID, nil
	}
	targetNamespace := referenceNamespace(namespace, ref)
	if err := authorizeAccessReference(ctx, kube, namespace, targetNamespace, account, "ServiceToken"); err != nil {
		return "", err
	}
	var object v1alpha1.ServiceToken
	if err := kube.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: ref.Name}, &object); err != nil {
		return "", classifyKubeLookupError(err, "TargetNotFound", fmt.Sprintf("get ServiceToken %s/%s", targetNamespace, ref.Name))
	}
	if err := validateAccessReference(namespace, targetNamespace, "ServiceToken", account.Name, object.DeletionTimestamp, object.Status.Conditions, object.Spec.AccountRef.Name); err != nil {
		return "", err
	}
	if object.Status.TokenID == "" {
		return "", accessReferencePendingError{message: "referenced ServiceToken is not ready"}
	}
	return object.Status.TokenID, nil
}

func resolvePostureID(ctx context.Context, kube client.Client, namespace string, account *v1alpha1.CloudflareAccount, api flarecloudflare.AccessAPI, ref v1alpha1.AccessObjectReference) (string, error) {
	if ref.ExternalID != "" {
		if err := authorizeAccessExternalReference(ctx, kube, namespace, account); err != nil {
			return "", err
		}
		if _, err := api.GetDevicePostureRule(ctx, ref.ExternalID); err != nil {
			return "", classifyRemoteRefError(err, "TargetNotFound", externalRefNotFoundRequeue, fmt.Sprintf("validate external DevicePostureRule %q", ref.ExternalID))
		}
		return ref.ExternalID, nil
	}
	targetNamespace := referenceNamespace(namespace, ref)
	if err := authorizeAccessReference(ctx, kube, namespace, targetNamespace, account, "DevicePostureRule"); err != nil {
		return "", err
	}
	var object v1alpha1.DevicePostureRule
	if err := kube.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: ref.Name}, &object); err != nil {
		return "", classifyKubeLookupError(err, "TargetNotFound", fmt.Sprintf("get DevicePostureRule %s/%s", targetNamespace, ref.Name))
	}
	if err := validateAccessReference(namespace, targetNamespace, "DevicePostureRule", account.Name, object.DeletionTimestamp, object.Status.Conditions, object.Spec.AccountRef.Name); err != nil {
		return "", err
	}
	if object.Status.RuleID == "" {
		return "", accessReferencePendingError{message: "referenced DevicePostureRule is not ready"}
	}
	return object.Status.RuleID, nil
}

func resolveListID(ctx context.Context, kube client.Client, namespace string, account *v1alpha1.CloudflareAccount, rule v1alpha1.AccessListRule) (string, error) {
	if rule.ListID != "" {
		if err := authorizeAccessExternalReference(ctx, kube, namespace, account); err != nil {
			return "", err
		}
		return rule.ListID, nil
	}
	if rule.ListRef == nil {
		return "", faults.New(faults.ClassInvalid, "Invalid", "listId or listRef is required")
	}
	ref := *rule.ListRef
	targetNamespace := referenceNamespace(namespace, ref)
	if err := authorizeAccessReference(ctx, kube, namespace, targetNamespace, account, "ZeroTrustList"); err != nil {
		return "", err
	}
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(schema.GroupVersionKind{Group: v1alpha1.Group, Version: v1alpha1.Version, Kind: "ZeroTrustList"})
	if err := kube.Get(ctx, types.NamespacedName{Namespace: targetNamespace, Name: ref.Name}, object); err != nil {
		return "", classifyKubeLookupError(err, "TargetNotFound", fmt.Sprintf("get ZeroTrustList %s/%s", targetNamespace, ref.Name))
	}
	if timestamp := object.GetDeletionTimestamp(); timestamp != nil && !timestamp.IsZero() {
		return "", faults.New(faults.ClassInvalid, "TargetNotFound", "referenced ZeroTrustList is deleting")
	}
	referencedAccount, _, err := unstructured.NestedString(object.Object, "spec", "accountRef", "name")
	if err != nil {
		return "", err
	}
	if referencedAccount != account.Name {
		return "", faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("referenced ZeroTrustList uses CloudflareAccount %q, want %q", referencedAccount, account.Name))
	}
	conditions, _, err := unstructured.NestedSlice(object.Object, "status", "conditions")
	if err != nil {
		return "", err
	}
	accepted := false
	pending := false
	for _, raw := range conditions {
		condition, ok := raw.(map[string]any)
		if ok && condition["type"] == "Accepted" {
			if condition["status"] == "True" {
				accepted = true
				break
			}
			if condition["status"] == "False" && condition["reason"] == "Pending" {
				pending = true
			}
		}
	}
	if !accepted {
		if pending {
			return "", accessReferencePendingError{message: "referenced ZeroTrustList is pending"}
		}
		return "", faults.New(faults.ClassPending, "Pending", "referenced ZeroTrustList is not Accepted")
	}
	id, found, err := unstructured.NestedString(object.Object, "status", "listId")
	if err != nil {
		return "", err
	}
	if !found || id == "" {
		return "", accessReferencePendingError{message: "referenced ZeroTrustList is not ready"}
	}
	return id, nil
}

func ignoreRemoteNotFound(err error) error {
	if err == nil || flarecloudflare.IsNotFound(err) || apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

func trimSecret(value []byte) string { return strings.TrimSpace(string(value)) }

func listOptionalObjects(ctx context.Context, reader client.Reader, list client.ObjectList) (bool, error) {
	if reader == nil {
		return false, nil
	}
	if err := reader.List(ctx, list); err != nil {
		if optionalResourceUnavailable(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func namespacedRefMatches(ref *v1alpha1.NamespacedLocalObjectReference, consumerNS, targetNS, targetName string) bool {
	if ref == nil {
		return false
	}
	ns := ref.Namespace
	if ns == "" {
		ns = consumerNS
	}
	return ns == targetNS && ref.Name == targetName
}

func accessObjectRefMatches(ref v1alpha1.AccessObjectReference, consumerNS, targetNS, targetName, targetRemoteID string) bool {
	if targetRemoteID != "" && ref.ExternalID != "" && ref.ExternalID == targetRemoteID {
		return true
	}
	if ref.Name == "" {
		return false
	}
	ns := ref.Namespace
	if ns == "" {
		ns = consumerNS
	}
	return ns == targetNS && ref.Name == targetName
}

func accessPolicyRefMatches(ref *v1alpha1.AccessApplicationPolicyReference, consumerNS, targetNS, targetName, targetRemoteID string) bool {
	if ref == nil {
		return false
	}
	if targetRemoteID != "" && ref.ExternalRef != nil && ref.ExternalRef.PolicyID == targetRemoteID {
		return true
	}
	return namespacedRefMatches(ref.PolicyRef, consumerNS, targetNS, targetName)
}

func accessRulesContainGroup(rules []v1alpha1.AccessRule, consumerNS, targetNS, targetName, targetRemoteID string) bool {
	for _, rule := range rules {
		if rule.Group != nil && accessObjectRefMatches(rule.Group.GroupRef, consumerNS, targetNS, targetName, targetRemoteID) {
			return true
		}
	}
	return false
}

func accessRulesContainServiceToken(rules []v1alpha1.AccessRule, consumerNS, targetNS, targetName, targetRemoteID string) bool {
	for _, rule := range rules {
		if rule.ServiceToken != nil && accessObjectRefMatches(rule.ServiceToken.TokenRef, consumerNS, targetNS, targetName, targetRemoteID) {
			return true
		}
	}
	return false
}

func scimConfigReferencesServiceToken(scim *v1alpha1.AccessApplicationSCIMConfig, consumerNS, targetNS, targetName string) bool {
	if scim == nil || scim.Authentication == nil {
		return false
	}
	if scim.Authentication.AccessServiceToken != nil &&
		namespacedRefMatches(&scim.Authentication.AccessServiceToken.ServiceTokenRef, consumerNS, targetNS, targetName) {
		return true
	}
	for _, method := range scim.Authentication.Multiple {
		if method.AccessServiceToken != nil &&
			namespacedRefMatches(&method.AccessServiceToken.ServiceTokenRef, consumerNS, targetNS, targetName) {
			return true
		}
	}
	return false
}

func appendGroupRuleNamespacedNames(out []types.NamespacedName, consumerNS string, ruleSlices ...[]v1alpha1.AccessRule) []types.NamespacedName {
	for _, rules := range ruleSlices {
		for _, rule := range rules {
			if rule.Group == nil || rule.Group.GroupRef.Name == "" {
				continue
			}
			ns := rule.Group.GroupRef.Namespace
			if ns == "" {
				ns = consumerNS
			}
			out = append(out, types.NamespacedName{Namespace: ns, Name: rule.Group.GroupRef.Name})
		}
	}
	return out
}

const (
	createRetryBackoffBase = 5 * time.Second
	createRetryBackoffMax  = 5 * time.Minute
)

type createRetryBackoffEntry struct {
	until      time.Time
	failures   int
	generation int64
	accountRV  string
	inputName  string
}

// createRetryBackoffTracker throttles fresh create retries after guaranteed
// non-creation rollbacks so local journal/Secret cleanup watch events do not
// bypass exponential backoff.
type createRetryBackoffTracker struct {
	mu      sync.Mutex
	entries map[types.NamespacedName]createRetryBackoffEntry
}

func (t *createRetryBackoffTracker) retryAfter(key types.NamespacedName, generation int64, accountRV, inputName string, now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[key]
	if !ok {
		return 0
	}
	if entry.generation != generation || entry.accountRV != accountRV || entry.inputName != inputName {
		delete(t.entries, key)
		return 0
	}
	if !now.Before(entry.until) {
		return 0
	}
	return entry.until.Sub(now)
}

func (t *createRetryBackoffTracker) recordFailure(key types.NamespacedName, generation int64, accountRV, inputName string, now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[types.NamespacedName]createRetryBackoffEntry)
	}
	prev := t.entries[key]
	failures := 1
	if prev.generation == generation && prev.accountRV == accountRV && prev.inputName == inputName {
		failures = prev.failures + 1
	}
	delay := createRetryBackoffBase << min(failures-1, 6)
	if delay > createRetryBackoffMax {
		delay = createRetryBackoffMax
	}
	t.entries[key] = createRetryBackoffEntry{
		until:      now.Add(delay),
		failures:   failures,
		generation: generation,
		accountRV:  accountRV,
		inputName:  inputName,
	}
	return delay
}

func (t *createRetryBackoffTracker) clear(key types.NamespacedName) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, key)
}
