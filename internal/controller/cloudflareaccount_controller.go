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
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	statusutil "github.com/isac322/flareway/internal/gatewayapi/status"
)

const (
	cloudflareAccountSecretIndex         = ".spec.credentials.apiTokenSecretRef"
	cloudflareAccountRefresh             = 10 * time.Minute
	cloudflareAccountDeleteRequeue       = time.Second
	cloudflareAccountDeleteVerifyBackoff = 30 * time.Second
)

type deleteVerifyAttempt struct {
	secretRV   string
	generation int64
	at         time.Time
}

// CloudflareAccountReconciler verifies account credentials and publishes safe metadata.
type CloudflareAccountReconciler struct {
	client.Client
	Scheme     *runtime.Scheme
	Cloudflare flarecloudflare.AccountClientFactory
	Now        func() time.Time
	// SkipOrganizationObservation skips the Zero Trust organization probe when
	// no controller consumes the organization identity.
	SkipOrganizationObservation bool

	deleteVerifyMu   sync.Mutex
	lastDeleteVerify map[types.UID]deleteVerifyAttempt
}

// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=cloudflareaccounts,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=cloudflareaccounts/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=flareway.bhyoo.com,resources=cloudflareaccounts/finalizers,verbs=patch;update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch

// Reconcile verifies the token, lists account zones, and observes the Zero Trust organization.
// No desiredHash gate: token verification, zone discovery, and organization reads are the
// account's liveness/authorization evidence (T0 verification reads) and already run on the
// 10-minute cloudflareAccountRefresh cycle, so a freshness gate would add no savings.
func (r *CloudflareAccountReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	account := new(v1alpha1.CloudflareAccount)
	if err := r.Get(ctx, request.NamespacedName, account); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !account.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, account)
	}
	if !controllerutil.ContainsFinalizer(account, v1alpha1.CloudflareAccountFinalizer) {
		before := account.DeepCopy()
		controllerutil.AddFinalizer(account, v1alpha1.CloudflareAccountFinalizer)
		if err := r.Patch(ctx, account, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, err
		}
	}
	return r.reconcileVerification(ctx, account)
}

func (r *CloudflareAccountReconciler) reconcileVerification(ctx context.Context, account *v1alpha1.CloudflareAccount, extraConditions ...metav1.Condition) (ctrl.Result, error) {
	now := metav1.NewTime(r.now())
	secretRef := account.Spec.Credentials.APITokenSecretRef
	secret := new(corev1.Secret)
	if err := r.Get(ctx, types.NamespacedName{Namespace: secretRef.Namespace, Name: secretRef.Name}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return r.fail(ctx, account, now, "SecretNotFound", fmt.Sprintf("API token Secret %s/%s was not found", secretRef.Namespace, secretRef.Name), false, nil, extraConditions...)
		}
		return ctrl.Result{}, err
	}

	key := secretRef.Key
	if key == "" {
		key = "token"
	}
	token := secret.Data[key]
	if len(token) == 0 {
		return r.fail(ctx, account, now, "SecretKeyNotFound", fmt.Sprintf("API token Secret %s/%s has no non-empty %q key", secretRef.Namespace, secretRef.Name, key), false, nil, extraConditions...)
	}
	if r.Cloudflare == nil {
		return ctrl.Result{}, fmt.Errorf("cloudflare client factory is required")
	}

	api := r.Cloudflare.AccountClient(string(token), account.Spec.AccountID)
	verification, err := api.VerifyToken(ctx)
	if err != nil {
		if permanentCredentialError(err) {
			return r.fail(ctx, account, now, "CredentialsInvalid", "Cloudflare API token verification failed", false, nil, extraConditions...)
		}
		return ctrl.Result{}, err
	}
	if !verification.Active() {
		if strings.EqualFold(verification.Status, "unknown") && verifiedStatusMatchesAccount(account) && metaConditionTrue(account.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted) {
			return ctrl.Result{}, fmt.Errorf("cloudflare API token verification returned transient status %q", verification.Status)
		}
		return r.fail(ctx, account, now, "CredentialsInvalid", fmt.Sprintf("Cloudflare API token status is %q", verification.Status), false, nil, extraConditions...)
	}

	retainPrior := verifiedStatusMatchesAccount(account)
	prior := account.Status.Verified
	newVerified := v1alpha1.CloudflareAccountVerifiedStatus{
		AccountID:             account.Spec.AccountID,
		SecretResourceVersion: secret.ResourceVersion,
		// Neither token verification endpoint returns assigned permissions.
		TokenPermissions: nil,
	}
	var transientErr error
	var probeConditions []metav1.Condition

	// Domain metadata probes are independent of credential verification: a
	// failed probe reports its own condition and never revokes Accepted.
	zoneAccountName := ""
	zones, err := api.ListZones(ctx)
	switch {
	case err == nil:
		verifiedZones := make([]v1alpha1.CloudflareVerifiedZone, 0, len(zones))
		for _, zone := range zones {
			if zone.AccountID != "" && zone.AccountID != account.Spec.AccountID {
				continue
			}
			if zoneAccountName == "" && zone.AccountName != "" {
				zoneAccountName = zone.AccountName
			}
			verifiedZones = append(verifiedZones, v1alpha1.CloudflareVerifiedZone{ID: zone.ID, Name: zone.Name})
		}
		slices.SortFunc(verifiedZones, func(left, right v1alpha1.CloudflareVerifiedZone) int {
			if compared := strings.Compare(left.Name, right.Name); compared != 0 {
				return compared
			}
			return strings.Compare(left.ID, right.ID)
		})
		newVerified.Zones = verifiedZones
		probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionTrue, "Listed", "Cloudflare zones were listed"))
	case flarecloudflare.IsTransient(err):
		transientErr = err
		if retainPrior {
			newVerified.Zones = prior.Zones
		}
		if !retainPrior || (len(prior.Zones) <= 0 && !accountConditionObserved(account, v1alpha1.CloudflareAccountConditionZonesObserved)) {
			probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionUnknown, "TransientError", "Cloudflare zones could not be listed due to a transient error"))
		}
	default:
		probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionZonesObserved, metav1.ConditionFalse, probeFailureReason(err), "Cloudflare zones could not be listed"))
		if retainPrior {
			newVerified.Zones = prior.Zones
		}
	}

	orgAccountName := ""
	if r.SkipOrganizationObservation {
		probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionUnknown, "ControllersDisabled", "Access and Organization controllers are disabled"))
		if retainPrior {
			newVerified.AuthDomain = prior.AuthDomain
			newVerified.TeamName = prior.TeamName
		}
	} else {
		organization, err := api.GetOrganization(ctx)
		switch {
		case err == nil:
			authDomain := normalizeAuthDomain(organization.AuthDomain)
			if teamName, ok := teamNameFromAuthDomain(authDomain); ok {
				newVerified.AuthDomain = authDomain
				newVerified.TeamName = teamName
				orgAccountName = organization.Name
				probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionTrue, "Observed", "Cloudflare Zero Trust organization was read"))
			} else {
				// An unusable auth domain must not keep a stale identity alive.
				probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionFalse, "InvalidOrganization", "Cloudflare Zero Trust organization returned an invalid auth domain"))
			}
		case flarecloudflare.IsTransient(err):
			if transientErr == nil {
				transientErr = err
			}
			if retainPrior {
				newVerified.AuthDomain = prior.AuthDomain
				newVerified.TeamName = prior.TeamName
			}
			// Keep the prior condition only when it records a real observation; a
			// ControllersDisabled placeholder must not survive Access re-enablement.
			organizationCond := meta.FindStatusCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionOrganizationObserved)
			legacyObserved := prior.AuthDomain != "" && (organizationCond == nil || organizationCond.Reason != "ControllersDisabled")
			if !retainPrior || (!accountConditionObserved(account, v1alpha1.CloudflareAccountConditionOrganizationObserved) && !legacyObserved) {
				probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionUnknown, "TransientError", "Cloudflare Zero Trust organization could not be read due to a transient error"))
			}
		default:
			probeConditions = append(probeConditions, accountCondition(account, v1alpha1.CloudflareAccountConditionOrganizationObserved, metav1.ConditionFalse, probeFailureReason(err), "Cloudflare Zero Trust organization could not be read"))
			if retainPrior {
				newVerified.AuthDomain = prior.AuthDomain
				newVerified.TeamName = prior.TeamName
			}
		}
	}

	switch {
	case zoneAccountName != "":
		newVerified.AccountName = zoneAccountName
	case orgAccountName != "":
		newVerified.AccountName = orgAccountName
	case retainPrior:
		newVerified.AccountName = prior.AccountName
	}

	base := client.MergeFromWithOptions(account.DeepCopy(), client.MergeFromWithOptimisticLock{})
	beforeStatus := account.Status.DeepCopy()
	account.Status.Verified = newVerified
	grantsCond, readyCond := accountGrantAndReadyConditions(account)
	updates := []metav1.Condition{
		accountCondition(account, v1alpha1.CloudflareAccountConditionCredentialsValid, metav1.ConditionTrue, "Verified", "Cloudflare API token is active"),
		accountCondition(account, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionTrue, "Accepted", "Cloudflare account is verified"),
		grantsCond,
		readyCond,
	}
	updates = append(updates, probeConditions...)
	updates = append(updates, extraConditions...)
	account.Status.Conditions = statusutil.MergeConditions(account.Status.Conditions, now, updates...)
	if !equality.Semantic.DeepEqual(*beforeStatus, account.Status) {
		if err := r.Status().Patch(ctx, account, base); err != nil {
			return ctrl.Result{}, err
		}
	}
	if transientErr != nil {
		return ctrl.Result{}, transientErr
	}
	return ctrl.Result{RequeueAfter: cloudflareAccountRefresh}, nil
}

// accountConditionObserved reports whether a probe condition records an actual
// observation (True or False) rather than an Unknown placeholder.
func accountConditionObserved(account *v1alpha1.CloudflareAccount, conditionType string) bool {
	condition := meta.FindStatusCondition(account.Status.Conditions, conditionType)
	return condition != nil && (condition.Status == metav1.ConditionTrue || condition.Status == metav1.ConditionFalse)
}

// probeFailureReason classifies a definitive domain-metadata probe error.
func probeFailureReason(err error) string {
	statusCode, _ := flarecloudflare.StatusCode(err)
	switch statusCode {
	case http.StatusForbidden:
		return "PermissionDenied"
	case http.StatusNotFound:
		return "NotFound"
	default:
		return "CloudflareAPIError"
	}
}

func (r *CloudflareAccountReconciler) fail(ctx context.Context, account *v1alpha1.CloudflareAccount, now metav1.Time, reason, message string, credentialsValid bool, retryErr error, extraConditions ...metav1.Condition) (ctrl.Result, error) {
	if err := r.patchFailure(ctx, account, now, reason, message, credentialsValid, extraConditions...); err != nil {
		return ctrl.Result{}, err
	}
	if retryErr != nil {
		return ctrl.Result{}, retryErr
	}
	return ctrl.Result{RequeueAfter: cloudflareAccountRefresh}, nil
}

func (r *CloudflareAccountReconciler) patchFailure(ctx context.Context, account *v1alpha1.CloudflareAccount, now metav1.Time, reason, message string, credentialsValid bool, extraConditions ...metav1.Condition) error {
	beforeStatus := account.Status.DeepCopy()
	base := client.MergeFromWithOptions(account.DeepCopy(), client.MergeFromWithOptimisticLock{})
	// Retain previously verified control-plane facts only when they still match
	// the reconciled account identity; clear them on cross-account transitions or
	// spec changes before the new account was ever verified so stale AuthDomain/
	// TeamName can never poison LKG Access guards.
	if !verifiedStatusMatchesAccount(account) {
		account.Status.Verified = v1alpha1.CloudflareAccountVerifiedStatus{}
	}
	credentialsStatus := metav1.ConditionFalse
	credentialsReason := reason
	credentialsMessage := message
	if credentialsValid {
		credentialsStatus = metav1.ConditionTrue
		credentialsReason = "Verified"
		credentialsMessage = "Cloudflare API token is active"
	}
	grantsCond, _ := accountGrantAndReadyConditions(account)
	updates := append([]metav1.Condition{
		accountCondition(account, v1alpha1.CloudflareAccountConditionCredentialsValid, credentialsStatus, credentialsReason, credentialsMessage),
		accountCondition(account, v1alpha1.CloudflareAccountConditionAccepted, metav1.ConditionFalse, reason, message),
		grantsCond,
		accountCondition(account, v1alpha1.CloudflareAccountConditionReady, metav1.ConditionFalse, reason, message),
	}, extraConditions...)
	account.Status.Conditions = statusutil.MergeConditions(account.Status.Conditions, now, updates...)
	if equality.Semantic.DeepEqual(*beforeStatus, account.Status) {
		return nil
	}
	return r.Status().Patch(ctx, account, base)
}

func accountGrantAndReadyConditions(account *v1alpha1.CloudflareAccount) (metav1.Condition, metav1.Condition) {
	if errMsg := validateAccountGrantSelectors(account.Spec.Grants); errMsg != "" {
		return accountCondition(account, v1alpha1.CloudflareAccountConditionGrantsValid, metav1.ConditionFalse, "InvalidGrants", errMsg),
			accountCondition(account, v1alpha1.CloudflareAccountConditionReady, metav1.ConditionFalse, "InvalidGrants", errMsg)
	}
	return accountCondition(account, v1alpha1.CloudflareAccountConditionGrantsValid, metav1.ConditionTrue, "Valid", "All grant selectors are valid"),
		accountCondition(account, v1alpha1.CloudflareAccountConditionReady, metav1.ConditionTrue, "Ready", "Cloudflare account is ready")
}

const maxGrantSelectorDiagnostics = 10

func validateAccountGrantSelectors(grants []v1alpha1.CloudflareAccountGrant) string {
	var invalid []string
	omitted := 0
	check := func(path string, selector *metav1.LabelSelector) {
		if selector == nil {
			return
		}
		if _, err := metav1.LabelSelectorAsSelector(selector); err != nil {
			if len(invalid) < maxGrantSelectorDiagnostics {
				invalid = append(invalid, fmt.Sprintf("%s: %v", path, err))
			} else {
				omitted++
			}
		}
	}
	for i := range grants {
		prefix := fmt.Sprintf("spec.grants[%d]", i)
		check(prefix+".namespaceSelector", &grants[i].NamespaceSelector)
		if grants[i].PrivateRoutes != nil {
			check(prefix+".privateRoutes.networkRouteSelector", grants[i].PrivateRoutes.NetworkRouteSelector)
			check(prefix+".privateRoutes.hostnameRouteSelector", grants[i].PrivateRoutes.HostnameRouteSelector)
		}
		if grants[i].Backends != nil {
			check(prefix+".backends.selector", grants[i].Backends.Selector)
		}
	}
	if len(invalid) == 0 {
		return ""
	}
	summary := strings.Join(invalid, "; ")
	if omitted > 0 {
		summary = fmt.Sprintf("%s; (+%d more invalid grant selectors)", summary, omitted)
	}
	if len(summary) > statusutil.MaxConditionMessageLength {
		return summary[:statusutil.MaxConditionMessageLength-3] + "..."
	}
	return summary
}

func verifiedStatusMatchesAccount(account *v1alpha1.CloudflareAccount) bool {
	if account == nil {
		return false
	}
	verified := account.Status.Verified
	hasFacts := verified.AccountID != "" || verified.AccountName != "" ||
		verified.AuthDomain != "" || verified.TeamName != "" || len(verified.Zones) > 0
	if !hasFacts {
		return false
	}
	if verified.AccountID != "" {
		return verified.AccountID == account.Spec.AccountID
	}
	// Legacy status written before Status.Verified.AccountID existed: only trust it
	// if Accepted has never been observed for a different generation (or is already
	// stamped for the current generation).
	for i := range account.Status.Conditions {
		cond := &account.Status.Conditions[i]
		if cond.Type == v1alpha1.CloudflareAccountConditionAccepted {
			return cond.ObservedGeneration == account.Generation
		}
	}
	return false
}

func accountCondition(account *v1alpha1.CloudflareAccount, conditionType string, conditionStatus metav1.ConditionStatus, reason, message string) metav1.Condition {
	return metav1.Condition{
		Type:               conditionType,
		Status:             conditionStatus,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: account.Generation,
	}
}

func (r *CloudflareAccountReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// SetupWithManager registers the account controller and its Secret watch.
func (r *CloudflareAccountReconciler) SetupWithManager(manager ctrl.Manager) error {
	if err := manager.GetFieldIndexer().IndexField(context.Background(), &v1alpha1.CloudflareAccount{}, cloudflareAccountSecretIndex, func(object client.Object) []string {
		account := object.(*v1alpha1.CloudflareAccount)
		ref := account.Spec.Credentials.APITokenSecretRef
		if ref.Namespace == "" || ref.Name == "" {
			return nil
		}
		return []string{ref.Namespace + "/" + ref.Name}
	}); err != nil {
		return fmt.Errorf("index CloudflareAccount API token Secrets: %w", err)
	}

	return ctrl.NewControllerManagedBy(manager).
		For(&v1alpha1.CloudflareAccount{}, builder.WithPredicates(desiredStateChangedPredicate)).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.accountsForSecret)).
		Complete(observedReconciler("cloudflare-account", r))
}

func (r *CloudflareAccountReconciler) accountsForSecret(ctx context.Context, object client.Object) []reconcile.Request {
	secret, ok := object.(*corev1.Secret)
	if !ok {
		return nil
	}
	accounts := new(v1alpha1.CloudflareAccountList)
	if err := r.List(ctx, accounts, client.MatchingFields{cloudflareAccountSecretIndex: secret.Namespace + "/" + secret.Name}); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(accounts.Items))
	for index := range accounts.Items {
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: accounts.Items[index].Name}})
	}
	return requests
}

func permanentCredentialError(err error) bool {
	statusCode, ok := flarecloudflare.StatusCode(err)
	if !ok {
		return false
	}
	switch statusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		return true
	default:
		return false
	}
}

func normalizeAuthDomain(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

func teamNameFromAuthDomain(authDomain string) (string, bool) {
	for _, suffix := range []string{".cloudflareaccess.com", ".fed.cloudflareaccess.com"} {
		if strings.HasSuffix(authDomain, suffix) {
			prefix := strings.TrimSuffix(authDomain, suffix)
			if prefix == "" || strings.Contains(prefix, ".") {
				return "", false
			}
			return prefix, true
		}
	}
	return "", false
}

var cloudflareAccountDependentKinds = []string{
	"CloudflareTunnel",
	"AccessApplication",
	"AccessStandaloneApplication",
	"AccessPolicy",
	"AccessGroup",
	"AccessCustomPage",
	"AccessInfrastructureTarget",
	"IdentityProvider",
	"ServiceToken",
	"DevicePostureIntegration",
	"DevicePostureRule",
	"DeviceProfile",
	"DeviceSettings",
	"ZeroTrustOrganization",
	"ZeroTrustList",
	"ZeroTrustGatewayPolicy",
	"VirtualNetwork",
	"NetworkRoute",
	"HostnameRoute",
	"WARPConnector",
}

func (r *CloudflareAccountReconciler) reconcileDelete(ctx context.Context, account *v1alpha1.CloudflareAccount) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(account, v1alpha1.CloudflareAccountFinalizer) {
		return ctrl.Result{}, nil
	}
	dependents, err := r.referencingDependents(ctx, account.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(dependents) > 0 {
		const maxShown = 5
		summary := strings.Join(dependents[:min(len(dependents), maxShown)], ", ")
		if len(dependents) > maxShown {
			summary = fmt.Sprintf("%s (+%d more)", summary, len(dependents)-maxShown)
		}
		message := "CloudflareAccount is still referenced by " + summary
		cleanupCond := accountCondition(account, v1alpha1.CloudflareAccountConditionCleanupBlocked, metav1.ConditionTrue, "Referenced", message)
		patchCleanupBlocked := func() error {
			beforeStatus := account.Status.DeepCopy()
			base := client.MergeFromWithOptions(account.DeepCopy(), client.MergeFromWithOptimisticLock{})
			account.Status.Conditions = statusutil.MergeConditions(account.Status.Conditions, metav1.NewTime(r.now()), cleanupCond)
			if !equality.Semantic.DeepEqual(*beforeStatus, account.Status) {
				return r.Status().Patch(ctx, account, base)
			}
			return nil
		}
		if needsVerify, secretRV := r.deleteNeedsVerification(ctx, account); needsVerify {
			r.recordDeleteVerifyAttempt(account.UID, secretRV, account.Generation, r.now())
			if _, verifyErr := r.reconcileVerification(ctx, account, cleanupCond); verifyErr != nil {
				existing := statusutil.FindCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionCleanupBlocked)
				if existing == nil ||
					existing.Status != metav1.ConditionTrue ||
					existing.Reason != cleanupCond.Reason ||
					existing.Message != cleanupCond.Message ||
					existing.ObservedGeneration != account.Generation {
					if patchErr := patchCleanupBlocked(); patchErr != nil {
						return ctrl.Result{}, patchErr
					}
				}
				return ctrl.Result{}, verifyErr
			}
			return ctrl.Result{RequeueAfter: cloudflareAccountDeleteRequeue}, nil
		}
		if patchErr := patchCleanupBlocked(); patchErr != nil {
			return ctrl.Result{}, patchErr
		}
		return ctrl.Result{RequeueAfter: cloudflareAccountDeleteRequeue}, nil
	}
	before := account.DeepCopy()
	controllerutil.RemoveFinalizer(account, v1alpha1.CloudflareAccountFinalizer)
	if err := r.Patch(ctx, account, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
		return ctrl.Result{}, err
	}
	r.clearDeleteVerifyAttempt(account.UID)
	return ctrl.Result{}, nil
}

func (r *CloudflareAccountReconciler) deleteVerifyAttemptFor(uid types.UID) (deleteVerifyAttempt, bool) {
	r.deleteVerifyMu.Lock()
	defer r.deleteVerifyMu.Unlock()
	if r.lastDeleteVerify == nil {
		return deleteVerifyAttempt{}, false
	}
	attempt, ok := r.lastDeleteVerify[uid]
	return attempt, ok
}

func (r *CloudflareAccountReconciler) recordDeleteVerifyAttempt(uid types.UID, secretRV string, generation int64, at time.Time) {
	r.deleteVerifyMu.Lock()
	defer r.deleteVerifyMu.Unlock()
	if r.lastDeleteVerify == nil {
		r.lastDeleteVerify = make(map[types.UID]deleteVerifyAttempt)
	}
	r.lastDeleteVerify[uid] = deleteVerifyAttempt{secretRV: secretRV, generation: generation, at: at}
}

func (r *CloudflareAccountReconciler) clearDeleteVerifyAttempt(uid types.UID) {
	r.deleteVerifyMu.Lock()
	defer r.deleteVerifyMu.Unlock()
	delete(r.lastDeleteVerify, uid)
}

func (r *CloudflareAccountReconciler) deleteNeedsVerification(ctx context.Context, account *v1alpha1.CloudflareAccount) (bool, string) {
	if r.Cloudflare == nil {
		return false, ""
	}
	accepted := statusutil.FindCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionAccepted)
	creds := statusutil.FindCondition(account.Status.Conditions, v1alpha1.CloudflareAccountConditionCredentialsValid)
	secretRef := account.Spec.Credentials.APITokenSecretRef
	var secret corev1.Secret
	secretErr := r.Get(ctx, types.NamespacedName{Namespace: secretRef.Namespace, Name: secretRef.Name}, &secret)
	secretRV := ""
	if secretErr == nil {
		secretRV = secret.ResourceVersion
	}
	if accepted == nil || creds == nil {
		return true, secretRV
	}
	if account.Generation > 0 && (accepted.ObservedGeneration != account.Generation || creds.ObservedGeneration != account.Generation) {
		return true, secretRV
	}
	if secretErr != nil {
		return creds.Status == metav1.ConditionTrue, ""
	}
	if accepted.Status != metav1.ConditionTrue || creds.Status != metav1.ConditionTrue {
		if creds.Reason == "SecretNotFound" || creds.Reason == "SecretKeyNotFound" {
			return true, secretRV
		}
		if account.Status.Verified.SecretResourceVersion != "" && secret.ResourceVersion != account.Status.Verified.SecretResourceVersion {
			return true, secretRV
		}
		attempt, seen := r.deleteVerifyAttemptFor(account.UID)
		if !seen || attempt.secretRV != secret.ResourceVersion || attempt.generation != account.Generation {
			return true, secretRV
		}
		return r.now().Sub(attempt.at) >= cloudflareAccountDeleteVerifyBackoff, secretRV
	}
	if account.Status.Verified.SecretResourceVersion != "" && secret.ResourceVersion != account.Status.Verified.SecretResourceVersion {
		return true, secretRV
	}
	return false, secretRV
}

func (r *CloudflareAccountReconciler) referencingDependents(ctx context.Context, accountName string) ([]string, error) {
	var dependents []string
	for _, kind := range cloudflareAccountDependentKinds {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(schema.GroupVersionKind{
			Group:   v1alpha1.Group,
			Version: v1alpha1.GroupVersion.Version,
			Kind:    kind + "List",
		})
		listed, err := listOptionalObjects(ctx, r.Client, list)
		if err != nil {
			return nil, fmt.Errorf("list %s referencing CloudflareAccount %q: %w", kind, accountName, err)
		}
		if !listed {
			continue
		}
		for index := range list.Items {
			item := &list.Items[index]
			refName, _, _ := unstructured.NestedString(item.Object, "spec", "accountRef", "name")
			if refName == accountName {
				dependents = append(dependents, kind+"/"+item.GetNamespace()+"/"+item.GetName())
			}
		}
	}
	slices.Sort(dependents)
	return dependents, nil
}
