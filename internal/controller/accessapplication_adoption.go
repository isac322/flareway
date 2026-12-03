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
	"reflect"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/gatewayapi"
)

func (r *AccessApplicationReconciler) reconcileRemoteApplication(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	ownerTag string,
) (flarecloudflare.AccessApplication, error) {
	// T0: every remote read in this function is a fresh read by contract.
	// The desired-hash gate in reconcileActive decides whether this function
	// runs at all; once it runs, ObserveOnly observation, AdoptByID
	// verification, ownership checks, and create-conflict recovery must see
	// the live remote — a stale snapshot would let an adoption claim or a
	// destructive update proceed on outdated ownership evidence.
	if input.Type == flarecloudflare.AccessApplicationTypeProxyEndpoint && len(application.Spec.Application.Tags) > 0 {
		return flarecloudflare.AccessApplication{}, errors.New("ProxyEndpoint Access applications do not support application tags")
	}
	policy := effectiveManagementPolicy(application.Spec.ManagementPolicy)
	if policy == v1alpha1.ManagementPolicyObserveOnly {
		if application.Spec.ExternalRef == nil {
			return flarecloudflare.AccessApplication{}, errors.New("management policy ObserveOnly for AccessApplication requires externalRef")
		}
		observed, err := remote.GetAccessApplication(ctx, scope, application.Spec.ExternalRef.ApplicationID)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		if err := verifyAccessApplicationExpectation(observed, application.Spec.Adoption.Expect); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		return observed, nil
	}
	if input.Type == flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return r.reconcileProxyEndpointApplication(ctx, remote, scope, application, input)
	}
	_, ownerTags, _ := r.accessOwnerTags(ctx, application, ownerTag)
	input = r.writtenApplicationInput(ctx, application, input, ownerTag)
	if application.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID {
		if application.Spec.ExternalRef == nil {
			return flarecloudflare.AccessApplication{}, errors.New("adoption mode AdoptById for AccessApplication requires externalRef")
		}
		id := application.Spec.ExternalRef.ApplicationID
		bound := application.Status.ApplicationID == id
		adopt := func(ctx context.Context) (flarecloudflare.AccessApplication, error) {
			observed, err := remote.GetAccessApplication(ctx, scope, id)
			if err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			managedRecovery := observed.Name == input.Name &&
				hasAccessTag(observed.Tags, accessManagedTag) &&
				hasAnyAccessTag(observed.Tags, ownerTags)
			if !managedRecovery {
				if err := verifyAccessApplicationExpectation(observed, application.Spec.Adoption.Expect); err != nil {
					return flarecloudflare.AccessApplication{}, err
				}
				// An application carrying this resource's name and owner
				// marker is its own completed adoption; any other unbound
				// adoption must not take a live owner's application.
				if !bound {
					if err := r.verifyAdoptionUnowned(ctx, application, identityAccountID(remote), scope, observed, ownerTags); err != nil {
						return flarecloudflare.AccessApplication{}, err
					}
				}
			}
			if accessApplicationMatchesInput(observed, input) {
				return observed, nil
			}
			if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			return remote.UpdateAccessApplication(ctx, scope, observed.ID, input)
		}
		if bound {
			return adopt(ctx)
		}
		return r.establishParentIdentity(ctx, remote, application, adopt)
	}
	// lost records a bound remote application read back as gone: protection
	// is already lost, so a replacement that cannot proceed fails closed.
	lost := ""
	if application.Status.ApplicationID != "" {
		current, err := remote.GetAccessApplication(ctx, scope, application.Status.ApplicationID)
		if err == nil {
			if !hasAnyAccessTag(current.Tags, ownerTags) || !hasAccessTag(current.Tags, accessManagedTag) {
				return flarecloudflare.AccessApplication{}, fmt.Errorf("ownership conflict: Access application %q is not owned by this resource", application.Status.ApplicationID)
			}
			if accessApplicationMatchesInput(current, input) {
				return current, nil
			}
			if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			return remote.UpdateAccessApplication(ctx, scope, current.ID, input)
		}
		if !isRemoteNotFound(err) {
			return flarecloudflare.AccessApplication{}, err
		}
		lost = application.Status.ApplicationID
	}
	if application.Spec.ExternalRef != nil {
		return flarecloudflare.AccessApplication{}, errors.New("managed AccessApplication externalRef requires adoption.mode AdoptById")
	}
	replaced, err := r.establishParentIdentity(ctx, remote, application, func(ctx context.Context) (flarecloudflare.AccessApplication, error) {
		recovered, found, err := findOwnedParentApplication(ctx, remote, scope, ownerTags, input.Name)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		if found {
			if accessApplicationMatchesInput(recovered, input) {
				return recovered, nil
			}
			if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			return remote.UpdateAccessApplication(ctx, scope, recovered.ID, input)
		}
		if err := ensureAccessTags(ctx, remote, input.Tags...); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		created, createErr := remote.CreateAccessApplication(ctx, scope, input)
		if createErr == nil {
			return created.Application, nil
		}
		// A withheld create sent nothing, and the lookup just above found no
		// owned application to recover.
		var withheld *accessCreateWithheldError
		if errors.As(createErr, &withheld) {
			return flarecloudflare.AccessApplication{}, createErr
		}
		recovered, found, recoveryErr := findOwnedParentApplication(ctx, remote, scope, ownerTags, input.Name)
		if recoveryErr != nil {
			return flarecloudflare.AccessApplication{}, errors.Join(createErr, recoveryErr)
		}
		if found {
			return recovered, nil
		}
		return flarecloudflare.AccessApplication{}, createErr
	})
	return replaced, boundApplicationLost(lost, err)
}

// accessBoundApplicationLostError reports a pass that read its bound remote
// application back as gone and then failed to establish a replacement. The
// application has already lost its protection, so the failure fails closed
// even when it would otherwise only retry.
type accessBoundApplicationLostError struct {
	id  string
	err error
}

func (e *accessBoundApplicationLostError) Error() string {
	return fmt.Sprintf("bound Access application %q is gone and its replacement failed: %v", e.id, e.err)
}

func (e *accessBoundApplicationLostError) Unwrap() error { return e.err }

// boundApplicationLost marks err as a failed replacement of the lost bound
// application id. It returns err unchanged when nothing was lost.
func boundApplicationLost(id string, err error) error {
	if err == nil || id == "" {
		return err
	}
	return &accessBoundApplicationLostError{id: id, err: err}
}

// accessIdentityWriteTimeout bounds the wait for a Cloudflare account's
// identity lock and, separately, every hold of it. A stalled Cloudflare
// response then ends the hold with a deadline error instead of parking the
// workers queued behind it, and a worker that cannot get the lock in time
// requeues.
const accessIdentityWriteTimeout = 30 * time.Second

// accessIntentCleanupTimeout bounds removing a create intent that was never
// dispatched. The removal runs on a fresh context, so it does not fail just
// because the identity hold that staged the intent already expired.
const accessIntentCleanupTimeout = 10 * time.Second

// cleanupContext derives a bounded context for cleanup that must outlive
// ctx's cancellation or deadline.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), accessIntentCleanupTimeout)
}

// verifyAdoptionUnowned refuses an adoption by ID of observed in scope of the
// Cloudflare account accountID when another AccessApplication that still
// exists and writes (any management policy but ObserveOnly) owns it: its
// status binds observed as its parent or a bypass child, observed carries one
// of its verified owner markers (the legacy plaintext tag or the HMAC tag),
// or, when observed is a tagless ProxyEndpoint, its checkpoint binds observed
// (see proxyEndpointCheckpointOwns). That owner verifies and updates its
// application outside the identity lock, so adopting it would leave two
// writers. An ObserveOnly application only records what it observes and
// never writes, so it competes with no adopter. An application with the same
// namespace and name but another UID is another owner. Adoption from an
// owner that no longer exists stays allowed. The refusal is an adoption
// conflict like a failed expectation: nothing is written.
func (r *AccessApplicationReconciler) verifyAdoptionUnowned(ctx context.Context, application *v1alpha1.AccessApplication, accountID string, scope flarecloudflare.AccessScope, observed flarecloudflare.AccessApplication, ownerTags []string) error {
	var live v1alpha1.AccessApplicationList
	if err := r.liveReader().List(ctx, &live); err != nil {
		return fmt.Errorf("list AccessApplications before adopting Access application %q: %w", observed.ID, err)
	}
	foreign := foreignAccessOwnerTags(observed.Tags, ownerTags)
	accounts := make(map[string]*v1alpha1.CloudflareAccount)
	for index := range live.Items {
		other := &live.Items[index]
		if other.UID == application.UID || effectiveManagementPolicy(other.Spec.ManagementPolicy) == v1alpha1.ManagementPolicyObserveOnly {
			continue
		}
		owned := other.Status.ApplicationID == observed.ID || slices.ContainsFunc(other.Status.BypassApplications, func(child v1alpha1.AccessBypassApplicationStatus) bool {
			return child.ApplicationID == observed.ID
		})
		if !owned && len(foreign) > 0 {
			ownerTag, _, err := r.accessIdentity(ctx, other)
			if err != nil {
				return err
			}
			_, otherTags, _ := r.accessOwnerTags(ctx, other, ownerTag)
			owned = slices.ContainsFunc(foreign, func(tag string) bool { return slices.Contains(otherTags, tag) })
		}
		if !owned && observed.Type == flarecloudflare.AccessApplicationTypeProxyEndpoint && other.Spec.Type == v1alpha1.AccessApplicationTypeProxyEndpoint {
			var err error
			if owned, err = r.proxyEndpointCheckpointOwns(ctx, other, accountID, scope, observed, accounts); err != nil {
				return err
			}
		}
		if owned {
			return &accessOwnedElsewhereError{id: observed.ID, owner: client.ObjectKeyFromObject(other)}
		}
	}
	return nil
}

// accessOwnedElsewhereError reports a remote application another live,
// writing AccessApplication owns.
type accessOwnedElsewhereError struct {
	id    string
	owner types.NamespacedName
}

func (e *accessOwnedElsewhereError) Error() string {
	return fmt.Sprintf("adoption conflict: Access application %q is owned by AccessApplication %s", e.id, e.owner)
}

// proxyEndpointCheckpointOwns reports whether the ProxyEndpoint other owns
// observed through its live checkpoint, which can bind an ID before status
// records it. A checkpoint that records its Cloudflare account and scope
// (accessCheckpointProvenance) is judged in them: one whose account or scope
// differs from the adoption's cannot own observed and is never decoded, so
// malformed contents there cannot block the adoption. A checkpoint written
// before provenance was recorded is judged by other's current account alone:
// its owner may still be writing in the scope it bound in, whatever its
// current zone. A relevant checkpoint that binds observed, or holds a
// dispatched (or legacy stateless) create intent that observed would
// complete, owns it; an unreadable or invalid one withholds the adoption.
// accounts caches CloudflareAccount reads by name.
func (r *AccessApplicationReconciler) proxyEndpointCheckpointOwns(
	ctx context.Context,
	other *v1alpha1.AccessApplication,
	accountID string,
	scope flarecloudflare.AccessScope,
	observed flarecloudflare.AccessApplication,
	accounts map[string]*v1alpha1.CloudflareAccount,
) (bool, error) {
	if accountID == "" {
		return false, nil
	}
	key := types.NamespacedName{Namespace: other.Namespace, Name: proxyEndpointCheckpointName(other.UID)}
	var secret corev1.Secret
	if err := r.liveReader().Get(ctx, key, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("adoption withheld: get ProxyEndpoint checkpoint of AccessApplication %s/%s: %w", other.Namespace, other.Name, err)
	}
	if provenance := proxyEndpointCheckpointProvenance(&secret); provenance != nil && metav1.IsControlledBy(&secret, other) {
		if provenance.AccountID != accountID || provenance.Scope != scope {
			return false, nil
		}
	} else {
		theirs, err := r.cachedAccount(ctx, other.Spec.AccountRef.Name, accounts)
		if err != nil || theirs == nil || theirs.Spec.AccountID != accountID {
			return false, err
		}
	}
	checkpoint, err := decodeProxyEndpointCheckpoint(&secret, other)
	if err != nil {
		return false, fmt.Errorf("adoption withheld: ProxyEndpoint checkpoint of AccessApplication %s/%s: %w", other.Namespace, other.Name, err)
	}
	if checkpoint.undispatched() {
		return false, nil
	}
	return checkpoint.ApplicationID == observed.ID ||
		(checkpoint.ApplicationID == "" && proxyEndpointCheckpointMatchesApplication(*checkpoint, observed) && !slices.Contains(checkpoint.ExistingIDs, observed.ID)), nil
}

// cachedAccount reads the CloudflareAccount name live once per scan, or nil
// when it does not exist.
func (r *AccessApplicationReconciler) cachedAccount(ctx context.Context, name string, accounts map[string]*v1alpha1.CloudflareAccount) (*v1alpha1.CloudflareAccount, error) {
	if account, found := accounts[name]; found {
		return account, nil
	}
	var read v1alpha1.CloudflareAccount
	if err := r.liveReader().Get(ctx, types.NamespacedName{Name: name}, &read); err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("get CloudflareAccount %q before adoption: %w", name, err)
		}
		accounts[name] = nil
		return nil, nil
	}
	accounts[name] = &read
	return &read, nil
}

// identityAccountID is the Cloudflare account a pass's guarded writer was
// built for, or empty for a remote that is not one (a unit fixture).
func identityAccountID(remote AccessApplicationCloudflareClient) string {
	if guarded, ok := remote.(createGuardedAccessClient); ok {
		return guarded.account.Spec.AccountID
	}
	return ""
}

// ownershipAccountID is the Cloudflare account application's remote writes
// go to: the guarded writer's account, or for another client (the
// deletion-time cleanup client) the account application references, read
// live. It is empty when that account no longer exists.
func (r *AccessApplicationReconciler) ownershipAccountID(ctx context.Context, remote AccessApplicationCloudflareClient, application *v1alpha1.AccessApplication) (string, error) {
	if accountID := identityAccountID(remote); accountID != "" {
		return accountID, nil
	}
	account, err := r.cachedAccount(ctx, application.Spec.AccountRef.Name, map[string]*v1alpha1.CloudflareAccount{})
	if err != nil || account == nil {
		return "", err
	}
	return account.Spec.AccountID, nil
}

// unownedIntentCandidate selects the remote application a pending create
// intent recovers: one of its type and domain absent from its baseline. Such
// a match does not tell this application's endpoint from one another live,
// writing AccessApplication created and owns since (after a claim transfer,
// say), so every match runs the adoption ownership scan, and matches owned
// elsewhere are dropped. unresolved reports that only owned matches were
// found: the intent cannot be recovered, and nothing may bind or delete them.
func (r *AccessApplicationReconciler) unownedIntentCandidate(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	intent accessApplicationProxyCheckpoint,
	applications []flarecloudflare.AccessApplication,
) (candidate flarecloudflare.AccessApplication, found, unresolved bool, err error) {
	matches := proxyEndpointIntentMatches(intent, applications)
	if len(matches) == 0 {
		return flarecloudflare.AccessApplication{}, false, false, nil
	}
	accountID, err := r.ownershipAccountID(ctx, remote, application)
	if err != nil {
		return flarecloudflare.AccessApplication{}, false, false, err
	}
	unowned := matches[:0]
	for _, match := range matches {
		var owned *accessOwnedElsewhereError
		switch err := r.verifyAdoptionUnowned(ctx, application, accountID, scope, match, nil); {
		case errors.As(err, &owned):
			unresolved = true
		case err != nil:
			return flarecloudflare.AccessApplication{}, false, false, err
		default:
			unowned = append(unowned, match)
		}
	}
	switch len(unowned) {
	case 0:
		return flarecloudflare.AccessApplication{}, false, unresolved, nil
	case 1:
		return unowned[0], true, false, nil
	default:
		return flarecloudflare.AccessApplication{}, false, false, errors.New("multiple Access applications match the pending ProxyEndpoint create intent")
	}
}

// accountIdentityLocks gives the identity-establishing remote writes of
// AccessApplication passes the single-worker semantics they were written for,
// one lock per Cloudflare account: a remote create, an adoption by ID, the
// owned-application recovery that precedes a create, and the shared bypass
// policy create. Each runs its fresh read, check, write, and the record of
// the bound ID inside one hold, so a peer on the same account never acts on
// a read taken before that write. Reads and updates of applications already
// bound, token revocation, and status writes run outside it, so bulk recovery
// stays parallel. Locks are never dropped: there is one per account.
type accountIdentityLocks struct {
	mu    sync.Mutex
	locks map[string]chan struct{}
	// timeout replaces accessIdentityWriteTimeout when positive.
	timeout time.Duration
}

// accountIdentityHoldKey marks a context that holds the identity lock of the
// Cloudflare account ID it carries.
type accountIdentityHoldKey struct{}

func holdsAccountIdentity(ctx context.Context, accountID string) bool {
	held, ok := ctx.Value(accountIdentityHoldKey{}).(string)
	return ok && held == accountID
}

// acquire takes accountID's lock and returns its release, or ctx's error
// once ctx ends first.
func (l *accountIdentityLocks) acquire(ctx context.Context, accountID string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.locks == nil {
		l.locks = make(map[string]chan struct{})
	}
	lock, found := l.locks[accountID]
	if !found {
		lock = make(chan struct{}, 1)
		l.locks[accountID] = lock
	}
	l.mu.Unlock()
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// hold runs write holding accountID's lock under a context bounded by the
// hold timeout. Inside a hold of the same account write runs directly. A
// wait that times out returns an accessRequeueError.
func (l *accountIdentityLocks) hold(ctx context.Context, accountID string, write func(context.Context) error) error {
	if held, ok := ctx.Value(accountIdentityHoldKey{}).(string); ok {
		if held != accountID {
			return fmt.Errorf("identity write for Cloudflare account %s inside the identity lock of account %s", accountID, held)
		}
		return write(ctx)
	}
	timeout := l.timeout
	if timeout <= 0 {
		timeout = accessIdentityWriteTimeout
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, timeout)
	release, err := l.acquire(waitCtx, accountID)
	cancelWait()
	if err != nil {
		return &accessRequeueError{err: fmt.Errorf("wait for the identity lock of Cloudflare account %s: %w", accountID, err)}
	}
	defer release()
	holdCtx, cancel := context.WithTimeout(context.WithValue(ctx, accountIdentityHoldKey{}, accountID), timeout)
	defer cancel()
	return write(holdCtx)
}

// accessRequeueError ends a pass with a plain requeue: nothing was decided,
// so the failure neither invalidates nor revokes. A wait for an account's
// identity lock that timed out, and a failed record of a bound parent ID,
// take it.
type accessRequeueError struct {
	err error
}

func (e *accessRequeueError) Error() string { return e.err.Error() }

func (e *accessRequeueError) Unwrap() error { return e.err }

// holdAccountIdentity runs write holding the identity lock of the account the
// pass's remote client was built for. A remote that is not a pass's guarded
// writer (a unit fixture) runs write directly.
func holdAccountIdentity(ctx context.Context, remote AccessApplicationCloudflareClient, write func(context.Context) error) error {
	guarded, ok := remote.(createGuardedAccessClient)
	if !ok {
		return write(ctx)
	}
	return guarded.reconciler.identityLocks.hold(ctx, guarded.account.Spec.AccountID, write)
}

// establishParentIdentity runs write, a fresh read, check, and write that
// binds application to a remote Access application, holding the account
// identity lock, and records the bound ID before the hold ends.
func (r *AccessApplicationReconciler) establishParentIdentity(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	application *v1alpha1.AccessApplication,
	write func(context.Context) (flarecloudflare.AccessApplication, error),
) (flarecloudflare.AccessApplication, error) {
	if _, guarded := remote.(createGuardedAccessClient); !guarded {
		return write(ctx)
	}
	var bound flarecloudflare.AccessApplication
	err := holdAccountIdentity(ctx, remote, func(ctx context.Context) error {
		var err error
		if bound, err = write(ctx); err != nil {
			return err
		}
		if err := r.recordParentID(ctx, application, bound.ID); err != nil {
			return &accessRequeueError{err: err}
		}
		return nil
	})
	return bound, err
}

// createGuardedAccessClient is the Cloudflare client one reconcile pass hands
// to its remote write paths: the parent application, a ProxyEndpoint, and
// bypass children. The pass resolved its hostname claims against the cache,
// which can lag behind an older application claiming the same hostname. One
// worker would finish its create before that peer was reconciled; concurrent
// workers create both. So every create runs inside the identity lock of the
// client's Cloudflare account (accountIdentityLocks) and first re-decides the
// claim against a live listing (confirmCreate); it is withheld when the
// application no longer wins.
type createGuardedAccessClient struct {
	AccessApplicationCloudflareClient
	reconciler *AccessApplicationReconciler
	// account is the CloudflareAccount the remote client was built for. Its
	// Cloudflare account ID keys the identity lock.
	account *v1alpha1.CloudflareAccount
	// application is the object this pass reconciles. Its patches refresh it
	// in place, so generation and compilation record what the pass compiled
	// and writes from.
	application *v1alpha1.AccessApplication
	generation  int64
	compilation gatewayapi.AccessApplicationCompilation
}

func (c createGuardedAccessClient) CreateAccessApplication(ctx context.Context, scope flarecloudflare.AccessScope, input flarecloudflare.AccessApplicationInput) (flarecloudflare.AccessApplicationCreateResult, error) {
	if err := c.confirmCreate(ctx, scope); err != nil {
		return flarecloudflare.AccessApplicationCreateResult{}, err
	}
	return c.AccessApplicationCloudflareClient.CreateAccessApplication(ctx, scope, input)
}

// confirmCreate re-decides the pass's hostname claim against a live listing
// of the namespace's AccessApplications before a create in scope, and returns
// an accessCreateWithheldError when the create must not be sent. It runs
// inside the identity lock of the client's account; a create outside it is
// refused.
//
// The decision is bound to the object this pass compiled: the live listing
// must still hold it under the same UID and metadata.generation, not
// terminating, and that live object is what gets compiled. Otherwise the
// payload belongs to a superseded object and waits for the pass that
// compiles the current one. The API server increments metadata.generation on
// every spec change, so the same UID and generation mean the same spec; the
// live compilation then differs from the pass's only through what the cache
// had not observed yet, chiefly peers claiming the same hostnames. An
// accepted live compilation must still carry the scope, destinations, and
// bypass carve-outs the pass is writing. AccessScope carries only a zone, so
// the write is also bound to the Cloudflare account the client was built
// for: the live CloudflareAccount and the one the live compilation resolved
// must both still be it.
func (c createGuardedAccessClient) confirmCreate(ctx context.Context, scope flarecloudflare.AccessScope) error {
	if !holdsAccountIdentity(ctx, c.account.Spec.AccountID) {
		return fmt.Errorf("remote create outside the identity lock of Cloudflare account %s", c.account.Spec.AccountID)
	}
	var account v1alpha1.CloudflareAccount
	if err := c.reconciler.liveReader().Get(ctx, types.NamespacedName{Name: c.account.Name}, &account); err != nil {
		if apierrors.IsNotFound(err) {
			return &accessCreateWithheldError{}
		}
		return fmt.Errorf("get CloudflareAccount %q before remote create: %w", c.account.Name, err)
	}
	if !sameCloudflareAccount(&account, c.account) {
		return &accessCreateWithheldError{}
	}
	var live v1alpha1.AccessApplicationList
	if err := c.reconciler.liveReader().List(ctx, &live, client.InNamespace(c.application.Namespace)); err != nil {
		return fmt.Errorf("list AccessApplications before remote create: %w", err)
	}
	index := slices.IndexFunc(live.Items, func(candidate v1alpha1.AccessApplication) bool {
		return candidate.Name == c.application.Name
	})
	if index < 0 {
		return &accessCreateWithheldError{}
	}
	current := &live.Items[index]
	if current.UID != c.application.UID || current.Generation != c.generation || !current.DeletionTimestamp.IsZero() {
		return &accessCreateWithheldError{}
	}
	resolved, err := c.reconciler.resolveApplicationAgainst(ctx, current, live.Items)
	if err != nil {
		return err
	}
	if resolved.account != nil && !sameCloudflareAccount(resolved.account, c.account) {
		return &accessCreateWithheldError{}
	}
	if !resolved.compilation.Accepted {
		return &accessCreateWithheldError{rejection: &resolved.compilation}
	}
	if resolved.account == nil || resolved.scope != scope ||
		!reflect.DeepEqual(resolved.compilation.Destinations, c.compilation.Destinations) ||
		!reflect.DeepEqual(resolved.compilation.Bypass, c.compilation.Bypass) {
		return &accessCreateWithheldError{}
	}
	return nil
}

// sameCloudflareAccount reports whether two reads of a CloudflareAccount name
// the same object and the same Cloudflare account.
func sameCloudflareAccount(left, right *v1alpha1.CloudflareAccount) bool {
	return left.Name == right.Name && left.UID == right.UID && left.Spec.AccountID == right.Spec.AccountID
}

// accessCreateWithheldError reports a remote create that was never sent.
// rejection is the live claim rejection. It is nil when the pass's object or
// compilation was superseded; the next pass decides from the current one.
type accessCreateWithheldError struct {
	rejection *gatewayapi.AccessApplicationCompilation
}

func (e *accessCreateWithheldError) Error() string {
	if e.rejection == nil {
		return "remote create withheld: the AccessApplication or its hostname claims changed during this pass"
	}
	return fmt.Sprintf("remote create withheld: %s: %s", e.rejection.Reason, e.rejection.Message)
}

// writtenApplicationInput is the input reconcileRemoteApplication compares
// and writes for a Managed application.
//
// D13: writes carry exactly one owner marker — the HMAC tag when the cluster
// ownership key is available, the legacy plaintext tag otherwise. Reads still
// accept either form, so legacy-marked remotes are recognized and upgraded to
// the signed marker on the next write.
func (r *AccessApplicationReconciler) writtenApplicationInput(ctx context.Context, application *v1alpha1.AccessApplication, input flarecloudflare.AccessApplicationInput, ownerTag string) flarecloudflare.AccessApplicationInput {
	_, _, writeTag := r.accessOwnerTags(ctx, application, ownerTag)
	if writeTag != ownerTag {
		input.Tags = append(removeAccessTags(input.Tags, ownerTag), writeTag)
		slices.Sort(input.Tags)
		input.Tags = slices.Compact(input.Tags)
	}
	return input
}

func verifyAccessApplicationExpectation(observed flarecloudflare.AccessApplication, expected v1alpha1.AdoptionExpect) error {
	if expected.Name != "" && observed.Name != expected.Name {
		return fmt.Errorf("adoption conflict: Access application name %q does not match expected %q", observed.Name, expected.Name)
	}
	if expected.Domain != "" && observed.Domain != expected.Domain {
		return fmt.Errorf("adoption conflict: Access application domain %q does not match expected %q", observed.Domain, expected.Domain)
	}
	return nil
}

// findOwnedParentApplication recovers a managed parent by name and ownership
// marker. During the HMAC transition ownerTags carries the legacy plaintext
// tag and, when the cluster key is available, the signed tag; either proves
// ownership. A candidate that also carries a foreign owner marker is a
// contradiction (D8): it is never adopted.
func findOwnedParentApplication(ctx context.Context, remote AccessApplicationCloudflareClient, scope flarecloudflare.AccessScope, ownerTags []string, name string) (flarecloudflare.AccessApplication, bool, error) {
	applications, err := remote.ListAccessApplications(ctx, scope)
	if err != nil {
		return flarecloudflare.AccessApplication{}, false, fmt.Errorf("list Access applications for ownership recovery: %w", err)
	}
	var found flarecloudflare.AccessApplication
	for _, application := range applications {
		if application.Name != name ||
			!hasAccessTag(application.Tags, accessManagedTag) ||
			!hasAnyAccessTag(application.Tags, ownerTags) {
			continue
		}
		if foreign := foreignAccessOwnerTags(application.Tags, ownerTags); len(foreign) > 0 {
			return flarecloudflare.AccessApplication{}, false, fmt.Errorf(
				"access application %q (%s) carries conflicting owner markers %v", name, application.ID, foreign)
		}
		if found.ID != "" && found.ID != application.ID {
			return flarecloudflare.AccessApplication{}, false, fmt.Errorf("multiple Access applications carry owner tags %v and name %q", ownerTags, name)
		}
		found = application
	}
	return found, found.ID != "", nil
}

// recordParentID binds application's status to the remote application id. A
// changed binding drops the revocation recorded for the previous one.
func (r *AccessApplicationReconciler) recordParentID(ctx context.Context, application *v1alpha1.AccessApplication, id string) error {
	if application.Status.ApplicationID == id {
		return nil
	}
	if err := r.persistParentID(ctx, application, id); err != nil {
		return err
	}
	application.Status.Revocation = nil
	application.Status.ApplicationID = id
	return nil
}

func (r *AccessApplicationReconciler) persistParentID(ctx context.Context, application *v1alpha1.AccessApplication, id string) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var current v1alpha1.AccessApplication
		if err := r.Get(ctx, client.ObjectKeyFromObject(application), &current); err != nil {
			return err
		}
		before := current.DeepCopy()
		if current.Status.ApplicationID != id {
			current.Status.Revocation = nil
		}
		current.Status.ApplicationID = id
		return r.Status().Patch(ctx, &current, client.MergeFrom(before))
	})
}

const accessApplicationProxyIdentityKey = "identity.json"

// accessApplicationProxyCheckpoint is the ProxyEndpoint identity checkpoint.
// With an ApplicationID it binds the created application. Without one it is a
// pending create intent whose State says whether its POST may have been sent:
// a prepared intent belongs to no dispatched POST, is ignored by ownership
// recovery and deletion-time ownership proofs, and is safe to delete; only a
// dispatched intent is recovered. Intents written before State existed carry
// none and are treated as dispatched, since their POST may have been sent.
//
// Provenance is the Cloudflare account and scope the checkpoint was written
// for. It is recorded as annotations on the checkpoint Secret, so the
// ownership scan can rule a checkpoint in or out before decoding it.
type accessApplicationProxyCheckpoint struct {
	ApplicationID string                                         `json:"applicationId,omitempty"`
	Type          flarecloudflare.AccessApplicationType          `json:"type"`
	Domain        string                                         `json:"domain"`
	Destinations  []flarecloudflare.AccessApplicationDestination `json:"destinations"`
	ExistingIDs   []string                                       `json:"existingIds,omitempty"`
	State         string                                         `json:"state,omitempty"`
	Provenance    *accessCheckpointProvenance                    `json:"-"`
}

// accessCheckpointProvenance is the Cloudflare account and Access scope (a
// zone, or the account level) a ProxyEndpoint checkpoint was written for.
type accessCheckpointProvenance struct {
	AccountID string
	Scope     flarecloudflare.AccessScope
}

const (
	accessProxyCheckpointAccountAnnotation = "flareway.bhyoo.com/access-checkpoint-account-id"
	accessProxyCheckpointZoneAnnotation    = "flareway.bhyoo.com/access-checkpoint-zone-id"
)

// checkpointProvenanceFor is the provenance of a checkpoint written through
// remote in scope, or nil when remote is not a pass's guarded writer.
func checkpointProvenanceFor(remote AccessApplicationCloudflareClient, scope flarecloudflare.AccessScope) *accessCheckpointProvenance {
	accountID := identityAccountID(remote)
	if accountID == "" {
		return nil
	}
	return &accessCheckpointProvenance{AccountID: accountID, Scope: scope}
}

// recordProxyEndpointCheckpointProvenance stores provenance on secret. A nil
// provenance keeps what the Secret already records.
func recordProxyEndpointCheckpointProvenance(secret *corev1.Secret, provenance *accessCheckpointProvenance) {
	if provenance == nil {
		return
	}
	if secret.Annotations == nil {
		secret.Annotations = make(map[string]string, 2)
	}
	secret.Annotations[accessProxyCheckpointAccountAnnotation] = provenance.AccountID
	secret.Annotations[accessProxyCheckpointZoneAnnotation] = provenance.Scope.ZoneID
}

const (
	// proxyEndpointIntentPrepared marks a create intent staged before the
	// final claim check; its POST was not sent.
	proxyEndpointIntentPrepared = "prepared"
	// proxyEndpointIntentDispatched marks a create intent persisted after the
	// final claim check, immediately before its POST.
	proxyEndpointIntentDispatched = "dispatched"
)

// undispatched reports a pending create intent whose POST was never sent.
func (c accessApplicationProxyCheckpoint) undispatched() bool {
	return c.ApplicationID == "" && c.State == proxyEndpointIntentPrepared
}

func proxyEndpointCheckpointName(uid types.UID) string {
	return "access-proxy-identity-" + string(uid)
}

func proxyEndpointCheckpointFromInput(id string, input flarecloudflare.AccessApplicationInput) accessApplicationProxyCheckpoint {
	return accessApplicationProxyCheckpoint{
		ApplicationID: id,
		Type:          input.Type,
		Domain:        input.Domain,
		Destinations:  slices.Clone(input.Destinations),
	}
}

func proxyEndpointCheckpointFromStatus(application *v1alpha1.AccessApplication) accessApplicationProxyCheckpoint {
	applicationType := flarecloudflare.AccessApplicationType(application.Status.Type)
	if applicationType == "" {
		applicationType = flarecloudflare.AccessApplicationType(application.Spec.Type)
	}
	destinations := make([]flarecloudflare.AccessApplicationDestination, 0, len(application.Status.Destinations))
	for _, destination := range application.Status.Destinations {
		protocol := flarecloudflare.AccessApplicationL4Protocol("")
		if destination.L4Protocol != nil {
			protocol = flarecloudflare.AccessApplicationL4Protocol(*destination.L4Protocol)
		}
		destinations = append(destinations, flarecloudflare.AccessApplicationDestination{
			Type:        flarecloudflare.AccessApplicationDestinationType(destination.Type),
			URI:         destination.URI,
			Hostname:    destination.Hostname,
			CIDR:        destination.CIDR,
			PortRange:   destination.PortRange,
			L4Protocol:  protocol,
			VNetID:      destination.VNetID,
			MCPServerID: destination.MCPServerID,
			WorkerID:    destination.WorkerID,
		})
	}
	return accessApplicationProxyCheckpoint{
		ApplicationID: application.Status.ApplicationID,
		Type:          applicationType,
		Domain:        application.Status.Domain,
		Destinations:  destinations,
	}
}

func proxyEndpointCheckpointMatchesInput(checkpoint accessApplicationProxyCheckpoint, input flarecloudflare.AccessApplicationInput) bool {
	return checkpoint.Type == input.Type &&
		checkpoint.Domain == input.Domain &&
		slices.Equal(checkpoint.Destinations, input.Destinations)
}

func proxyEndpointCheckpointsSameIdentity(left, right accessApplicationProxyCheckpoint) bool {
	return left.Type == right.Type &&
		left.Domain == right.Domain &&
		slices.Equal(left.Destinations, right.Destinations)
}

func proxyEndpointCheckpointMatchesApplication(checkpoint accessApplicationProxyCheckpoint, application flarecloudflare.AccessApplication) bool {
	// ProxyEndpoint destinations are a controller-side identity component but are
	// not part of Cloudflare's wire shape. The pre-create ID baseline distinguishes
	// an exact type/domain response from every object that existed before the intent.
	return checkpoint.Type == application.Type && checkpoint.Domain == application.Domain
}

func (r *AccessApplicationReconciler) prepareProxyEndpointCreateIntent(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
) (accessApplicationProxyCheckpoint, error) {
	applications, err := remote.ListAccessApplications(ctx, scope)
	if err != nil {
		return accessApplicationProxyCheckpoint{}, fmt.Errorf("list Access applications before ProxyEndpoint create: %w", err)
	}
	existingIDs := make([]string, 0, len(applications))
	for _, existing := range applications {
		if existing.ID != "" {
			existingIDs = append(existingIDs, existing.ID)
		}
	}
	slices.Sort(existingIDs)
	existingIDs = slices.Compact(existingIDs)
	intent := proxyEndpointCheckpointFromInput("", input)
	intent.ExistingIDs = existingIDs
	intent.State = proxyEndpointIntentPrepared
	intent.Provenance = checkpointProvenanceFor(remote, scope)
	return intent, r.persistProxyEndpointCheckpoint(ctx, application, intent)
}

// withdrawUndispatchedIntent deletes the live checkpoint Secret of
// application only while it still holds a pending create intent that
// eligible accepts. The phase is read uncached, and the delete is conditioned
// on the UID and resourceVersion of exactly that Secret, so a checkpoint
// promoted or bound after the read is left alone. It runs on a fresh bounded
// context, so an expired hold cannot keep an intent that belongs to no
// dispatched POST. It reports whether no such intent remains.
func (r *AccessApplicationReconciler) withdrawUndispatchedIntent(ctx context.Context, application *v1alpha1.AccessApplication, eligible func(accessApplicationProxyCheckpoint) bool) (bool, error) {
	cleanupCtx, cancel := cleanupContext(ctx)
	defer cancel()
	live, secret, err := r.readProxyEndpointCheckpoint(cleanupCtx, r.liveReader(), application)
	if err != nil {
		return false, fmt.Errorf("read the undispatched ProxyEndpoint create intent: %w", err)
	}
	if live == nil {
		return true, nil
	}
	if live.ApplicationID != "" || !eligible(*live) {
		return false, nil
	}
	err = r.Delete(cleanupCtx, secret, client.Preconditions{UID: &secret.UID, ResourceVersion: &secret.ResourceVersion})
	switch {
	case err == nil, apierrors.IsNotFound(err):
		return true, nil
	case apierrors.IsConflict(err):
		return false, nil
	default:
		return false, fmt.Errorf("remove the undispatched ProxyEndpoint create intent: %w", err)
	}
}

// activeProxyEndpointCheckpoint loads the identity checkpoint for a pass that
// may recover, bind, or create from it. A bound checkpoint is trusted as
// cached. A pending create intent decides recovery against the remote
// listing, and a miss lets the pass stage a fresh create, so both are only
// trusted as read live: the cache can still show an intent already withdrawn
// or promoted, or miss a dispatched intent whose POST may have succeeded. An
// undispatched (prepared) intent proves nothing and is withdrawn, so callers
// see none.
func (r *AccessApplicationReconciler) activeProxyEndpointCheckpoint(ctx context.Context, application *v1alpha1.AccessApplication) (*accessApplicationProxyCheckpoint, error) {
	checkpoint, err := r.proxyEndpointCheckpoint(ctx, application)
	if err != nil || (checkpoint != nil && checkpoint.ApplicationID != "") {
		return checkpoint, err
	}
	live, _, err := r.readProxyEndpointCheckpoint(ctx, r.liveReader(), application)
	if err != nil || live == nil || !live.undispatched() {
		return live, err
	}
	withdrawn, err := r.withdrawUndispatchedIntent(ctx, application, accessApplicationProxyCheckpoint.undispatched)
	if err != nil {
		return nil, err
	}
	if !withdrawn {
		return nil, errors.New("ProxyEndpoint create intent changed while its prepared state was withdrawn")
	}
	return nil, nil
}

// proxyEndpointIntentMatches lists the remote applications a pending create
// intent could have created: its type and domain, absent from its baseline.
func proxyEndpointIntentMatches(
	checkpoint accessApplicationProxyCheckpoint,
	applications []flarecloudflare.AccessApplication,
) []flarecloudflare.AccessApplication {
	var matches []flarecloudflare.AccessApplication
	for _, candidate := range applications {
		if slices.Contains(checkpoint.ExistingIDs, candidate.ID) ||
			!proxyEndpointCheckpointMatchesApplication(checkpoint, candidate) ||
			slices.ContainsFunc(matches, func(match flarecloudflare.AccessApplication) bool { return match.ID == candidate.ID }) {
			continue
		}
		matches = append(matches, candidate)
	}
	return matches
}

func (r *AccessApplicationReconciler) recoverProxyEndpointCreateIntent(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	intent accessApplicationProxyCheckpoint,
) (flarecloudflare.AccessApplication, error) {
	applications, err := remote.ListAccessApplications(ctx, scope)
	if err != nil {
		return flarecloudflare.AccessApplication{}, fmt.Errorf("list Access applications for ProxyEndpoint create recovery: %w", err)
	}
	recovered, found, unresolved, err := r.unownedIntentCandidate(ctx, remote, scope, application, intent, applications)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if unresolved {
		// Only another live application's endpoint matches: it is not
		// recovered, and no new POST is sent while the intent is unresolved.
		return flarecloudflare.AccessApplication{}, errors.New("pending ProxyEndpoint create intent matches only Access applications another AccessApplication owns; not recovered")
	}
	if !found {
		// The intent matched nothing but stays: its POST may have been
		// dispatched. Only the new POST is decided again.
		return r.createCheckpointedProxyEndpoint(ctx, remote, scope, application, input, false)
	}
	completed := proxyEndpointCheckpointFromInput(recovered.ID, input)
	completed.Provenance = checkpointProvenanceFor(remote, scope)
	if err := r.persistProxyEndpointCheckpoint(ctx, application, completed); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	return r.updateCheckpointedProxyEndpoint(ctx, remote, scope, application, recovered, input, completed)
}

func (r *AccessApplicationReconciler) reconcileProxyEndpointApplication(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
) (flarecloudflare.AccessApplication, error) {
	checkpoint, err := r.activeProxyEndpointCheckpoint(ctx, application)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if application.Spec.Adoption.Mode == v1alpha1.AdoptionModeAdoptByID {
		if application.Spec.ExternalRef == nil {
			return flarecloudflare.AccessApplication{}, errors.New("adoption mode AdoptById for AccessApplication requires externalRef")
		}
		id := application.Spec.ExternalRef.ApplicationID
		if checkpoint != nil && checkpoint.ApplicationID != "" && checkpoint.ApplicationID != id {
			return flarecloudflare.AccessApplication{}, fmt.Errorf("ownership conflict: ProxyEndpoint checkpoint identifies Access application %q, not adopted application %q", checkpoint.ApplicationID, id)
		}
		bound := checkpoint != nil && checkpoint.ApplicationID == id
		adopt := func(ctx context.Context) (flarecloudflare.AccessApplication, error) {
			observed, err := remote.GetAccessApplication(ctx, scope, id)
			if err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			if err := verifyAccessApplicationExpectation(observed, application.Spec.Adoption.Expect); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			if err := verifyProxyEndpointType(observed, id); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			if !bound {
				if err := r.verifyAdoptionUnowned(ctx, application, identityAccountID(remote), scope, observed, nil); err != nil {
					return flarecloudflare.AccessApplication{}, err
				}
			}
			checkpointed := checkpoint
			if checkpointed == nil || checkpointed.ApplicationID == "" {
				candidate := proxyEndpointCheckpointFromInput(id, input)
				candidate.Provenance = checkpointProvenanceFor(remote, scope)
				if checkpointed != nil && !proxyEndpointCheckpointMatchesInput(*checkpointed, input) {
					return flarecloudflare.AccessApplication{}, errors.New("ownership conflict: pending ProxyEndpoint create intent does not exactly match the adopted type, domain, and destinations")
				}
				if err := r.persistProxyEndpointCheckpoint(ctx, application, candidate); err != nil {
					return flarecloudflare.AccessApplication{}, err
				}
				checkpointed = &candidate
			}
			return r.updateCheckpointedProxyEndpoint(ctx, remote, scope, application, observed, input, *checkpointed)
		}
		if bound {
			return adopt(ctx)
		}
		return r.establishParentIdentity(ctx, remote, application, adopt)
	}
	if checkpoint != nil {
		if checkpoint.ApplicationID == "" {
			if application.Status.ApplicationID != "" {
				return flarecloudflare.AccessApplication{}, fmt.Errorf("ownership conflict: ProxyEndpoint status identifies Access application %q while its create checkpoint is still pending", application.Status.ApplicationID)
			}
			if !proxyEndpointCheckpointMatchesInput(*checkpoint, input) {
				return flarecloudflare.AccessApplication{}, errors.New("ownership conflict: pending ProxyEndpoint create intent does not exactly match the desired type, domain, and destinations")
			}
			return r.establishParentIdentity(ctx, remote, application, func(ctx context.Context) (flarecloudflare.AccessApplication, error) {
				return r.recoverProxyEndpointCreateIntent(ctx, remote, scope, application, input, *checkpoint)
			})
		}
		if application.Status.ApplicationID != "" && application.Status.ApplicationID != checkpoint.ApplicationID {
			return flarecloudflare.AccessApplication{}, fmt.Errorf("ownership conflict: ProxyEndpoint status identifies Access application %q, but its checkpoint identifies %q", application.Status.ApplicationID, checkpoint.ApplicationID)
		}
		if application.Status.ApplicationID == "" && !proxyEndpointCheckpointMatchesInput(*checkpoint, input) {
			return flarecloudflare.AccessApplication{}, errors.New("ownership conflict: ProxyEndpoint status is missing and its identity checkpoint does not exactly match the desired type, domain, and destinations")
		}
		observed, err := remote.GetAccessApplication(ctx, scope, checkpoint.ApplicationID)
		if isRemoteNotFound(err) {
			if err := r.deleteProxyEndpointCheckpoint(ctx, application); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
			lost := checkpoint.ApplicationID
			created, err := r.establishParentIdentity(ctx, remote, application, func(ctx context.Context) (flarecloudflare.AccessApplication, error) {
				return r.createCheckpointedProxyEndpoint(ctx, remote, scope, application, input, true)
			})
			return created, boundApplicationLost(lost, err)
		}
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		if err := verifyProxyEndpointType(observed, checkpoint.ApplicationID); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		return r.updateCheckpointedProxyEndpoint(ctx, remote, scope, application, observed, input, *checkpoint)
	}
	if application.Status.ApplicationID != "" {
		observed, err := remote.GetAccessApplication(ctx, scope, application.Status.ApplicationID)
		if err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		if err := verifyProxyEndpointType(observed, application.Status.ApplicationID); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		recovered := proxyEndpointCheckpointFromStatus(application)
		if recovered.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
			return flarecloudflare.AccessApplication{}, fmt.Errorf("ownership conflict: ProxyEndpoint status records type %q", recovered.Type)
		}
		recovered.Provenance = checkpointProvenanceFor(remote, scope)
		if err := r.persistProxyEndpointCheckpoint(ctx, application, recovered); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		return r.updateCheckpointedProxyEndpoint(ctx, remote, scope, application, observed, input, recovered)
	}
	if application.Spec.ExternalRef != nil {
		return flarecloudflare.AccessApplication{}, errors.New("managed AccessApplication externalRef requires adoption.mode AdoptById")
	}
	return r.establishParentIdentity(ctx, remote, application, func(ctx context.Context) (flarecloudflare.AccessApplication, error) {
		return r.createCheckpointedProxyEndpoint(ctx, remote, scope, application, input, true)
	})
}

// createCheckpointedProxyEndpoint sends a ProxyEndpoint create and records the
// created ID in the identity checkpoint. writeIntent persists a fresh create
// intent before the POST; recovering an existing intent that matched nothing
// passes false.
//
// A guarded pass runs inside the account identity lock. It decides its live
// hostname claim before the intent is written, so a withheld create writes no
// intent. The intent is staged as prepared with the baseline listing and
// promoted to dispatched; only then is the claim decided a final time, so no
// I/O separates that decision from the POST. A create that stops after
// staging (a failed promotion, or a final check that withholds or fails)
// sends no POST and withdraws its intent through
// withdrawUndispatchedIntent, whether it still reads prepared or already
// dispatched: no POST belongs to it. When that conditional delete cannot
// remove it, the pass ends with an accessRequeueError: a dispatched intent
// left behind cannot be told from one whose POST may have been sent, so it
// stays recoverable like any ambiguous create.
func (r *AccessApplicationReconciler) createCheckpointedProxyEndpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	writeIntent bool,
) (flarecloudflare.AccessApplication, error) {
	sender := remote
	guarded, isGuarded := remote.(createGuardedAccessClient)
	if isGuarded {
		if err := guarded.confirmCreate(ctx, scope); err != nil {
			return flarecloudflare.AccessApplication{}, err
		}
		sender = guarded.AccessApplicationCloudflareClient
	}
	if writeIntent {
		intent, err := r.prepareProxyEndpointCreateIntent(ctx, remote, scope, application, input)
		if err != nil {
			// Nothing this call can prove it staged is removed: a failed
			// write leaves at most a prepared intent, which proves nothing.
			return flarecloudflare.AccessApplication{}, err
		}
		intent.State = proxyEndpointIntentDispatched
		err = r.persistProxyEndpointCheckpoint(ctx, application, intent)
		if err == nil && isGuarded {
			err = guarded.confirmCreate(ctx, scope)
		}
		if err != nil {
			staged := func(live accessApplicationProxyCheckpoint) bool {
				return (live.State == proxyEndpointIntentPrepared || live.State == proxyEndpointIntentDispatched) &&
					proxyEndpointCheckpointsSameIdentity(live, intent) && slices.Equal(live.ExistingIDs, intent.ExistingIDs)
			}
			withdrawn, withdrawErr := r.withdrawUndispatchedIntent(ctx, application, staged)
			if withdrawErr != nil {
				return flarecloudflare.AccessApplication{}, errors.Join(err, withdrawErr)
			}
			if !withdrawn {
				return flarecloudflare.AccessApplication{}, &accessRequeueError{err: fmt.Errorf("ProxyEndpoint create stopped before dispatch (%v), but its create intent changed and was not withdrawn", err)}
			}
			return flarecloudflare.AccessApplication{}, err
		}
	}
	created, err := sender.CreateAccessApplication(ctx, scope, input)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if created.Application.ID == "" {
		return flarecloudflare.AccessApplication{}, errors.New("created ProxyEndpoint Access application has no ID")
	}
	if err := verifyProxyEndpointType(created.Application, created.Application.ID); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	checkpoint := proxyEndpointCheckpointFromInput(created.Application.ID, input)
	checkpoint.Provenance = checkpointProvenanceFor(remote, scope)
	if err := r.persistProxyEndpointCheckpoint(ctx, application, checkpoint); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	return created.Application, nil
}

func (r *AccessApplicationReconciler) updateCheckpointedProxyEndpoint(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	observed flarecloudflare.AccessApplication,
	input flarecloudflare.AccessApplicationInput,
	checkpoint accessApplicationProxyCheckpoint,
) (flarecloudflare.AccessApplication, error) {
	if checkpoint.ApplicationID != observed.ID {
		return flarecloudflare.AccessApplication{}, fmt.Errorf("ownership conflict: ProxyEndpoint checkpoint identifies Access application %q, not %q", checkpoint.ApplicationID, observed.ID)
	}
	provenance := checkpointProvenanceFor(remote, scope)
	if accessApplicationMatchesInput(observed, input) {
		if !proxyEndpointCheckpointMatchesInput(checkpoint, input) || (provenance != nil && !reflect.DeepEqual(checkpoint.Provenance, provenance)) {
			bound := proxyEndpointCheckpointFromInput(observed.ID, input)
			bound.Provenance = provenance
			if err := r.persistProxyEndpointCheckpoint(ctx, application, bound); err != nil {
				return flarecloudflare.AccessApplication{}, err
			}
		}
		return observed, nil
	}
	updated, err := remote.UpdateAccessApplication(ctx, scope, observed.ID, input)
	if err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	if err := verifyProxyEndpointType(updated, observed.ID); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	bound := proxyEndpointCheckpointFromInput(updated.ID, input)
	bound.Provenance = provenance
	if err := r.persistProxyEndpointCheckpoint(ctx, application, bound); err != nil {
		return flarecloudflare.AccessApplication{}, err
	}
	return updated, nil
}

func verifyProxyEndpointType(observed flarecloudflare.AccessApplication, id string) error {
	if observed.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return fmt.Errorf("ownership conflict: Access application %q has type %q, not ProxyEndpoint", id, observed.Type)
	}
	return nil
}

func (r *AccessApplicationReconciler) proxyEndpointCheckpoint(ctx context.Context, application *v1alpha1.AccessApplication) (*accessApplicationProxyCheckpoint, error) {
	checkpoint, _, err := r.readProxyEndpointCheckpoint(ctx, r.Client, application)
	return checkpoint, err
}

// readProxyEndpointCheckpoint reads application's checkpoint through reader
// and returns it with the Secret it was decoded from, or nil when absent.
func (r *AccessApplicationReconciler) readProxyEndpointCheckpoint(ctx context.Context, reader client.Reader, application *v1alpha1.AccessApplication) (*accessApplicationProxyCheckpoint, *corev1.Secret, error) {
	if application.UID == "" {
		return nil, nil, errors.New("ProxyEndpoint identity checkpoint requires a non-empty AccessApplication UID")
	}
	key := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	var secret corev1.Secret
	if err := reader.Get(ctx, key, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("get ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	checkpoint, err := decodeProxyEndpointCheckpoint(&secret, application)
	if err != nil {
		return nil, nil, err
	}
	return checkpoint, &secret, nil
}

// decodeProxyEndpointCheckpoint decodes application's checkpoint Secret,
// with the provenance recorded on it.
func decodeProxyEndpointCheckpoint(secret *corev1.Secret, application *v1alpha1.AccessApplication) (*accessApplicationProxyCheckpoint, error) {
	if !metav1.IsControlledBy(secret, application) {
		return nil, fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s is not controlled by this AccessApplication", secret.Namespace, secret.Name)
	}
	if secret.Type != corev1.SecretTypeOpaque {
		return nil, fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s has type %q", secret.Namespace, secret.Name, secret.Type)
	}
	var checkpoint accessApplicationProxyCheckpoint
	if err := json.Unmarshal(secret.Data[accessApplicationProxyIdentityKey], &checkpoint); err != nil {
		return nil, fmt.Errorf("decode ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	if checkpoint.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return nil, errors.New("ProxyEndpoint identity checkpoint Secret contains an invalid identity")
	}
	checkpoint.Provenance = proxyEndpointCheckpointProvenance(secret)
	return &checkpoint, nil
}

// proxyEndpointCheckpointProvenance is the Cloudflare account and scope
// recorded on a checkpoint Secret, or nil for a checkpoint written before
// they were recorded.
func proxyEndpointCheckpointProvenance(secret *corev1.Secret) *accessCheckpointProvenance {
	accountID, found := secret.Annotations[accessProxyCheckpointAccountAnnotation]
	if !found || accountID == "" {
		return nil
	}
	return &accessCheckpointProvenance{AccountID: accountID, Scope: flarecloudflare.AccessScope{ZoneID: secret.Annotations[accessProxyCheckpointZoneAnnotation]}}
}

func (r *AccessApplicationReconciler) persistProxyEndpointCheckpoint(ctx context.Context, application *v1alpha1.AccessApplication, checkpoint accessApplicationProxyCheckpoint) error {
	if application.UID == "" {
		return errors.New("ProxyEndpoint identity checkpoint requires a non-empty AccessApplication UID")
	}
	if checkpoint.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return errors.New("refuse to persist an invalid ProxyEndpoint identity checkpoint")
	}
	payload, err := json.Marshal(checkpoint)
	if err != nil {
		return fmt.Errorf("encode ProxyEndpoint identity checkpoint: %w", err)
	}
	key := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	// An uncached read: a create intent staged moments ago and promoted to
	// dispatched before its POST may not have reached the cache yet.
	var secret corev1.Secret
	getErr := r.liveReader().Get(ctx, key, &secret)
	if apierrors.IsNotFound(getErr) {
		secret = corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}
		if err := controllerutil.SetControllerReference(application, &secret, r.Scheme); err != nil {
			return fmt.Errorf("set AccessApplication owner on ProxyEndpoint identity checkpoint Secret: %w", err)
		}
		secret.Type = corev1.SecretTypeOpaque
		secret.Data = map[string][]byte{accessApplicationProxyIdentityKey: payload}
		recordProxyEndpointCheckpointProvenance(&secret, checkpoint.Provenance)
		if err := r.Create(ctx, &secret); err != nil {
			return fmt.Errorf("create ProxyEndpoint identity checkpoint Secret: %w", err)
		}
		return nil
	}
	if getErr != nil {
		return fmt.Errorf("get ProxyEndpoint identity checkpoint Secret: %w", getErr)
	}
	if secret.Type != corev1.SecretTypeOpaque {
		return fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s has type %q", key.Namespace, key.Name, secret.Type)
	}
	if !metav1.IsControlledBy(&secret, application) {
		return fmt.Errorf("ProxyEndpoint identity checkpoint Secret %s/%s is not controlled by this AccessApplication", key.Namespace, key.Name)
	}
	var current accessApplicationProxyCheckpoint
	if err := json.Unmarshal(secret.Data[accessApplicationProxyIdentityKey], &current); err != nil {
		return fmt.Errorf("decode existing ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	if current.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
		return errors.New("existing ProxyEndpoint identity checkpoint Secret contains an invalid identity")
	}
	if current.ApplicationID == "" && !proxyEndpointCheckpointsSameIdentity(current, checkpoint) {
		return errors.New("refuse to change the exact type, domain, or destinations of a pending ProxyEndpoint create intent")
	}
	if current.ApplicationID != "" && current.ApplicationID != checkpoint.ApplicationID {
		return fmt.Errorf("refuse to repoint ProxyEndpoint identity checkpoint from Access application %q to %q", current.ApplicationID, checkpoint.ApplicationID)
	}
	// A fresh preparation only replaces another prepared intent. A dispatched
	// (or stateless) intent holds the baseline that recovers a POST that may
	// have succeeded; that recovery path owns it.
	if checkpoint.undispatched() && !current.undispatched() {
		return errors.New("refuse to replace a dispatched ProxyEndpoint create intent with a fresh preparation")
	}
	before := secret.DeepCopy()
	secret.Type = corev1.SecretTypeOpaque
	secret.Data = map[string][]byte{accessApplicationProxyIdentityKey: payload}
	recordProxyEndpointCheckpointProvenance(&secret, checkpoint.Provenance)
	if err := r.Patch(ctx, &secret, client.MergeFrom(before)); err != nil {
		return fmt.Errorf("update ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	return nil
}

func (r *AccessApplicationReconciler) deleteProxyEndpointCheckpoint(ctx context.Context, application *v1alpha1.AccessApplication) error {
	if application.UID == "" {
		return errors.New("ProxyEndpoint identity checkpoint requires a non-empty AccessApplication UID")
	}
	key := types.NamespacedName{Namespace: application.Namespace, Name: proxyEndpointCheckpointName(application.UID)}
	// An uncached read: a create intent staged moments ago in this pass may
	// not have reached the cache yet.
	var secret corev1.Secret
	if err := r.liveReader().Get(ctx, key, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get ProxyEndpoint identity checkpoint Secret for deletion: %w", err)
	}
	if !metav1.IsControlledBy(&secret, application) {
		return fmt.Errorf("refuse to delete ProxyEndpoint identity checkpoint Secret %s/%s not controlled by this AccessApplication", key.Namespace, key.Name)
	}
	if err := r.Delete(ctx, &secret); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete ProxyEndpoint identity checkpoint Secret: %w", err)
	}
	return nil
}

func (r *AccessApplicationReconciler) verifiedProxyEndpointApplicationID(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	allowStatusFallback bool,
	cleanupCheckpoint bool,
) (string, error) {
	checkpoint, err := r.activeProxyEndpointCheckpoint(ctx, application)
	if err != nil {
		return "", err
	}
	if !allowStatusFallback && application.Status.ApplicationID == "" {
		if checkpoint == nil {
			return "", nil
		}
		return "", fmt.Errorf("ownership conflict: ProxyEndpoint Access application %q lacks a verified status application ID", application.Name)
	}
	if checkpoint == nil {
		if application.Status.ApplicationID == "" {
			return "", nil
		}
		if !allowStatusFallback {
			return "", fmt.Errorf("ownership conflict: ProxyEndpoint Access application %q lacks a controller-owned checkpoint Secret", application.Status.ApplicationID)
		}
		recovered := proxyEndpointCheckpointFromStatus(application)
		if recovered.Type != flarecloudflare.AccessApplicationTypeProxyEndpoint {
			return "", fmt.Errorf("ownership conflict: ProxyEndpoint status records type %q", recovered.Type)
		}
		if err := r.persistProxyEndpointCheckpoint(ctx, application, recovered); err != nil {
			return "", err
		}
		checkpoint = &recovered
	}
	if checkpoint.ApplicationID == "" {
		if application.Status.ApplicationID != "" {
			return "", fmt.Errorf("ownership conflict: ProxyEndpoint status identifies Access application %q while its create checkpoint is still pending", application.Status.ApplicationID)
		}
		applications, err := remote.ListAccessApplications(ctx, scope)
		if err != nil {
			return "", fmt.Errorf("list Access applications for pending ProxyEndpoint deletion: %w", err)
		}
		recovered, found, _, err := r.unownedIntentCandidate(ctx, remote, scope, application, *checkpoint, applications)
		if err != nil {
			return "", err
		}
		// A match another live application owns is neither claimed nor
		// deleted; deletion proceeds as if nothing matched.
		if !found {
			if cleanupCheckpoint {
				if err := r.deleteProxyEndpointCheckpoint(ctx, application); err != nil {
					return "", err
				}
			}
			return "", nil
		}
		completed := *checkpoint
		completed.ApplicationID = recovered.ID
		completed.ExistingIDs = nil
		if err := r.persistProxyEndpointCheckpoint(ctx, application, completed); err != nil {
			return "", err
		}
		checkpoint = &completed
	}
	if application.Status.ApplicationID != "" && application.Status.ApplicationID != checkpoint.ApplicationID {
		return "", fmt.Errorf("ownership conflict: ProxyEndpoint status identifies Access application %q, but its checkpoint identifies %q", application.Status.ApplicationID, checkpoint.ApplicationID)
	}
	observed, err := remote.GetAccessApplication(ctx, scope, checkpoint.ApplicationID)
	if isRemoteNotFound(err) {
		if cleanupCheckpoint {
			if err := r.deleteProxyEndpointCheckpoint(ctx, application); err != nil {
				return "", err
			}
		}
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get ProxyEndpoint Access application %s for deletion: %w", checkpoint.ApplicationID, err)
	}
	if err := verifyProxyEndpointType(observed, checkpoint.ApplicationID); err != nil {
		return "", err
	}
	return checkpoint.ApplicationID, nil
}

func (r *AccessApplicationReconciler) deleteManagedProxyEndpointApplication(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
) error {
	return r.deleteManagedProxyEndpointApplicationWithFallback(ctx, remote, scope, application, true)
}

func (r *AccessApplicationReconciler) deleteManagedProxyEndpointApplicationWithFallback(
	ctx context.Context,
	remote AccessApplicationCloudflareClient,
	scope flarecloudflare.AccessScope,
	application *v1alpha1.AccessApplication,
	allowStatusFallback bool,
) error {
	cleanupCheckpoint := application.DeletionTimestamp.IsZero()
	id, err := r.verifiedProxyEndpointApplicationID(ctx, remote, scope, application, allowStatusFallback, cleanupCheckpoint)
	if err != nil || id == "" {
		return err
	}
	if err := remote.DeleteAccessApplication(ctx, scope, id); err != nil && !isRemoteNotFound(err) {
		return fmt.Errorf("delete ProxyEndpoint Access application %s: %w", id, err)
	}
	if cleanupCheckpoint {
		return r.deleteProxyEndpointCheckpoint(ctx, application)
	}
	// When deleting (!DeletionTimestamp.IsZero()), retain the OwnerReference-owned
	// checkpoint Secret across delete/finalizer retries regardless of grant state
	// transitions; Kubernetes GC cleans it up once AccessApplication finalization completes.
	return nil
}

func effectiveManagementPolicy(policy v1alpha1.ManagementPolicy) v1alpha1.ManagementPolicy {
	if policy == "" {
		return v1alpha1.ManagementPolicyManaged
	}
	return policy
}

func effectiveDeletionPolicy(policy v1alpha1.DeletionPolicy) v1alpha1.DeletionPolicy {
	if policy == "" {
		return v1alpha1.DeletionPolicyDelete
	}
	return policy
}
