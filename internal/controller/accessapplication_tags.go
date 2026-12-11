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
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
	"github.com/isac322/flareway/internal/authz"
	flarecloudflare "github.com/isac322/flareway/internal/cloudflare"
	"github.com/isac322/flareway/internal/faults"
	"github.com/isac322/flareway/internal/ownership"
)

const (
	accessTagNameMaxLength = flarecloudflare.AccessTagNameMaxLength
	accessManagedTag       = "flareway-managed"
	accessOwnerTagPrefix   = "flareway-owner-"
	accessBypassTagPrefix  = "flareway-bypass-"
)

func ensureAccessTags(ctx context.Context, remote flarecloudflare.AccessTagAPI, names ...string) error {
	names, err := desiredAccessTags(names)
	if err != nil {
		return err
	}
	existing, err := remote.ListAccessTags(ctx)
	if err != nil {
		return fmt.Errorf("list Access tags: %w", err)
	}
	known := make(map[string]struct{}, len(existing))
	for _, tag := range existing {
		known[tag.Name] = struct{}{}
	}
	for _, name := range names {
		if _, found := known[name]; found {
			continue
		}
		created, createErr := remote.CreateAccessTag(ctx, name)
		if createErr == nil {
			if created.Name != name {
				return fmt.Errorf("create Access tag %q returned name %q", name, created.Name)
			}
			continue
		}
		if !flarecloudflare.IsConflict(createErr) {
			return fmt.Errorf("create Access tag %q: %w", name, createErr)
		}
		if err := confirmAccessTagCreateConflict(ctx, remote, name, createErr); err != nil {
			return err
		}
	}
	return nil
}

func confirmAccessTagCreateConflict(ctx context.Context, remote flarecloudflare.AccessTagAPI, name string, createErr error) error {
	confirmed, getErr := remote.GetAccessTag(ctx, name)
	if getErr != nil {
		return errors.Join(
			fmt.Errorf("create Access tag %q raced: %w", name, createErr),
			fmt.Errorf("confirm Access tag %q after conflict: %w", name, getErr),
		)
	}
	if confirmed.Name != name {
		return fmt.Errorf("confirm Access tag %q after conflict returned name %q", name, confirmed.Name)
	}
	return nil
}

func desiredAccessTags(names []string) ([]string, error) {
	names = slices.Clone(names)
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > flarecloudflare.AccessApplicationTagLimit {
		return nil, accessValidationError{reason: "Invalid", message: fmt.Sprintf("access application has %d tags; Cloudflare permits at most %d", len(names), flarecloudflare.AccessApplicationTagLimit)}
	}
	for _, name := range names {
		if name == "" {
			return nil, accessValidationError{reason: "Invalid", message: "access tag name is required"}
		}
		if len(name) > accessTagNameMaxLength {
			return nil, accessValidationError{reason: "Invalid", message: fmt.Sprintf("access tag name %q exceeds Cloudflare's %d-character limit", name, accessTagNameMaxLength)}
		}
		for index := range len(name) {
			value := name[index]
			if (value >= 'a' && value <= 'z') ||
				(value >= 'A' && value <= 'Z') ||
				(value >= '0' && value <= '9') ||
				value == '_' || value == '-' {
				continue
			}
			return nil, accessValidationError{reason: "Invalid", message: fmt.Sprintf("access tag name %q contains unsupported character %q", name, value)}
		}
	}
	return names, nil
}

func desiredStandaloneAccessTags(applicationType v1alpha1.AccessStandaloneApplicationType, names []string) ([]string, error) {
	switch applicationType {
	case v1alpha1.AccessStandaloneApplicationTypeSaaS,
		v1alpha1.AccessStandaloneApplicationTypeBookmark,
		v1alpha1.AccessStandaloneApplicationTypeMCPPortal:
		tags, err := desiredAccessTags(names)
		if err != nil {
			return nil, accessValidationError{reason: "Invalid", message: err.Error()}
		}
		return tags, nil
	default:
		if len(names) != 0 {
			return nil, accessValidationError{
				reason:  "UnsupportedField",
				message: fmt.Sprintf("standalone Access application type %q does not support tags", applicationType),
			}
		}
		return nil, nil
	}
}

func (r *AccessApplicationReconciler) resolveCustomPages(ctx context.Context, application *v1alpha1.AccessApplication, account *v1alpha1.CloudflareAccount, remote AccessApplicationCloudflareClient, checks *remoteReferenceChecks) ([]string, error) {
	authorization := authz.Request{}
	for _, reference := range application.Spec.Application.CustomPageRefs {
		if reference.ExternalID != "" {
			authorization.PlatformObject = true
			continue
		}
		if reference.ObjectRef != nil && reference.ObjectRef.Namespace != "" && reference.ObjectRef.Namespace != application.Namespace {
			authorization.AccessCustomPageRef = true
		}
	}
	if authorization.PlatformObject || authorization.AccessCustomPageRef {
		if err := authorizeCustomPageReferences(ctx, r.Client, application.Namespace, account, authorization); err != nil {
			return nil, err
		}
	}

	// Each reference resolves to a page ID locally; reading the pages, which
	// also yields their types for the one-page-per-type rule, is queued as a
	// remote reference check.
	type pageReference struct {
		id      string
		missing string
	}
	references := make([]pageReference, 0, len(application.Spec.Application.CustomPageRefs))
	var pageAudit faults.Audit
	for index, reference := range application.Spec.Application.CustomPageRefs {
		if reference.ExternalID != "" {
			references = append(references, pageReference{id: reference.ExternalID, missing: fmt.Sprintf("external Access custom page %q", reference.ExternalID)})
			continue
		}
		if reference.ObjectRef == nil {
			recordAuditDependencyError(&pageAudit, false, accessValidationError{reason: "Invalid", message: fmt.Sprintf("customPageRefs[%d] is empty", index)})
			continue
		}
		targetNamespace := reference.ObjectRef.Namespace
		if targetNamespace == "" {
			targetNamespace = application.Namespace
		}
		var object v1alpha1.AccessCustomPage
		key := types.NamespacedName{Namespace: targetNamespace, Name: reference.ObjectRef.Name}
		if err := r.Get(ctx, key, &object); err != nil {
			if apierrors.IsNotFound(err) {
				recordAuditDependencyError(&pageAudit, false, accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the AccessCustomPage %s was not found", key)})
				continue
			}
			recordAuditDependencyError(&pageAudit, false, fmt.Errorf("get AccessCustomPage %s: %w", key, err))
			continue
		}
		if !object.DeletionTimestamp.IsZero() {
			recordAuditDependencyError(&pageAudit, false, accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the AccessCustomPage %s is deleting", key)})
			continue
		}
		if object.Spec.AccountRef.Name != account.Name {
			recordAuditDependencyError(&pageAudit, false, faults.New(faults.ClassGrantDenied, authz.ReasonRefNotPermitted, fmt.Sprintf("the AccessCustomPage %s uses CloudflareAccount %q, want %q", key, object.Spec.AccountRef.Name, account.Name)))
			continue
		}
		if object.Status.CustomPageID == "" {
			recordAuditDependencyError(&pageAudit, false, unacceptedDependencyFault(fmt.Sprintf("the AccessCustomPage %s is not accepted", key), object.Status.Conditions, "TargetNotFound"))
			continue
		}
		statusErr := r.verifyAccessDependencyStatus(
			ctx, object.Namespace, account, authz.Request{PlatformObject: true},
			object.Generation, object.Status.AppliedGeneration, object.Status.AppliedAccountID, object.Status.Conditions, v1alpha1.AccessCustomPageConditionAccepted,
			accessValidationError{reason: "TargetNotFound", message: fmt.Sprintf("the AccessCustomPage %s is not accepted", key)},
			accessDependencyPendingError{message: fmt.Sprintf("the AccessCustomPage %s is recovering after account verification", key)},
			remote != nil,
		)
		recordAuditDependencyError(&pageAudit, false, statusErr)
		references = append(references, pageReference{id: object.Status.CustomPageID, missing: fmt.Sprintf("the AccessCustomPage %s remote page", key)})
	}
	if dominant, ok := pageAudit.Dominant(); ok {
		return nil, dominant
	}
	if len(references) == 0 {
		return []string{}, nil
	}
	if remote != nil {
		checks.add(func(ctx context.Context) error {
			pageTypes := make(map[v1alpha1.AccessCustomPageType]string, len(references))
			for _, reference := range references {
				page, err := remote.GetAccessCustomPage(ctx, reference.id)
				if err != nil {
					if isRemoteNotFound(err) {
						return newPollWaitFault(faults.ClassInvalid, "TargetNotFound", externalRefNotFoundRequeue, err, "%s could not be resolved: %v", reference.missing, err)
					}
					return fmt.Errorf("resolve %s: %w", reference.missing, err)
				}
				if err := confirmResolvedID("Access custom page", reference.id, page.ID); err != nil {
					return err
				}
				if existing, found := pageTypes[page.Type]; found {
					return accessValidationError{
						reason:  "Conflict",
						message: fmt.Sprintf("the Access custom pages %q and %q both have type %s", existing, page.ID, page.Type),
					}
				}
				pageTypes[page.Type] = page.ID
			}
			return nil
		})
	}
	ids := make([]string, 0, len(references))
	for _, reference := range references {
		ids = append(ids, reference.id)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func authorizeCustomPageReferences(ctx context.Context, kube client.Client, namespaceName string, account *v1alpha1.CloudflareAccount, request authz.Request) error {
	var namespace corev1.Namespace
	if err := kube.Get(ctx, types.NamespacedName{Name: namespaceName}, &namespace); err != nil {
		return classifyKubeLookupError(err, authz.ReasonRefNotPermitted, fmt.Sprintf("get AccessApplication namespace %q", namespaceName))
	}
	decision := authz.Evaluate(account, &namespace, request)
	if !decision.Allowed {
		return faults.WrapMessage(faults.ClassGrantDenied, decision.Reason, decision.Message, accessValidationError{reason: decision.Reason, message: decision.Message})
	}
	return nil
}

func hasAccessTag(tags []string, expected string) bool {
	return slices.Contains(tags, expected)
}

// hasAnyAccessTag reports whether tags carries at least one of the expected
// markers. During the HMAC transition an owned object may present either the
// legacy plaintext tag or the signed tag.
func hasAnyAccessTag(tags []string, expected []string) bool {
	for _, tag := range expected {
		if slices.Contains(tags, tag) {
			return true
		}
	}
	return false
}

// foreignAccessOwnerTags returns owner-prefixed tags that are not among mine:
// evidence that another Flareway cluster (or a forger) claims the object.
func foreignAccessOwnerTags(tags []string, mine []string) []string {
	var foreign []string
	for _, tag := range tags {
		if !strings.HasPrefix(tag, accessOwnerTagPrefix) || slices.Contains(mine, tag) {
			continue
		}
		foreign = append(foreign, tag)
	}
	return foreign
}

// accessBypassTag is the deterministic bypass marker derived from one owner
// tag and the child name. Writes emit exactly one marker, derived from the
// owner tag the reconcile writes (D13); reads accept every generation via
// accessBypassMarkers.
func accessBypassTag(ownerTag, childName string) string {
	return accessDigestTag(accessBypassTagPrefix, ownerTag+"\x00"+childName)
}

// accessBypassMarkers returns every bypass marker a child may legitimately
// carry for one owner tag: the plaintext digest first, then the HMAC marker
// when a signing key is present.
func accessBypassMarkers(key []byte, ownerTag, childName string) []string {
	legacy := accessBypassTag(ownerTag, childName)
	signed := flarecloudflare.SignAccessBypassTag(key, ownerTag, childName)
	if signed == legacy {
		return []string{legacy}
	}
	return []string{legacy, signed}
}

// accessBypassMarkersForOwners returns the union of bypass markers across all
// accepted owner tags.
func accessBypassMarkersForOwners(key []byte, ownerTags []string, childName string) []string {
	var markers []string
	for _, owner := range ownerTags {
		markers = append(markers, accessBypassMarkers(key, owner, childName)...)
	}
	return markers
}

func accessDigestTag(prefix, identity string) string {
	digest := sha256.Sum256([]byte(identity))
	hexDigest := fmt.Sprintf("%x", digest)
	return prefix + hexDigest[:accessTagNameMaxLength-len(prefix)]
}

func validInternalDigestTag(tag, prefix string) bool {
	if len(tag) != accessTagNameMaxLength || !strings.HasPrefix(tag, prefix) {
		return false
	}
	for index := len(prefix); index < len(tag); index++ {
		if !strings.ContainsRune("0123456789abcdef", rune(tag[index])) {
			return false
		}
	}
	return true
}

func (r *AccessApplicationReconciler) accessIdentity(ctx context.Context, application *v1alpha1.AccessApplication) (string, string, error) {
	clusterID, err := r.accessClusterID(ctx)
	if err != nil {
		return "", "", err
	}
	identity := flarecloudflare.OwnerTag(clusterID, application.Namespace, application.Name, application.UID)
	return accessDigestTag(accessOwnerTagPrefix, identity), clusterID, nil
}

func (r *AccessApplicationReconciler) accessClusterID(ctx context.Context) (string, error) {
	var namespace corev1.Namespace
	if err := r.Get(ctx, types.NamespacedName{Name: "kube-system"}, &namespace); err != nil {
		return "", fmt.Errorf("get kube-system namespace: %w", err)
	}
	return string(namespace.UID), nil
}

// accessOwnershipKey resolves the cluster HMAC key for remote ownership
// markers.
func (r *AccessApplicationReconciler) accessOwnershipKey(ctx context.Context) ([]byte, error) {
	if r.Client == nil {
		return nil, nil
	}
	provider := ownership.NewSecretKeyProvider(r.Client, r.operatorNamespace())
	return provider.GetOrCreateKey(ctx)
}

// accessSigningIdentity resolves the HMAC key and the signed owner tag for one
// AccessApplication, propagating ownership key or cluster ID resolution errors
// so transient K8s failures cannot silently degrade signed checks into legacy
// false ownership conflicts.
func (r *AccessApplicationReconciler) accessSigningIdentity(ctx context.Context, application *v1alpha1.AccessApplication) ([]byte, string, error) {
	if r.Client == nil {
		return nil, "", nil
	}
	key, err := r.accessOwnershipKey(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("ownership key unavailable: %w", err)
	}
	if len(key) == 0 {
		return nil, "", nil
	}
	clusterID, err := r.accessClusterID(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("cluster ID unavailable: %w", err)
	}
	return key, flarecloudflare.SignAccessOwnerTag(key, clusterID, application.Namespace, application.Name, application.UID), nil
}

// accessOwnerTags resolves the markers for one AccessApplication: the signing
// key, every owner tag a reader must accept (legacy plaintext first, then the
// HMAC tag when the cluster key is available), and the single owner tag this
// reconcile writes (D13). All ownership judgments share the accepted set so
// write, read, and status paths cannot diverge.
func (r *AccessApplicationReconciler) accessOwnerTags(ctx context.Context, application *v1alpha1.AccessApplication, ownerTag string) (key []byte, ownerTags []string, writeTag string, err error) {
	key, signedTag, err := r.accessSigningIdentity(ctx, application)
	if err != nil {
		return nil, nil, "", err
	}
	ownerTags = []string{ownerTag}
	writeTag = ownerTag
	if signedTag != "" && signedTag != ownerTag {
		ownerTags = append(ownerTags, signedTag)
		writeTag = signedTag
	}
	return key, ownerTags, writeTag, nil
}
