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
	"slices"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isac322/flareway/api/v1alpha1"
)

func accessRuleDependencyKey(kind, defaultNamespace string, ref v1alpha1.AccessObjectReference) (string, bool) {
	if ref.Name == "" || ref.ExternalID != "" {
		return "", false
	}
	ns := ref.Namespace
	if ns == "" {
		ns = defaultNamespace
	}
	if ns == "" {
		return "", false
	}
	return kind + "/" + types.NamespacedName{Namespace: ns, Name: ref.Name}.String(), true
}

func accessDependencyObjectKey(object client.Object) (string, bool) {
	if object == nil {
		return "", false
	}
	key := client.ObjectKeyFromObject(object).String()
	switch object.(type) {
	case *v1alpha1.AccessGroup:
		return "AccessGroup/" + key, true
	case *v1alpha1.IdentityProvider:
		return "IdentityProvider/" + key, true
	case *v1alpha1.DevicePostureRule:
		return "DevicePostureRule/" + key, true
	case *v1alpha1.ServiceToken:
		return "ServiceToken/" + key, true
	case *v1alpha1.ZeroTrustList:
		return "ZeroTrustList/" + key, true
	case *v1alpha1.AccessCustomPage:
		return "AccessCustomPage/" + key, true
	case *v1alpha1.AccessPolicy:
		return "AccessPolicy/" + key, true
	default:
		return "", false
	}
}

func appendAccessRuleDependencyKeys(keys []string, defaultNamespace string, ruleSets ...[]v1alpha1.AccessRule) []string {
	for _, rules := range ruleSets {
		for _, rule := range rules {
			switch {
			case rule.Group != nil:
				if key, ok := accessRuleDependencyKey("AccessGroup", defaultNamespace, rule.Group.GroupRef); ok {
					keys = append(keys, key)
				}
			case rule.EmailList != nil && rule.EmailList.ListRef != nil:
				if key, ok := accessRuleDependencyKey("ZeroTrustList", defaultNamespace, *rule.EmailList.ListRef); ok {
					keys = append(keys, key)
				}
			case rule.IPList != nil && rule.IPList.ListRef != nil:
				if key, ok := accessRuleDependencyKey("ZeroTrustList", defaultNamespace, *rule.IPList.ListRef); ok {
					keys = append(keys, key)
				}
			case rule.AzureAD != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.AzureAD.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.GitHubOrganization != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.GitHubOrganization.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.GSuite != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.GSuite.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.Okta != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.Okta.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.SAML != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.SAML.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.OIDC != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.OIDC.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.LoginMethod != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.LoginMethod.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.AuthContext != nil:
				if key, ok := accessRuleDependencyKey("IdentityProvider", defaultNamespace, rule.AuthContext.IdentityProviderRef); ok {
					keys = append(keys, key)
				}
			case rule.ServiceToken != nil:
				if key, ok := accessRuleDependencyKey("ServiceToken", defaultNamespace, rule.ServiceToken.TokenRef); ok {
					keys = append(keys, key)
				}
			case rule.DevicePosture != nil:
				if key, ok := accessRuleDependencyKey("DevicePostureRule", defaultNamespace, rule.DevicePosture.RuleRef); ok {
					keys = append(keys, key)
				}
			}
		}
	}
	return compactSortedKeys(keys)
}

func accessRuleDependencyKeys(defaultNamespace string, ruleSets ...[]v1alpha1.AccessRule) []string {
	return appendAccessRuleDependencyKeys(nil, defaultNamespace, ruleSets...)
}

func accessStandaloneDependencyKeys(app *v1alpha1.AccessStandaloneApplication) []string {
	if app == nil {
		return nil
	}
	ns := app.Namespace
	var keys []string
	addIDP := func(ref v1alpha1.AccessIdentityProviderReference) {
		if ref.Name != "" && ref.ExternalID == "" {
			keys = append(keys, "IdentityProvider/"+types.NamespacedName{Namespace: ns, Name: ref.Name}.String())
		}
	}
	for _, idp := range app.Spec.Application.AllowedIDPRefs {
		addIDP(idp)
	}
	for _, page := range app.Spec.Application.CustomPageRefs {
		if page.ObjectRef != nil && page.ObjectRef.Name != "" && page.ExternalID == "" {
			targetNS := page.ObjectRef.Namespace
			if targetNS == "" {
				targetNS = ns
			}
			keys = append(keys, "AccessCustomPage/"+types.NamespacedName{Namespace: targetNS, Name: page.ObjectRef.Name}.String())
		}
	}
	if scim := app.Spec.Application.SCIMConfig; scim != nil {
		addIDP(scim.IDPRef)
		if scim.Authentication != nil {
			for _, method := range standaloneSCIMMethods(scim.Authentication) {
				if method.AccessServiceToken != nil && method.AccessServiceToken.ServiceTokenRef.Name != "" {
					targetNS := method.AccessServiceToken.ServiceTokenRef.Namespace
					if targetNS == "" {
						targetNS = ns
					}
					keys = append(keys, "ServiceToken/"+types.NamespacedName{Namespace: targetNS, Name: method.AccessServiceToken.ServiceTokenRef.Name}.String())
				}
			}
		}
	}
	if saas := app.Spec.SaaS; saas != nil {
		if saas.OIDC != nil {
			for _, claim := range saas.OIDC.CustomClaims {
				for _, mapping := range claim.Source.NameByIDP {
					addIDP(mapping.IDPRef)
				}
			}
		}
		if saas.SAML != nil {
			for _, attr := range saas.SAML.CustomAttributes {
				for _, mapping := range attr.Source.NameByIDP {
					addIDP(mapping.IDPRef)
				}
			}
		}
	}
	if app.Spec.Infrastructure != nil {
		for _, pol := range app.Spec.Infrastructure.Policies {
			keys = appendAccessRuleDependencyKeys(keys, ns, pol.Include, pol.Require, pol.Exclude)
		}
	}
	return compactSortedKeys(keys)
}

func accessStandaloneSCIMSecretKeys(app *v1alpha1.AccessStandaloneApplication) []string {
	if app == nil || app.Spec.Application.SCIMConfig == nil || app.Spec.Application.SCIMConfig.Authentication == nil {
		return nil
	}
	ns := app.Namespace
	var keys []string
	for _, method := range standaloneSCIMMethods(app.Spec.Application.SCIMConfig.Authentication) {
		switch {
		case method.HTTPBasic != nil && method.HTTPBasic.PasswordSecretRef.Name != "":
			keys = append(keys, types.NamespacedName{Namespace: ns, Name: method.HTTPBasic.PasswordSecretRef.Name}.String())
		case method.OAuthBearerToken != nil && method.OAuthBearerToken.TokenSecretRef.Name != "":
			keys = append(keys, types.NamespacedName{Namespace: ns, Name: method.OAuthBearerToken.TokenSecretRef.Name}.String())
		case method.OAuth2 != nil && method.OAuth2.ClientSecretRef.Name != "":
			keys = append(keys, types.NamespacedName{Namespace: ns, Name: method.OAuth2.ClientSecretRef.Name}.String())
		}
	}
	return compactSortedKeys(keys)
}

func accessStandaloneNamespaceKeys(app *v1alpha1.AccessStandaloneApplication) []string {
	if app == nil || app.Namespace == "" {
		return nil
	}
	keys := []string{app.Namespace}
	for _, ref := range app.Spec.Policies {
		if ref.PolicyRef != nil && ref.PolicyRef.Namespace != "" {
			keys = append(keys, ref.PolicyRef.Namespace)
		}
	}
	for _, page := range app.Spec.Application.CustomPageRefs {
		if page.ObjectRef != nil && page.ObjectRef.Namespace != "" {
			keys = append(keys, page.ObjectRef.Namespace)
		}
	}
	if scim := app.Spec.Application.SCIMConfig; scim != nil && scim.Authentication != nil {
		for _, method := range standaloneSCIMMethods(scim.Authentication) {
			if method.AccessServiceToken != nil && method.AccessServiceToken.ServiceTokenRef.Namespace != "" {
				keys = append(keys, method.AccessServiceToken.ServiceTokenRef.Namespace)
			}
		}
	}
	return compactSortedKeys(keys)
}

func compactSortedKeys(keys []string) []string {
	if len(keys) <= 1 {
		return keys
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}
