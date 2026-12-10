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

package cloudflare

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	cloudflaresdk "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/accounts"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/cloudflare/cloudflare-go/v7/packages/pagination"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"github.com/cloudflare/cloudflare-go/v7/zones"
)

// AccountAPI is the read-only account verification surface.
type AccountAPI interface {
	VerifyToken(ctx context.Context) (TokenVerification, error)
	ListZones(ctx context.Context) ([]Zone, error)
	GetOrganization(ctx context.Context) (Organization, error)
}

// TokenVerification is the non-secret result of Cloudflare API token verification.
type TokenVerification struct {
	ID     string
	Status string
}

// Active reports whether Cloudflare considers the token usable.
func (verification TokenVerification) Active() bool {
	return verification.Status == "active"
}

// Zone is the account and DNS-zone metadata needed by reconcilers.
type Zone struct {
	ID          string
	Name        string
	AccountID   string
	AccountName string
}

// Organization is the non-secret Zero Trust organization state returned by Cloudflare.
type Organization struct {
	Name                                   string
	AuthDomain                             string
	SessionDuration                        string
	WARPAuthSessionDuration                string
	AllowAuthenticateViaWARP               bool
	AutoRedirectToIdentity                 bool
	IsUIReadOnly                           bool
	UIReadOnlyToggleReason                 string
	DenyUnmatchedRequests                  bool
	DenyUnmatchedRequestsExemptedZoneNames []string
	WARPAuthNonBrowser401                  bool
	UserSeatExpirationInactiveTime         string
	CustomPages                            OrganizationCustomPages
	LoginDesign                            OrganizationLoginDesign
	MFAConfig                              OrganizationMFAConfig
	MFAPIVKeyRequirements                  OrganizationMFAPIVKeyRequirements
	MFARequiredForAllApps                  bool
}

// VerifyToken verifies the configured API token without returning its value.
func (client *Client) VerifyToken(ctx context.Context) (TokenVerification, error) {
	result, err := client.verifyTokenAt(ctx, client.tokenKind == accountToken)
	if err != nil && client.tokenKind == unprefixedToken && client.accountID != "" {
		if code, _ := StatusCode(err); code == http.StatusUnauthorized {
			// Legacy user and account tokens have the same format. The user
			// endpoint responds with 401 when given an account-owned token.
			result, err = client.verifyTokenAt(ctx, true)
		}
	}
	if err != nil {
		return TokenVerification{}, tokenVerificationError{cause: err}
	}
	return result, nil
}

type tokenKind uint8

const (
	unprefixedToken tokenKind = iota
	userToken
	accountToken
)

func tokenKindFor(token string) tokenKind {
	token = strings.TrimSpace(token)
	switch {
	case strings.HasPrefix(token, "cfat_"):
		return accountToken
	case strings.HasPrefix(token, "cfut_"):
		return userToken
	default:
		return unprefixedToken
	}
}

func (client *Client) verifyTokenAt(ctx context.Context, accountOwned bool) (TokenVerification, error) {
	// The SDK methods return only result; verify the success flag as well.
	var response struct {
		Success bool `json:"success"`
		Result  struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"result"`
	}
	dest := option.WithResponseBodyInto(&response)
	var err error
	if accountOwned {
		_, err = client.sdk.Accounts.Tokens.Verify(ctx, accounts.TokenVerifyParams{AccountID: cloudflaresdk.F(client.accountID)}, dest)
	} else {
		_, err = client.sdk.User.Tokens.Verify(ctx, dest)
	}
	if err != nil {
		return TokenVerification{}, err
	}
	if response.Success {
		switch response.Result.Status {
		case "active", "disabled", "expired":
			return TokenVerification{ID: response.Result.ID, Status: response.Result.Status}, nil
		}
	}
	return TokenVerification{Status: "unknown"}, nil
}

// Preserve error classification without printing the raw SDK response body.
type tokenVerificationError struct{ cause error }

func (err tokenVerificationError) Error() string {
	if code, ok := StatusCode(err.cause); ok {
		return fmt.Sprintf("verify Cloudflare API token: HTTP %d", code)
	}
	var (
		tlsErr      *tls.CertificateVerificationError
		authority   x509.UnknownAuthorityError
		hostname    x509.HostnameError
		certificate x509.CertificateInvalidError
	)
	if errors.As(err.cause, &tlsErr) || errors.As(err.cause, &authority) ||
		errors.As(err.cause, &hostname) || errors.As(err.cause, &certificate) {
		return "verify Cloudflare API token: TLS certificate verification failed"
	}
	var networkErr *net.OpError
	if errors.As(err.cause, &networkErr) {
		return fmt.Sprintf("verify Cloudflare API token: %v", networkErr)
	}
	if errors.Is(err.cause, context.Canceled) || errors.Is(err.cause, context.DeadlineExceeded) || errors.Is(err.cause, ErrRateLimitWait) {
		return fmt.Sprintf("verify Cloudflare API token: %v", err.cause)
	}
	// Other SDK errors can describe untrusted response headers or bodies.
	return "verify Cloudflare API token failed"
}

func (err tokenVerificationError) Unwrap() error { return err.cause }

// ListZones returns every zone belonging to the configured account.
func (client *Client) ListZones(ctx context.Context) ([]Zone, error) {
	return paginateV4Pages[zones.Zone, Zone](
		ctx,
		client.logger,
		"list Cloudflare zones",
		1,
		func(ctx context.Context, page int64) (*pagination.V4PagePaginationArray[zones.Zone], error) {
			return client.sdk.Zones.List(ctx, zones.ZoneListParams{
				Account: cloudflaresdk.F(zones.ZoneListParamsAccount{ID: cloudflaresdk.F(client.accountID)}),
				Page:    cloudflaresdk.F(float64(page)),
				PerPage: cloudflaresdk.F(float64(zoneListPerPage)),
			})
		},
		func(zone zones.Zone) string { return zone.ID + "\x00" + zone.Name },
		func(zone zones.Zone) (Zone, bool, error) {
			return Zone{
				ID:          zone.ID,
				Name:        zone.Name,
				AccountID:   zone.Account.ID,
				AccountName: zone.Account.Name,
			}, true, nil
		},
	)
}

// GetOrganization returns the Zero Trust organization for the configured account.
func (client *Client) GetOrganization(ctx context.Context) (Organization, error) {
	result, err := client.sdk.ZeroTrust.Organizations.List(ctx, zero_trust.OrganizationListParams{
		AccountID: cloudflaresdk.F(client.accountID),
	})
	if err != nil {
		return Organization{}, fmt.Errorf("get Cloudflare Zero Trust organization: %w", err)
	}
	return organizationListFromSDK(result), nil
}
