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
	"encoding/json"
	"fmt"

	"github.com/cloudflare/cloudflare-go/v7/packages/pagination"
	"github.com/go-logr/logr"
)

const maxPaginationPages int64 = 1000

func resultInfoTotalPages(info *pagination.V4PagePaginationArrayResultInfo) int64 {
	if info == nil {
		return 0
	}
	raw := info.JSON.RawJSON()
	if raw == "" {
		return 0
	}
	var parsed struct {
		TotalPages int64 `json:"total_pages"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return 0
	}
	return parsed.TotalPages
}

func samePageIdentities[T any](prev []string, items []T, identity func(T) string) bool {
	if identity == nil || len(prev) != len(items) {
		return false
	}
	for i := range items {
		if prev[i] != identity(items[i]) {
			return false
		}
	}
	return true
}

func recordPageIdentities[T any](dst []string, items []T, identity func(T) string) []string {
	if identity == nil {
		return nil
	}
	dst = dst[:0]
	for i := range items {
		dst = append(dst, identity(items[i]))
	}
	return dst
}

// paginateV4Pages fetches every page of a Cloudflare V4 page-numbered endpoint
// while preserving caller context cancellation, respecting result_info.total_pages
// and server-capped per_page limits, guarding against non-advancing pages, and
// failing closed if any item cannot be decoded.
func paginateV4Pages[T, R any](
	ctx context.Context,
	opName string,
	startPage int64,
	fetch func(ctx context.Context, page int64) (*pagination.V4PagePaginationArray[T], error),
	identity func(T) string,
	decode func(T) (R, bool, error),
) ([]R, error) {
	return paginateV4PagesWithMode(ctx, opName, startPage, fetch, identity, decode, true, logr.Discard())
}

// paginateV4PagesWithMode fetches every page of a Cloudflare V4 page-numbered
// endpoint. When strict is true, the first item decode failure aborts and
// returns an error; when strict is false, undecodable items are logged and
// skipped while retaining raw page identities for stall detection.
func paginateV4PagesWithMode[T, R any](
	ctx context.Context,
	opName string,
	startPage int64,
	fetch func(ctx context.Context, page int64) (*pagination.V4PagePaginationArray[T], error),
	identity func(T) string,
	decode func(T) (R, bool, error),
	strict bool,
	logger logr.Logger,
) ([]R, error) {
	if startPage <= 0 {
		startPage = 1
	}
	out := make([]R, 0)
	var prevIDs []string
	for offset := int64(0); offset < maxPaginationPages; offset++ {
		pageNum := startPage + offset
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", opName, err)
		}
		page, err := fetch(ctx, pageNum)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", opName, err)
		}
		if page == nil || len(page.Result) == 0 {
			return out, nil
		}
		if offset > 0 && page.ResultInfo.Page > 0 && page.ResultInfo.Page < pageNum {
			return nil, fmt.Errorf("%s: pagination did not advance at page %d (reported page %d)", opName, pageNum, page.ResultInfo.Page)
		}
		if offset > 0 && samePageIdentities(prevIDs, page.Result, identity) {
			return nil, fmt.Errorf("%s: pagination did not advance at page %d", opName, pageNum)
		}
		for i := range page.Result {
			item := page.Result[i]
			decoded, keep, decodeErr := decode(item)
			if decodeErr != nil {
				if strict {
					return nil, fmt.Errorf("%s: %w", opName, decodeErr)
				}
				itemID := ""
				if identity != nil {
					itemID = identity(item)
				}
				logger.Info("skipping undecodable Cloudflare list item", "operation", opName, "item", itemID, "error", decodeErr.Error())
				continue
			}
			if keep {
				out = append(out, decoded)
			}
		}
		// If Cloudflare (or a lightweight fake) omits result_info completely on a
		// non-paginated response, stop cleanly after page 1 rather than probing
		// page 2 and falsely triggering the non-advancing loop guard.
		if page.ResultInfo.JSON.RawJSON() == "" {
			return out, nil
		}
		totalPages := resultInfoTotalPages(&page.ResultInfo)
		if totalPages > 0 && pageNum >= totalPages {
			return out, nil
		}
		if totalPages <= 0 && page.ResultInfo.PerPage > 0 && int64(len(page.Result)) < page.ResultInfo.PerPage {
			return out, nil
		}
		prevIDs = recordPageIdentities(prevIDs, page.Result, identity)
	}
	return nil, fmt.Errorf("%s: exceeded pagination limit of %d pages", opName, maxPaginationPages)
}
