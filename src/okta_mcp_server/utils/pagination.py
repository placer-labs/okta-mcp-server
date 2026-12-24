# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Pagination utilities for the MCP tools.

Cursor extraction delegates to the SDK's ``okta.pagination.PaginationHelper``.
``paginate_all_results`` walks the pages itself so it can report whether the
result was cut short (see its docstring).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from loguru import logger
from okta.pagination import PaginationHelper

# ---------------------------------------------------------------------------
# Cursor / has-more helpers — thin adapters over PaginationHelper.
# ---------------------------------------------------------------------------


def _headers_of(response: Any) -> dict[str, Any]:
    if not response or not hasattr(response, "headers") or not response.headers:
        return {}
    return response.headers


def extract_after_cursor(response: Any) -> str | None:
    """Extract the 'after' pagination cursor from an Okta SDK ApiResponse."""
    return PaginationHelper.extract_next_cursor(_headers_of(response))


def has_next_page(response: Any) -> bool:
    """Return True if the ApiResponse indicates another page is available."""
    return PaginationHelper.has_next_page(_headers_of(response))


# ---------------------------------------------------------------------------
# Auto-pagination.
# ---------------------------------------------------------------------------


async def paginate_all_results(
    api_fn: Callable[..., Awaitable[tuple[Any, Any, Any]]],
    base_params: dict[str, Any],
    initial_items: list[Any],
    initial_response: Any,
    max_pages: int = 50,
) -> tuple[list[Any], dict[str, Any]]:
    """Auto-paginate through all pages, returning (all_items, pagination_info).

    The first page (``initial_items``) is already fetched by the caller; this
    follows its ``after`` cursor until there is no next page, a page comes
    back empty, or ``max_pages`` pages (including the first) have been read.

    ``pagination_info`` has ``pages_fetched``, ``total_items``,
    ``stopped_early`` and ``stop_reason``. ``stopped_early`` is True when more
    results may exist than were returned: the page limit was reached while
    Okta still reported a next page, a page failed, or the cursor stopped
    advancing. Items gathered before that point are still returned.

    The walk is done here rather than with ``okta.pagination.paginate_all``
    because that helper ends silently on the page limit and on errors, so the
    caller can't tell a complete result from a truncated one.
    """
    all_items: list[Any] = list(initial_items) if initial_items else []
    pages_fetched = 1
    stop_reason: str | None = None
    # Later pages default to 200 items, as the SDK helper did.
    params = {"limit": 200, **base_params}

    after = extract_after_cursor(initial_response)
    while after:
        if pages_fetched >= max_pages:
            stop_reason = f"Reached maximum page limit ({max_pages})"
            break
        try:
            data, response, err = await api_fn(**{**params, "after": after})
        except Exception as e:
            logger.error(f"Unexpected error during pagination: {e}")
            stop_reason = f"Unexpected error on page {pages_fetched + 1}: {e}"
            break
        if err:
            logger.error(f"Okta API error during pagination: {err}")
            stop_reason = f"API error on page {pages_fetched + 1}: {err}"
            break
        pages_fetched += 1
        if not data:
            # An empty page ends the walk; the System Log API keeps returning
            # a next link (for polling) after the last event.
            break
        all_items.extend(data)
        next_after = extract_after_cursor(response)
        if next_after == after:
            stop_reason = "Pagination cursor did not advance"
            break
        after = next_after

    if stop_reason:
        logger.warning(f"Pagination stopped early after {pages_fetched} pages: {stop_reason}")
    return all_items, {
        "pages_fetched": pages_fetched,
        "total_items": len(all_items),
        "stopped_early": stop_reason is not None,
        "stop_reason": stop_reason,
    }


# ---------------------------------------------------------------------------
# MCP-specific shapes — kept here, no SDK equivalent.
# ---------------------------------------------------------------------------


def create_paginated_response(
    items: list[Any], response: Any, fetch_all_used: bool = False, pagination_info: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Create a standardized paginated response dict for MCP tool returns."""
    result: dict[str, Any] = {
        "items": items,
        "total_fetched": len(items),
        "has_more": False,
        "next_cursor": None,
        "fetch_all_used": fetch_all_used,
    }

    if not fetch_all_used and response:
        cursor = extract_after_cursor(response)
        result["has_more"] = cursor is not None
        result["next_cursor"] = cursor

    if pagination_info:
        result["pagination_info"] = pagination_info

    return result


def build_query_params(
    search: str = "",
    filter: str | None = None,
    q: str | None = None,
    after: str | None = None,
    limit: int | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Build a query-parameter dict for Okta v3 SDK keyword-argument calls."""
    query_params: dict[str, Any] = {}

    if search:
        query_params["search"] = search
    if filter:
        query_params["filter"] = filter
    if q:
        query_params["q"] = q
    if after:
        query_params["after"] = after
    if limit:
        query_params["limit"] = limit

    query_params.update({key: value for key, value in kwargs.items() if value is not None and value != ""})

    return query_params
