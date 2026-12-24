# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.

"""Regression tests for the pagination adapter that wraps okta.pagination."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from okta_mcp_server.utils.pagination import (
    create_paginated_response,
    extract_after_cursor,
    has_next_page,
    paginate_all_results,
)


def _resp_with_link(link_value: str | None) -> MagicMock:
    r = MagicMock()
    r.headers = {"Link": link_value} if link_value else {}
    return r


def test_extract_after_cursor_returns_cursor_when_link_has_next():
    r = _resp_with_link('<https://x.okta.com/api/v1/users?after=abc123>; rel="next"')
    assert extract_after_cursor(r) == "abc123"


def test_extract_after_cursor_returns_none_when_no_next_rel():
    r = _resp_with_link('<https://x.okta.com/api/v1/users?after=abc>; rel="self"')
    assert extract_after_cursor(r) is None


def test_extract_after_cursor_handles_missing_response():
    assert extract_after_cursor(None) is None
    assert extract_after_cursor(MagicMock(headers=None)) is None


def test_has_next_page_true_when_cursor_present():
    r = _resp_with_link('<https://x.okta.com/api/v1/users?after=zz>; rel="next"')
    assert has_next_page(r) is True


def test_has_next_page_false_when_no_cursor():
    assert has_next_page(_resp_with_link(None)) is False


def test_create_paginated_response_attaches_cursor_when_more():
    r = _resp_with_link('<https://x.okta.com/api/v1/users?after=cur1>; rel="next"')
    out = create_paginated_response([{"id": "1"}], r)
    assert out["has_more"] is True
    assert out["next_cursor"] == "cur1"
    assert out["fetch_all_used"] is False
    assert out["total_fetched"] == 1


def test_create_paginated_response_omits_cursor_when_fetch_all():
    r = _resp_with_link('<https://x.okta.com/api/v1/users?after=cur1>; rel="next"')
    out = create_paginated_response([{"id": "1"}], r, fetch_all_used=True)
    assert out["fetch_all_used"] is True
    assert out["has_more"] is False
    assert out["next_cursor"] is None


# --- paginate_all_results ------------------------------------------------------


def _link(cursor: str | None) -> MagicMock:
    return _resp_with_link(f'<https://x.okta.com/api/v1/users?after={cursor}>; rel="next"' if cursor else None)


class _FakeApi:
    """Serves ``total_pages`` pages of one item each; page N links to page N+1.

    The caller already holds page 1, so calls start at page 2. ``fail_on``
    makes that page return an error, and ``raise_on`` makes it raise.
    """

    def __init__(self, total_pages: int, *, fail_on: int | None = None, raise_on: int | None = None):
        self.total_pages = total_pages
        self.fail_on = fail_on
        self.raise_on = raise_on
        self.calls: list[dict] = []

    async def __call__(self, **kwargs):
        self.calls.append(kwargs)
        page = int(kwargs["after"])
        if page == self.raise_on:
            raise RuntimeError("connection reset")
        if page == self.fail_on:
            return None, None, "HTTP 500"
        nxt = str(page + 1) if page < self.total_pages else None
        return [f"item-{page}"], _link(nxt), None

    @property
    def first_page(self):
        return ["item-1"], _link("2" if self.total_pages > 1 else None)


async def _walk(api: _FakeApi, params: dict | None = None, **kwargs):
    items, response = api.first_page
    return await paginate_all_results(api, params or {}, items, response, **kwargs)


@pytest.mark.asyncio
async def test_more_pages_than_the_limit_is_reported_as_stopped_early():
    api = _FakeApi(60)
    items, info = await _walk(api)
    assert len(items) == 50
    assert len(api.calls) == 49
    assert info == {
        "pages_fetched": 50,
        "total_items": 50,
        "stopped_early": True,
        "stop_reason": "Reached maximum page limit (50)",
    }


@pytest.mark.asyncio
async def test_exactly_the_limit_with_no_next_page_is_complete():
    items, info = await _walk(_FakeApi(50))
    assert len(items) == 50
    assert info["pages_fetched"] == 50
    assert info["stopped_early"] is False
    assert info["stop_reason"] is None


@pytest.mark.asyncio
async def test_error_page_keeps_earlier_items_and_is_reported():
    items, info = await _walk(_FakeApi(10, fail_on=4))
    assert items == ["item-1", "item-2", "item-3"]
    assert info["stopped_early"] is True
    assert info["stop_reason"] == "API error on page 4: HTTP 500"
    assert info["pages_fetched"] == 3


@pytest.mark.asyncio
async def test_exception_is_reported_as_stopped_early():
    items, info = await _walk(_FakeApi(10, raise_on=3))
    assert items == ["item-1", "item-2"]
    assert info["stopped_early"] is True
    assert "connection reset" in info["stop_reason"]


@pytest.mark.asyncio
async def test_empty_page_ends_the_walk_without_flagging():
    async def api(**kwargs):  # ruff: ignore[unused-async] - stands in for an async SDK call
        return [], _link("polling-cursor"), None

    items, info = await paginate_all_results(api, {}, ["a"], _link("2"))
    assert items == ["a"]
    assert info["stopped_early"] is False


@pytest.mark.asyncio
async def test_cursor_that_does_not_advance_stops():
    async def api(**kwargs):  # ruff: ignore[unused-async] - stands in for an async SDK call
        return ["again"], _link("2"), None

    items, info = await paginate_all_results(api, {}, ["a"], _link("2"))
    assert items == ["a", "again"]
    assert info["stop_reason"] == "Pagination cursor did not advance"


@pytest.mark.asyncio
async def test_caller_params_are_kept_and_their_after_cursor_replaced():
    api = _FakeApi(3)
    items, info = await _walk(api, {"search": 'status eq "ACTIVE"', "after": "1", "limit": 50})
    assert items == ["item-1", "item-2", "item-3"]
    assert info["stopped_early"] is False
    assert api.calls == [
        {"search": 'status eq "ACTIVE"', "after": "2", "limit": 50},
        {"search": 'status eq "ACTIVE"', "after": "3", "limit": 50},
    ]


@pytest.mark.asyncio
async def test_later_pages_default_to_200_items():
    api = _FakeApi(2)
    await _walk(api)
    assert api.calls == [{"after": "2", "limit": 200}]
