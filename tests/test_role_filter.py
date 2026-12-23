# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for per-user tool filtering by Okta admin role."""

from __future__ import annotations

import asyncio
import functools
import json
import time
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from okta_mcp_server.utils import caller as caller_mod
from okta_mcp_server.utils import role_filter, scope_guard
from okta_mcp_server.utils.role_filter import (
    ALL_SCOPES,
    ROLE_SCOPES,
    Caller,
    RoleFilter,
    RoleFilterMiddleware,
    decide,
)
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

JANE = "00u1abcdEFGHijklMN2o"
JOHN = "00u9zyxwVUTSrqpoNM8l"
ERAS = ["legacy", "2026-07-28"]
ALL_OKTA_SCOPES = " ".join(sorted(ALL_SCOPES))


def _role(role_type: str, status: str = "ACTIVE") -> dict[str, Any]:
    return {"id": f"ra-{role_type}", "type": role_type, "status": status, "assignmentType": "USER"}


class FakeOkta:
    """Stands in for ``fetch_role_assignments``: per-user roles, call counting, failures."""

    def __init__(self) -> None:
        self.roles: dict[str, list[dict[str, Any]]] = {}
        self.fail = False
        self.calls: list[str] = []
        self.delay = 0.0

    async def __call__(self, caller: Caller, org_url: str) -> list[dict[str, Any]]:
        self.calls.append(caller.user_id)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail:
            raise role_filter.RoleLookupError("HTTP 503")
        return self.roles.get(caller.user_id, [])


@pytest.fixture
def okta(monkeypatch) -> FakeOkta:
    fake = FakeOkta()
    monkeypatch.setattr(role_filter, "fetch_role_assignments", fake)
    return fake


@pytest.fixture
def as_user(monkeypatch):
    current: dict[str, Any] = {"token": None}
    monkeypatch.setattr(caller_mod, "_access_token", lambda: current["token"])

    def _set(uid: str | None, scopes: list[str] | None = None) -> None:
        if uid is None:
            current["token"] = None
            return
        current["token"] = SimpleNamespace(
            token=f"okta-token-{uid}",
            client_id="cid",
            subject=f"{uid}@example.com",
            claims={"sub": f"{uid}@example.com", "uid": uid},
            scopes=scopes if scopes is not None else sorted(ALL_SCOPES),
        )

    return _set


async def _server(raw_scopes: str = ALL_OKTA_SCOPES, *, read_only: bool = False, monkeypatch=None) -> FastMCP:
    """Every registry tool plus ``get_scope_status``, pruned by scope, then role-filtered."""
    mcp = FastMCP("test")
    for name in [*TOOL_SCOPE_REGISTRY, "get_scope_status"]:
        mcp.tool(name=name)(functools.partial(lambda n: n, name))
    if monkeypatch is not None:
        monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true" if read_only else "false")
    await scope_guard.prune_tools_by_scope(mcp, raw_scopes)
    mcp.add_middleware(RoleFilterMiddleware(RoleFilter(org_url="https://test.okta.com", ttl=60)))
    return mcp


async def _listed(mcp: FastMCP, mode: str = "legacy") -> set[str]:
    async with Client(mcp, mode=mode) as client:
        return {t.name for t in await client.list_tools()}


def _tools_for(scopes: frozenset[str]) -> set[str]:
    return {n for n, s in TOOL_SCOPE_REGISTRY.items() if scope_guard.scope_satisfied(s, set(scopes))}


# --- mapping ---------------------------------------------------------------


def test_every_mapped_scope_is_a_registry_scope():
    for role, scopes in ROLE_SCOPES.items():
        assert scopes <= ALL_SCOPES, (role, scopes - ALL_SCOPES)


def test_super_admin_covers_every_tool():
    assert _tools_for(ROLE_SCOPES["SUPER_ADMIN"]) == set(TOOL_SCOPE_REGISTRY)


def test_read_only_admin_gets_only_read_scopes():
    assert all(s.endswith(".read") for s in ROLE_SCOPES["READ_ONLY_ADMIN"])
    assert "okta.roles.read" not in ROLE_SCOPES["READ_ONLY_ADMIN"]


def test_decide_unions_active_roles_and_ignores_inactive():
    d = decide([_role("REPORT_ADMIN"), _role("HELP_DESK_ADMIN"), _role("SUPER_ADMIN", status="INACTIVE")])
    assert d.status == "filtered"
    assert d.roles == ("HELP_DESK_ADMIN", "REPORT_ADMIN")
    assert d.allowed_scopes == ROLE_SCOPES["REPORT_ADMIN"] | ROLE_SCOPES["HELP_DESK_ADMIN"]


def test_decide_does_not_narrow_custom_or_unknown_roles():
    for role in ("CUSTOM", "SOME_FUTURE_ADMIN"):
        d = decide([_role("REPORT_ADMIN"), _role(role)])
        assert d.status == "not_narrowed"
        assert d.allowed_scopes is None
        assert d.allows("delete_group")


def test_decide_no_roles_allows_nothing_but_status():
    d = decide([])
    assert d.status == "filtered"
    assert d.allowed_scopes == frozenset()
    assert d.allows("get_scope_status")
    assert not d.allows("list_users")


# --- tools/list per role, both protocol eras ---------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_read_only_admin_sees_only_read_tools(mode, okta, as_user, monkeypatch):
    okta.roles[JANE] = [_role("READ_ONLY_ADMIN")]
    as_user(JANE)
    mcp = await _server(monkeypatch=monkeypatch)

    listed = await _listed(mcp, mode)

    assert listed == _tools_for(ROLE_SCOPES["READ_ONLY_ADMIN"]) | {"get_scope_status"}
    assert all(TOOL_SCOPE_REGISTRY[n].endswith(".read") for n in listed - {"get_scope_status"})
    assert "list_admin_role_assignments" not in listed


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_help_desk_admin_sees_user_and_group_read_tools(mode, okta, as_user, monkeypatch):
    okta.roles[JANE] = [_role("HELP_DESK_ADMIN")]
    as_user(JANE)
    mcp = await _server(monkeypatch=monkeypatch)

    listed = await _listed(mcp, mode)

    assert {"list_users", "get_user", "list_user_factors", "list_groups"} <= listed
    assert not {"create_user", "deactivate_user", "list_applications", "get_logs"} & listed


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_super_admin_sees_everything_the_scopes_allow(mode, okta, as_user, monkeypatch):
    okta.roles[JANE] = [_role("SUPER_ADMIN")]
    as_user(JANE)
    # The scope guard already hid the groups tools; a role can't bring them back.
    mcp = await _server("okta.users.manage okta.logs.read okta.roles.read", monkeypatch=monkeypatch)

    listed = await _listed(mcp, mode)

    assert listed == _tools_for(frozenset({"okta.users.manage", "okta.logs.read", "okta.roles.read"})) | {
        "get_scope_status"
    }


@pytest.mark.asyncio
async def test_role_filter_stacks_on_read_only_mode(okta, as_user, monkeypatch):
    okta.roles[JANE] = [_role("USER_ADMIN")]
    as_user(JANE)
    mcp = await _server(read_only=True, monkeypatch=monkeypatch)

    listed = await _listed(mcp)

    user_admin_reads = {n for n in _tools_for(ROLE_SCOPES["USER_ADMIN"]) if TOOL_SCOPE_REGISTRY[n].endswith(".read")}
    assert listed == user_admin_reads | {"get_scope_status"}
    assert "create_user" not in listed


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_user_without_admin_roles_keeps_only_status_tool(mode, okta, as_user, monkeypatch):
    as_user(JANE)
    mcp = await _server(monkeypatch=monkeypatch)

    assert await _listed(mcp, mode) == {"get_scope_status"}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_each_user_gets_their_own_list(mode, okta, as_user, monkeypatch):
    okta.roles[JANE] = [_role("REPORT_ADMIN")]
    okta.roles[JOHN] = [_role("SUPER_ADMIN")]
    mcp = await _server(monkeypatch=monkeypatch)

    as_user(JANE)
    jane = await _listed(mcp, mode)
    as_user(JOHN)
    john = await _listed(mcp, mode)

    assert jane == {"get_logs", "get_login_failures", "get_scope_status"}
    assert john == set(TOOL_SCOPE_REGISTRY) | {"get_scope_status"}


# --- tools/call ---------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_call_to_hidden_tool_is_refused(mode, okta, as_user, monkeypatch):
    okta.roles[JANE] = [_role("READ_ONLY_ADMIN")]
    as_user(JANE)
    mcp = await _server(monkeypatch=monkeypatch)

    async with Client(mcp, mode=mode) as client:
        assert (await client.call_tool("list_users")).content[0].text == "list_users"
        with pytest.raises(ToolError, match="not available to you"):
            await client.call_tool("delete_group")
        assert (await client.call_tool("get_scope_status")).content[0].text == "get_scope_status"


# --- fallback and cache -------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_lookup_failure_falls_back_to_startup_set(mode, okta, as_user, monkeypatch):
    okta.fail = True
    as_user(JANE)
    mcp = await _server("okta.users.read okta.groups.manage okta.roles.read", monkeypatch=monkeypatch)

    listed = await _listed(mcp, mode)

    assert listed == _tools_for(frozenset({"okta.users.read", "okta.groups.manage", "okta.roles.read"})) | {
        "get_scope_status"
    }
    async with Client(mcp, mode=mode) as client:
        assert (await client.call_tool("delete_group")).content[0].text == "delete_group"


@pytest.mark.asyncio
async def test_token_without_roles_scope_falls_back_without_a_lookup(okta, as_user, monkeypatch):
    as_user(JANE, scopes=["okta.users.read"])
    mcp = await _server(monkeypatch=monkeypatch)

    assert await _listed(mcp) == set(TOOL_SCOPE_REGISTRY) | {"get_scope_status"}
    assert okta.calls == []


@pytest.mark.asyncio
async def test_no_authenticated_user_is_not_filtered(okta, as_user, monkeypatch):
    as_user(None)
    mcp = await _server(monkeypatch=monkeypatch)

    assert await _listed(mcp) == set(TOOL_SCOPE_REGISTRY) | {"get_scope_status"}
    assert okta.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_cache_avoids_repeated_role_lookups(mode, okta, as_user, monkeypatch):
    okta.roles[JANE] = [_role("REPORT_ADMIN")]
    as_user(JANE)
    mcp = await _server(monkeypatch=monkeypatch)

    async with Client(mcp, mode=mode) as client:
        for _ in range(3):
            await client.list_tools()
            await client.call_tool("get_logs")
    await _listed(mcp, mode)

    assert okta.calls == [JANE]


@pytest.mark.asyncio
async def test_cache_expires_and_concurrent_lookups_share_one_fetch(okta):
    okta.roles[JANE] = [_role("REPORT_ADMIN")]
    okta.delay = 0.05
    rf = RoleFilter(org_url="https://test.okta.com", ttl=60)
    jane = Caller(user_id=JANE, token="t")

    results = await asyncio.gather(*(rf.decision_for(jane) for _ in range(5)))
    assert {r.status for r in results} == {"filtered"}
    assert okta.calls == [JANE]

    rf.cache._entries[JANE].expires_at = time.monotonic() - 1
    await rf.decision_for(jane)
    assert okta.calls == [JANE, JANE]


@pytest.mark.asyncio
async def test_slow_lookup_times_out_and_falls_back(okta, monkeypatch):
    monkeypatch.setattr(role_filter, "LOOKUP_TIMEOUT", 0.05)
    okta.roles[JANE] = [_role("REPORT_ADMIN")]
    okta.delay = 5
    rf = RoleFilter(org_url="https://test.okta.com", ttl=60)

    started = time.monotonic()
    decision = await rf.decision_for(Caller(user_id=JANE, token="t"))

    assert time.monotonic() - started < 2
    assert decision.status == "fallback"
    assert decision.allowed_scopes is None


@pytest.mark.asyncio
async def test_cancelled_request_does_not_cancel_other_waiters(okta):
    okta.roles[JANE] = [_role("REPORT_ADMIN")]
    okta.delay = 0.1
    rf = RoleFilter(org_url="https://test.okta.com", ttl=60)
    jane = Caller(user_id=JANE, token="t")

    first = asyncio.ensure_future(rf.decision_for(jane))
    await asyncio.sleep(0.01)
    second = asyncio.ensure_future(rf.decision_for(jane))
    await asyncio.sleep(0.01)
    first.cancel()

    assert (await second).status == "filtered"
    assert okta.calls == [JANE]


@pytest.mark.asyncio
async def test_failures_are_cached_briefly(okta):
    okta.fail = True
    rf = RoleFilter(org_url="https://test.okta.com", ttl=600)
    jane = Caller(user_id=JANE, token="t")

    assert (await rf.decision_for(jane)).status == "fallback"
    assert (await rf.decision_for(jane)).status == "fallback"
    assert okta.calls == [JANE]
    assert rf.cache._entries[JANE].expires_at - time.monotonic() <= role_filter.MAX_FAILURE_CACHE_TTL


def test_cache_ttl_follows_token_cache_ttl(monkeypatch):
    monkeypatch.delenv(role_filter.ROLE_CACHE_TTL_ENV, raising=False)
    monkeypatch.delenv("OKTA_TOKEN_CACHE_TTL", raising=False)
    assert role_filter.role_cache_ttl() == 60
    monkeypatch.setenv("OKTA_TOKEN_CACHE_TTL", "120")
    assert role_filter.role_cache_ttl() == 120
    monkeypatch.setenv("OKTA_TOKEN_CACHE_TTL", "0")
    assert role_filter.role_cache_ttl() == 60
    monkeypatch.setenv(role_filter.ROLE_CACHE_TTL_ENV, "300")
    assert role_filter.role_cache_ttl() == 300


# --- the HTTP lookup ------------------------------------------------------------


class FakeExecutor:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.reply: tuple[Any, Any] = (json.dumps([_role("APP_ADMIN")]), None)
        self.raise_on_execute: Exception | None = None

    async def create_request(self, **kwargs: Any):
        self.requests.append(kwargs)
        return kwargs, None

    async def execute(self, request: Any):
        if self.raise_on_execute:
            raise self.raise_on_execute
        body, err = self.reply
        return None, body, err


@pytest.fixture
def okta_http(monkeypatch):
    executor = FakeExecutor()
    seen: list[tuple[Caller, str]] = []

    def factory(caller: Caller, org_url: str):
        seen.append((caller, org_url))
        return SimpleNamespace(get_request_executor=lambda: executor)

    monkeypatch.setattr(role_filter, "_okta_client", factory)
    return executor, seen


def _http_error(status: int):
    return SimpleNamespace(status=status)


@pytest.mark.asyncio
async def test_fetch_reads_the_callers_roles_with_their_token(okta_http):
    executor, seen = okta_http
    roles = await role_filter.fetch_role_assignments(Caller(JANE, "user-token"), "https://test.okta.com")

    assert roles == [_role("APP_ADMIN")]
    assert seen == [(Caller(JANE, "user-token"), "https://test.okta.com")]
    assert executor.requests[0]["method"] == "GET"
    assert executor.requests[0]["url"] == f"/api/v1/users/{JANE}/roles"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reply",
    [(None, _http_error(403)), (None, _http_error(500)), (json.dumps({"not": "a list"}), None), ("<html>", None)],
)
async def test_fetch_errors_raise_lookup_error(okta_http, reply):
    executor, _ = okta_http
    executor.reply = reply
    with pytest.raises(role_filter.RoleLookupError):
        await role_filter.fetch_role_assignments(Caller(JANE, "t"), "https://test.okta.com")


@pytest.mark.asyncio
async def test_fetch_network_error_raises_lookup_error(okta_http):
    executor, _ = okta_http
    executor.raise_on_execute = OSError("connection refused")
    with pytest.raises(role_filter.RoleLookupError):
        await role_filter.fetch_role_assignments(Caller(JANE, "t"), "https://test.okta.com")


@pytest.mark.asyncio
async def test_403_from_okta_falls_back(okta_http):
    executor, _ = okta_http
    executor.reply = (None, _http_error(403))
    decision = await RoleFilter(org_url="https://test.okta.com", ttl=60).decision_for(Caller(JANE, "t"))
    assert decision.status == "fallback"
    assert decision.allowed_scopes is None


def test_sdk_client_is_built_with_the_callers_token():
    client = role_filter._okta_client(Caller(JANE, "user-token"), "https://test.okta.com")
    assert client._config["client"]["token"] == "user-token"
    assert client._config["client"]["orgUrl"] == "https://test.okta.com"


# --- stdio ------------------------------------------------------------------------


def _manager(*, browserless: bool = False):
    return SimpleNamespace(keyring_service="svc", use_browserless_auth=browserless, _token_is_unexpired=lambda t: True)


def test_stdio_caller_uses_cached_device_flow_token(monkeypatch):
    token = jwt.encode({"uid": JANE, "scp": ["okta.roles.read"], "exp": time.time() + 600}, "k" * 32)
    monkeypatch.setattr("keyring.get_password", lambda svc, key: token)

    caller = role_filter.stdio_caller(_manager())

    assert caller == Caller(user_id=JANE, token=token, scopes=frozenset({"okta.roles.read"}))


def test_stdio_caller_skips_service_apps_and_missing_tokens(monkeypatch):
    monkeypatch.setattr("keyring.get_password", lambda svc, key: None)
    assert role_filter.stdio_caller(_manager()) is None
    assert role_filter.stdio_caller(_manager(browserless=True)) is None
    assert role_filter.stdio_caller(None) is None


@pytest.mark.asyncio
async def test_stdio_middleware_filters_with_the_keyring_token(okta, as_user, monkeypatch):
    from contextlib import asynccontextmanager

    okta.roles[JANE] = [_role("REPORT_ADMIN")]
    as_user(None)
    token = jwt.encode({"uid": JANE, "exp": time.time() + 600}, "k" * 32)
    monkeypatch.setattr("keyring.get_password", lambda svc, key: token)

    @asynccontextmanager
    async def lifespan(server):
        yield SimpleNamespace(okta_auth_manager=_manager())

    mcp = FastMCP("test", lifespan=lifespan)
    for name in ("get_logs", "list_users", "get_scope_status"):
        mcp.tool(name=name)(functools.partial(lambda n: n, name))
    mcp.add_middleware(RoleFilterMiddleware(RoleFilter(org_url="https://test.okta.com", ttl=60)))

    assert await _listed(mcp) == {"get_logs", "get_scope_status"}
    assert okta.calls == [JANE]


# --- install ------------------------------------------------------------------------


def test_install_needs_roles_scope_and_respects_the_switch(monkeypatch):
    mcp = FastMCP("test")
    monkeypatch.delenv(role_filter.ROLE_FILTERING_ENV, raising=False)
    assert role_filter.install_role_filter(mcp, {"okta.users.read"}) is None
    assert role_filter.install_role_filter(mcp, {"okta.roles.read"}) is not None
    assert role_filter.active_role_filter() is not None

    monkeypatch.setenv(role_filter.ROLE_FILTERING_ENV, "false")
    assert role_filter.install_role_filter(FastMCP("t2"), {"okta.roles.read"}) is None
    assert role_filter.active_role_filter() is None
