# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for OKTA_MCP_TOOLSETS and its interplay with read-only mode, scopes and role filtering."""

from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastmcp import Client, FastMCP

import okta_mcp_server.tools as tools_pkg
from okta_mcp_server.utils import caller as caller_mod
from okta_mcp_server.utils import role_filter, scope_guard, toolsets
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

JANE = "00u1abcdEFGHijklMN2o"

#: tool name → toolset, for a small fake server.
_FAKE_TOOLS = {
    "list_users": "users",
    "create_user": "users.users",
    "list_groups": "groups",
    "delete_group": "groups",
    "get_logs": "system_logs.system_logs",
    "list_brands": "customization.brands.brands",
    "list_admin_role_assignments": "roles.roles",
}


def _fake_server() -> FastMCP:
    mcp = FastMCP("test")
    for name, module in _FAKE_TOOLS.items():

        def fn(_n: str = name) -> str:
            return _n

        fn.__module__ = f"okta_mcp_server.tools.{module}"
        mcp.tool(name=name)(fn)

    def get_scope_status() -> str:
        return "status"

    get_scope_status.__module__ = "okta_mcp_server.server"
    mcp.tool(name="get_scope_status")(get_scope_status)
    return mcp


async def _names(mcp: FastMCP) -> set[str]:
    async with Client(mcp) as client:
        return {t.name for t in await client.list_tools()}


def test_toolsets_match_the_tools_package_layout():
    on_disk = {m.name for m in pkgutil.iter_modules([str(Path(tools_pkg.__file__).parent)]) if m.ispkg}
    assert on_disk == toolsets.TOOLSETS


@pytest.mark.asyncio
async def test_every_real_tool_belongs_to_a_toolset():
    from okta_mcp_server.server import mcp

    for mod in pkgutil.walk_packages(tools_pkg.__path__, prefix="okta_mcp_server.tools."):
        importlib.import_module(mod.name)
    by_tool = {t.name: toolsets.toolset_of(t) for t in await mcp.list_tools(run_middleware=False)}

    assert by_tool.pop("get_scope_status") is None
    assert set(by_tool.values()) <= toolsets.TOOLSETS
    assert by_tool["list_users"] == "users"
    assert by_tool["list_brand_themes"] == "customization"
    assert by_tool["get_login_failures"] == "system_logs"


def test_parse_toolsets():
    assert toolsets.configured_toolsets("") is None
    assert toolsets.configured_toolsets(" , ") is None
    assert toolsets.configured_toolsets("Users, system-logs ,groups") == {"users", "system_logs", "groups"}
    with pytest.raises(ValueError, match="usres"):
        toolsets.configured_toolsets("users,usres")


@pytest.mark.asyncio
async def test_unset_loads_everything():
    mcp = _fake_server()
    await toolsets.apply_toolsets(mcp, "")
    assert await _names(mcp) == {*_FAKE_TOOLS, "get_scope_status"}
    assert toolsets.get_toolset_disabled() == set()


@pytest.mark.asyncio
async def test_only_selected_toolsets_load():
    mcp = _fake_server()
    await toolsets.apply_toolsets(mcp, "users,system_logs")

    assert await _names(mcp) == {"list_users", "create_user", "get_logs", "get_scope_status"}
    assert toolsets.get_toolset_disabled() == {
        "list_groups",
        "delete_group",
        "list_brands",
        "list_admin_role_assignments",
    }


@pytest.mark.asyncio
async def test_toolsets_combine_with_read_only_and_are_not_reported_as_missing_scope(monkeypatch):
    monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true")
    mcp = _fake_server()
    await toolsets.apply_toolsets(mcp, "users,groups")
    await scope_guard.prune_tools_by_scope(mcp, "okta.users.manage okta.groups.manage")

    assert await _names(mcp) == {"list_users", "list_groups", "get_scope_status"}
    # Only the tools the toolsets kept are reported as disabled by scope/read-only.
    assert set(scope_guard.get_disabled_tools()) == {"create_user", "delete_group"}


@pytest.mark.asyncio
async def test_role_filter_narrows_the_toolset_result(monkeypatch):
    monkeypatch.setenv("OKTA_MCP_READ_ONLY", "false")

    async def fetch(caller, org_url):  # ruff: ignore[unused-async] - stands in for an async lookup
        return [{"type": "REPORT_ADMIN", "status": "ACTIVE"}]

    monkeypatch.setattr(role_filter, "fetch_role_assignments", fetch)
    token = SimpleNamespace(token="t", claims={"uid": JANE}, subject=JANE, client_id="c", scopes=None)
    monkeypatch.setattr(caller_mod, "_access_token", lambda: token)

    mcp = _fake_server()
    await toolsets.apply_toolsets(mcp, "users,system_logs")
    await scope_guard.prune_tools_by_scope(mcp, " ".join(sorted(set(TOOL_SCOPE_REGISTRY.values()))))
    mcp.add_middleware(role_filter.RoleFilterMiddleware(role_filter.RoleFilter(org_url="https://x", ttl=60)))

    assert await _names(mcp) == {"get_logs", "get_scope_status"}


@pytest.mark.asyncio
async def test_get_scope_status_reports_role_and_toolset_state(monkeypatch):
    from okta_mcp_server import server
    from okta_mcp_server.tools.system_logs import system_logs  # ruff: ignore[unused-import]
    from okta_mcp_server.tools.users import users  # ruff: ignore[unused-import]

    async def fetch(caller, org_url):  # ruff: ignore[unused-async] - stands in for an async lookup
        return [{"type": "REPORT_ADMIN", "status": "ACTIVE"}]

    monkeypatch.setattr(role_filter, "fetch_role_assignments", fetch)
    token = SimpleNamespace(token="t", claims={"uid": JANE}, subject=JANE, client_id="c", scopes=None)
    monkeypatch.setattr(caller_mod, "_access_token", lambda: token)
    monkeypatch.setattr(
        role_filter, "_ACTIVE", role_filter.RoleFilterMiddleware(role_filter.RoleFilter(org_url="https://x", ttl=60))
    )
    monkeypatch.setattr(toolsets, "_TOOLSET_DISABLED", {"list_brands"})

    status = await server.get_scope_status(MagicMock(request_context=None))

    assert status["disabled_by_toolset"] == ["list_brands"]
    rf = status["role_filter"]
    assert rf["enabled"] is True
    assert rf["status"] == "filtered"
    assert rf["roles"] == ["REPORT_ADMIN"]
    assert "list_users" in rf["hidden_tools"]
    assert "get_logs" not in rf["hidden_tools"]
    assert "get_scope_status" not in rf["hidden_tools"]


@pytest.mark.asyncio
async def test_get_scope_status_when_role_filter_is_off(monkeypatch):
    from okta_mcp_server import server

    monkeypatch.setattr(role_filter, "_ACTIVE", None)
    status = await server.get_scope_status(MagicMock(request_context=None))
    assert status["role_filter"] == {"enabled": False}


# --- granted scopes ----------------------------------------------------------------


@pytest.fixture
def configured_scopes(monkeypatch):
    monkeypatch.setattr(scope_guard, "_CONFIGURED_SCOPES", {"okta.users.read", "okta.groups.read"})
    monkeypatch.setattr(role_filter, "_ACTIVE", None)


@pytest.mark.asyncio
async def test_get_scope_status_reports_scopes_granted_to_the_http_token(monkeypatch, configured_scopes):
    from okta_mcp_server import server

    token = SimpleNamespace(token="t", claims={"uid": JANE}, scopes=["openid", "okta.users.read"])
    monkeypatch.setattr(caller_mod, "_access_token", lambda: token)

    status = await server.get_scope_status(MagicMock(request_context=None))

    assert status["configured_scopes"] == ["okta.groups.read", "okta.users.read"]
    assert status["granted_scopes"] == ["okta.users.read", "openid"]
    assert status["configured_not_granted"] == ["okta.groups.read"]


@pytest.mark.asyncio
async def test_get_scope_status_reads_scp_when_the_http_token_lists_no_scopes(monkeypatch, configured_scopes):
    import jwt

    from okta_mcp_server import server

    raw = jwt.encode({"scp": ["okta.users.read", "okta.groups.read"]}, "k" * 32)
    monkeypatch.setattr(caller_mod, "_access_token", lambda: SimpleNamespace(token=raw, claims={}, scopes=[]))

    status = await server.get_scope_status(MagicMock(request_context=None))

    assert status["granted_scopes"] == ["okta.groups.read", "okta.users.read"]
    assert status["configured_not_granted"] == []


@pytest.mark.asyncio
async def test_get_scope_status_reports_scopes_granted_to_the_stdio_token(monkeypatch, configured_scopes):
    import jwt

    from okta_mcp_server import server

    raw = jwt.encode({"scp": ["openid", "okta.groups.read"]}, "k" * 32)
    monkeypatch.setattr(caller_mod, "_access_token", lambda: None)
    monkeypatch.setattr("keyring.get_password", lambda svc, key: raw if (svc, key) == ("svc", "api_token") else None)
    # Private Key JWT tokens carry no user, but they still list their scopes.
    manager = SimpleNamespace(keyring_service="svc", use_browserless_auth=True)
    ctx = MagicMock()
    ctx.request_context.lifespan_context = SimpleNamespace(okta_auth_manager=manager)

    status = await server.get_scope_status(ctx)

    assert status["granted_scopes"] == ["okta.groups.read", "openid"]
    assert status["configured_not_granted"] == ["okta.users.read"]


@pytest.mark.asyncio
async def test_get_scope_status_granted_scopes_are_null_when_unknown(monkeypatch, configured_scopes):
    from okta_mcp_server import server

    monkeypatch.setattr(caller_mod, "_access_token", lambda: None)
    monkeypatch.setattr("keyring.get_password", lambda svc, key: "opaque-token")
    manager = SimpleNamespace(keyring_service="svc", use_browserless_auth=False)
    ctx = MagicMock()
    ctx.request_context.lifespan_context = SimpleNamespace(okta_auth_manager=manager)

    status = await server.get_scope_status(ctx)

    assert status["granted_scopes"] is None
    assert status["configured_not_granted"] is None
