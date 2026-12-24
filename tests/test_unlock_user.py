# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for unlock_user: the call, its errors, and where it is visible.

The confirmation behaviour (refused without elicitation, nothing on decline,
both protocol eras) is covered with the other gated tools in
tests/elicitation/test_destructive_tools_confirmation.py.
"""

from __future__ import annotations

import importlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from okta_mcp_server.tools.users.users import unlock_user
from okta_mcp_server.utils import role_filter, scope_guard
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

USER_ID = "00uABCDEfghIJKLmnop1"
_CLIENT = "okta_mcp_server.tools.users.users.get_okta_client"


def _resp(status: int) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    return resp


@pytest.mark.asyncio
@patch(_CLIENT)
async def test_unlock_user_calls_okta_after_confirmation(mock_get_client, ctx_elicit_accept_true):
    client = AsyncMock()
    client.unlock_user.return_value = (None, _resp(200), None)
    mock_get_client.return_value = client

    result = await unlock_user(USER_ID, ctx=ctx_elicit_accept_true)

    client.unlock_user.assert_awaited_once_with(USER_ID)
    assert result == [f"User {USER_ID} unlocked successfully."]


@pytest.mark.asyncio
@patch(_CLIENT)
async def test_unlock_user_reports_okta_error_from_the_sdk_two_tuple(mock_get_client, ctx_elicit_accept_true):
    """On an error response the SDK returns (response, error), not a 3-tuple."""
    client = AsyncMock()
    client.unlock_user.return_value = (_resp(403), "E0000032: Unlock is not allowed for this user")
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="E0000032"):
        await unlock_user(USER_ID, ctx=ctx_elicit_accept_true)


@pytest.mark.asyncio
@patch(_CLIENT)
async def test_unlock_user_empty_body_error_is_not_success(mock_get_client, ctx_elicit_accept_true):
    """The SDK returns (None, response, None) for an empty 401/403 body."""
    client = AsyncMock()
    client.unlock_user.return_value = (None, _resp(401), None)
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="HTTP 401"):
        await unlock_user(USER_ID, ctx=ctx_elicit_accept_true)


@pytest.mark.asyncio
@patch(_CLIENT)
async def test_unlock_user_rejects_bad_id_without_asking_or_calling_okta(mock_get_client, ctx_elicit_accept_true):
    result = await unlock_user("00u1/../roles", ctx=ctx_elicit_accept_true)

    assert str(result[0]).startswith("Error:")
    ctx_elicit_accept_true.elicit.assert_not_awaited()
    mock_get_client.assert_not_called()


def test_unlock_user_needs_users_manage_and_is_not_additive():
    assert TOOL_SCOPE_REGISTRY["unlock_user"] == "okta.users.manage"
    assert "unlock_user" not in scope_guard.ADDITIVE_MANAGE_TOOLS
    hints = scope_guard.tool_annotations("unlock_user", "okta.users.manage")
    assert hints.read_only_hint is False
    assert hints.destructive_hint is True


@pytest.mark.asyncio
async def test_unlock_user_is_hidden_in_read_only_mode(monkeypatch):
    from okta_mcp_server.server import mcp

    importlib.import_module("okta_mcp_server.tools.users.users")
    assert "unlock_user" in {t.name for t in await mcp.list_tools()}

    monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true")
    fake = FastMCP("test")
    for name in ("unlock_user", "list_users"):
        fake.tool(name=name)(lambda: None)
    await scope_guard.prune_tools_by_scope(fake, "okta.users.manage")

    assert {t.name for t in await fake.list_tools()} == {"list_users"}
    assert scope_guard.get_disabled_tools() == {"unlock_user": "okta.users.manage"}


@pytest.mark.parametrize(
    ("role", "visible"),
    [
        ("SUPER_ADMIN", True),
        ("ORG_ADMIN", True),
        ("USER_ADMIN", True),
        ("READ_ONLY_ADMIN", False),
        # Okta lets Help Desk admins unlock users, but the role has no okta.users.manage.
        ("HELP_DESK_ADMIN", False),
    ],
)
def test_role_filter_visibility(role, visible):
    assert role_filter.decide([{"type": role, "status": "ACTIVE"}]).allows("unlock_user") is visible
