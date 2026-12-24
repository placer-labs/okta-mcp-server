# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for the app access and user device read tools.

list_application_users, list_application_group_assignments, get_app_user
and list_user_devices: success, Okta error, empty body, pagination, ID
validation, and their visibility under read-only mode and the role filter.
"""

from __future__ import annotations

import importlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from okta.models import ApplicationGroupAssignment, AppUser, UserDevice

from okta_mcp_server.tools.applications.applications import (
    get_app_user,
    list_application_group_assignments,
    list_application_users,
)
from okta_mcp_server.tools.users.users import list_user_devices
from okta_mcp_server.utils import role_filter, scope_guard
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

APP_ID = "0oaABCDEfghIJKLmnop1"
USER_ID = "00uABCDEfghIJKLmnop1"
GROUP_ID = "00gABCDEfghIJKLmnop1"
_CTX = MagicMock(request_context=None)
_APPS = "okta_mcp_server.tools.applications.applications.get_okta_client"
_USERS = "okta_mcp_server.tools.users.users.get_okta_client"

NEW_TOOLS = {
    "list_application_users": "okta.apps.read",
    "list_application_group_assignments": "okta.apps.read",
    "get_app_user": "okta.apps.read",
    "list_user_devices": "okta.users.read",
}


def _response(after: str | None = None) -> MagicMock:
    resp = MagicMock()
    resp.headers = {"link": f'<https://x.okta.com/api/v1/x?after={after}>; rel="next"'} if after else {}
    return resp


def _app_user(user_id: str = USER_ID, **extra) -> AppUser:
    return AppUser.from_dict(
        {
            "id": user_id,
            "scope": "GROUP",
            "status": "PROVISIONED",
            "syncState": "SYNCHRONIZED",
            "externalId": "ext-1",
            "created": "2026-01-01T00:00:00.000Z",
            "lastUpdated": "2026-02-01T00:00:00.000Z",
            "credentials": {"userName": f"{user_id}@example.com", "password": {"value": "hunter2"}},
            "profile": {
                "role": "Admin",
                "apiKey": "sekret",
                "apiToken": "tok1",
                "accessToken": "tok2",
                "sharedKey": "k",
            },
            "_links": {"app": {"href": "https://x.okta.com/api/v1/apps/x"}},
            **extra,
        }
    )


def _group_assignment(group_id: str = GROUP_ID) -> ApplicationGroupAssignment:
    return ApplicationGroupAssignment.from_dict(
        {
            "id": group_id,
            "priority": 0,
            "lastUpdated": "2026-02-01T00:00:00.000Z",
            "profile": {"role": "Viewer", "clientSecret": "nope", "refreshToken": "tok3"},
            "_embedded": {"group": {"id": group_id, "profile": {"name": "Engineering", "description": "Eng"}}},
        }
    )


def _user_device() -> UserDevice:
    return UserDevice.from_dict(
        {
            "created": "2026-03-01T00:00:00.000Z",
            "deviceUserId": "dvu1",
            "device": {
                "id": "guo1",
                "status": "ACTIVE",
                "created": "2026-01-01T00:00:00.000Z",
                "lastUpdated": "2026-03-01T00:00:00.000Z",
                "profile": {
                    "displayName": "Jane's MacBook",
                    "platform": "MACOS",
                    "manufacturer": "APPLE",
                    "model": "MacBookPro18,1",
                    "osVersion": "15.1.0",
                    "registered": True,
                    "secureHardwarePresent": True,
                    "diskEncryptionType": "ALL_INTERNAL_VOLUMES",
                    "serialNumber": "C02ABC123",
                    "udid": "UDID-1",
                },
            },
        }
    )


# ── list_application_users ────────────────────────────────────────────────


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_application_users_summarizes_and_reports_next_page(mock_get_client):
    client = AsyncMock()
    client.list_application_users.return_value = ([_app_user()], _response("c2"), None)
    mock_get_client.return_value = client

    result = await list_application_users(APP_ID, ctx=_CTX, q="jane", after="c1", limit=50)

    client.list_application_users.assert_awaited_once_with(APP_ID, q="jane", after="c1", limit=50)
    item = result["items"][0]
    assert item["id"] == USER_ID
    assert item["scope"] == "GROUP"
    assert item["userName"] == f"{USER_ID}@example.com"
    assert "profile" not in item
    assert "credentials" not in item
    assert "_links" not in item
    assert "hunter2" not in repr(result)
    assert result["has_more"] is True
    assert result["next_cursor"] == "c2"


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_application_users_clamps_limit(mock_get_client):
    client = AsyncMock()
    client.list_application_users.return_value = ([], _response(), None)
    mock_get_client.return_value = client

    await list_application_users(APP_ID, ctx=_CTX, limit=1000)

    client.list_application_users.assert_awaited_once_with(APP_ID, limit=500)


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_application_users_okta_error_raises(mock_get_client):
    client = AsyncMock()
    client.list_application_users.return_value = (None, _response(), "E0000007: Not found")
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="E0000007"):
        await list_application_users(APP_ID, ctx=_CTX)


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_application_users_none_body_is_empty_list(mock_get_client):
    client = AsyncMock()
    client.list_application_users.return_value = (None, _response(), None)
    mock_get_client.return_value = client

    result = await list_application_users(APP_ID, ctx=_CTX)

    assert result["items"] == []
    assert result["total_fetched"] == 0


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_application_users_fetch_all_walks_every_page(mock_get_client):
    """fetch_all goes through paginate_all_results and the SDK's cursor walk, keeping app_id on every page."""
    pages = {
        None: ([_app_user("00uPAGE1aaaaaaaaaaaa")], _response("c2")),
        "c2": ([_app_user("00uPAGE2aaaaaaaaaaaa")], _response("c3")),
        "c3": ([_app_user("00uPAGE3aaaaaaaaaaaa")], _response()),
    }
    calls: list[dict] = []

    async def fake_list(app_id=None, **kwargs):  # ruff: ignore[unused-async]
        calls.append({"app_id": app_id, **kwargs})
        items, resp = pages[kwargs.get("after")]
        return items, resp, None

    client = MagicMock()
    client.list_application_users = fake_list
    mock_get_client.return_value = client

    result = await list_application_users(APP_ID, ctx=_CTX, fetch_all=True)

    assert [i["id"] for i in result["items"]] == [
        "00uPAGE1aaaaaaaaaaaa",
        "00uPAGE2aaaaaaaaaaaa",
        "00uPAGE3aaaaaaaaaaaa",
    ]
    assert result["fetch_all_used"] is True
    assert result["pagination_info"]["total_items"] == 3
    assert all(c["app_id"] == APP_ID for c in calls)
    assert calls[0]["limit"] == 500


@pytest.mark.asyncio
async def test_list_application_users_rejects_bad_app_id():
    result = await list_application_users("../users/00u1", ctx=_CTX)
    assert "error" in result


# ── list_application_group_assignments ────────────────────────────────────


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_group_assignments_embeds_group_name_and_scrubs_profile(mock_get_client):
    client = AsyncMock()
    client.list_application_group_assignments.return_value = ([_group_assignment()], _response(), None)
    mock_get_client.return_value = client

    result = await list_application_group_assignments(APP_ID, ctx=_CTX, q="Eng")

    client.list_application_group_assignments.assert_awaited_once_with(APP_ID, q="Eng", expand="group")
    item = result["items"][0]
    assert item == {
        "id": GROUP_ID,
        "priority": 0,
        "lastUpdated": "2026-02-01T00:00:00.000Z",
        "groupName": "Engineering",
        "profile": {"role": "Viewer"},
    }
    assert result["has_more"] is False


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_group_assignments_okta_error_raises(mock_get_client):
    client = AsyncMock()
    client.list_application_group_assignments.return_value = (None, _response(), "E0000006: Forbidden")
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="E0000006"):
        await list_application_group_assignments(APP_ID, ctx=_CTX)


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_group_assignments_none_body_is_empty_list(mock_get_client):
    client = AsyncMock()
    client.list_application_group_assignments.return_value = (None, _response(), None)
    mock_get_client.return_value = client

    result = await list_application_group_assignments(APP_ID, ctx=_CTX)

    assert result["items"] == []


@pytest.mark.asyncio
@patch(_APPS)
async def test_list_group_assignments_fetch_all_keeps_expand_on_every_page(mock_get_client):
    pages = {
        None: ([_group_assignment("00gPAGE1aaaaaaaaaaaa")], _response("c2")),
        "c2": ([_group_assignment("00gPAGE2aaaaaaaaaaaa")], _response()),
    }
    calls: list[dict] = []

    async def fake_list(app_id=None, **kwargs):  # ruff: ignore[unused-async]
        calls.append({"app_id": app_id, **kwargs})
        items, resp = pages[kwargs.get("after")]
        return items, resp, None

    client = MagicMock()
    client.list_application_group_assignments = fake_list
    mock_get_client.return_value = client

    result = await list_application_group_assignments(APP_ID, ctx=_CTX, fetch_all=True)

    assert [i["id"] for i in result["items"]] == ["00gPAGE1aaaaaaaaaaaa", "00gPAGE2aaaaaaaaaaaa"]
    assert len(calls) == 2
    assert all(c["app_id"] == APP_ID and c["expand"] == "group" for c in calls)


# ── get_app_user ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
@patch(_APPS)
async def test_get_app_user_returns_profile_without_secrets(mock_get_client):
    client = AsyncMock()
    client.get_application_user.return_value = (_app_user(), _response(), None)
    mock_get_client.return_value = client

    result = await get_app_user(APP_ID, USER_ID, ctx=_CTX)

    client.get_application_user.assert_awaited_once_with(APP_ID, USER_ID)
    assert result["id"] == USER_ID
    assert result["userName"] == f"{USER_ID}@example.com"
    assert result["profile"] == {"role": "Admin"}
    assert "hunter2" not in repr(result)
    assert "sekret" not in repr(result)


@pytest.mark.asyncio
@patch(_APPS)
async def test_get_app_user_okta_error_raises(mock_get_client):
    client = AsyncMock()
    client.get_application_user.return_value = (None, _response(), "E0000007: Not found")
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="E0000007"):
        await get_app_user(APP_ID, USER_ID, ctx=_CTX)


@pytest.mark.asyncio
@patch(_APPS)
async def test_get_app_user_none_body_raises(mock_get_client):
    client = AsyncMock()
    client.get_application_user.return_value = (None, _response(), None)
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="list_application_users"):
        await get_app_user(APP_ID, USER_ID, ctx=_CTX)


@pytest.mark.asyncio
@pytest.mark.parametrize(("app_id", "user_id"), [("../apps", USER_ID), (APP_ID, "00u1/../roles")])
async def test_get_app_user_rejects_bad_ids(app_id, user_id):
    result = await get_app_user(app_id, user_id, ctx=_CTX)
    assert "error" in result


# ── list_user_devices ─────────────────────────────────────────────────────


@pytest.mark.asyncio
@patch(_USERS)
async def test_list_user_devices_summarizes_posture_without_hardware_ids(mock_get_client):
    client = AsyncMock()
    client.list_user_devices.return_value = ([_user_device()], _response(), None)
    mock_get_client.return_value = client

    result = await list_user_devices(USER_ID, ctx=_CTX)

    client.list_user_devices.assert_awaited_once_with(USER_ID)
    assert result["total_fetched"] == 1
    device = result["items"][0]
    assert device["id"] == "guo1"
    assert device["status"] == "ACTIVE"
    assert device["platform"] == "MACOS"
    assert device["osVersion"] == "15.1.0"
    assert device["registered"] is True
    assert device["enrolledAt"] is not None
    assert "C02ABC123" not in repr(result)
    assert "UDID-1" not in repr(result)


@pytest.mark.asyncio
@patch(_USERS)
async def test_list_user_devices_okta_error_raises(mock_get_client):
    client = AsyncMock()
    client.list_user_devices.return_value = (None, _response(), "E0000007: Not found")
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="E0000007"):
        await list_user_devices(USER_ID, ctx=_CTX)


@pytest.mark.asyncio
@patch(_USERS)
async def test_list_user_devices_none_body_is_empty_list(mock_get_client):
    client = AsyncMock()
    client.list_user_devices.return_value = (None, _response(), None)
    mock_get_client.return_value = client

    assert await list_user_devices(USER_ID, ctx=_CTX) == {"items": [], "total_fetched": 0}


@pytest.mark.asyncio
async def test_list_user_devices_rejects_bad_user_id():
    result = await list_user_devices("00u1/../roles", ctx=_CTX)
    assert result
    assert str(result[0]).startswith("Error:")


# ── Visibility ────────────────────────────────────────────────────────────


def test_new_tools_map_to_read_scopes():
    for name, scope in NEW_TOOLS.items():
        assert TOOL_SCOPE_REGISTRY[name] == scope


@pytest.mark.asyncio
async def test_new_tools_stay_visible_in_read_only_mode(monkeypatch):
    """The real server registers each tool, and OKTA_MCP_READ_ONLY keeps them all while hiding writes."""
    from okta_mcp_server.server import mcp

    importlib.import_module("okta_mcp_server.tools.applications.applications")
    importlib.import_module("okta_mcp_server.tools.users.users")
    registered = {t.name for t in await mcp.list_tools()}
    assert set(NEW_TOOLS) <= registered

    monkeypatch.setenv("OKTA_MCP_READ_ONLY", "true")
    fake = FastMCP("test")
    for name in [*NEW_TOOLS, "create_user", "delete_application"]:
        fake.tool(name=name)(lambda: None)
    await scope_guard.prune_tools_by_scope(fake, "okta.apps.manage okta.users.manage")

    assert {t.name for t in await fake.list_tools()} == set(NEW_TOOLS)
    for name, scope in NEW_TOOLS.items():
        hints = scope_guard.tool_annotations(name, scope)
        assert hints.read_only_hint is True
        assert hints.destructive_hint is False


@pytest.mark.parametrize(
    ("role", "visible"),
    [
        ("READ_ONLY_ADMIN", set(NEW_TOOLS)),
        ("APP_ADMIN", set(NEW_TOOLS)),
        ("HELP_DESK_ADMIN", {"list_user_devices"}),
        ("REPORT_ADMIN", set()),
    ],
)
def test_role_filter_shows_new_tools_to_the_right_roles(role, visible):
    decision = role_filter.decide([{"type": role, "status": "ACTIVE"}])
    assert {name for name in NEW_TOOLS if decision.allows(name)} == visible


# ── Review follow-ups ─────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", ["list_application_users", "list_application_group_assignments"])
@patch(_APPS)
async def test_fetch_all_from_a_cursor_walks_the_remaining_pages(mock_get_client, tool_name):
    """A starting ``after`` must not be passed twice to the paginator (it raised TypeError and stopped)."""
    make = _app_user if tool_name == "list_application_users" else _group_assignment
    pages: dict[str | None, tuple] = {
        "c1": ([make("00xPAGE1aaaaaaaaaaaa")], _response("c2")),
        "c2": ([make("00xPAGE2aaaaaaaaaaaa")], _response()),
    }

    async def fake_list(app_id=None, **kwargs):  # ruff: ignore[unused-async]
        items, resp = pages[kwargs.get("after")]
        return items, resp, None

    client = MagicMock()
    setattr(client, tool_name, fake_list)
    mock_get_client.return_value = client
    tool = list_application_users if tool_name == "list_application_users" else list_application_group_assignments

    result = await tool(APP_ID, ctx=_CTX, fetch_all=True, after="c1")

    assert [i["id"] for i in result["items"]] == ["00xPAGE1aaaaaaaaaaaa", "00xPAGE2aaaaaaaaaaaa"]
    assert result["pagination_info"]["stopped_early"] is False


@pytest.mark.asyncio
@patch(_APPS)
async def test_get_app_user_resolves_a_login_to_the_user_id(mock_get_client):
    client = AsyncMock()
    client.get_user.return_value = (MagicMock(id=USER_ID), _response(), None)
    client.get_application_user.return_value = (_app_user(), _response(), None)
    mock_get_client.return_value = client

    await get_app_user(APP_ID, "jane.doe@example.com", ctx=_CTX)

    client.get_user.assert_awaited_once_with("jane.doe@example.com")
    client.get_application_user.assert_awaited_once_with(APP_ID, USER_ID)


@pytest.mark.asyncio
@patch(_APPS)
async def test_get_app_user_does_not_look_up_an_id(mock_get_client):
    client = AsyncMock()
    client.get_application_user.return_value = (_app_user(), _response(), None)
    mock_get_client.return_value = client

    await get_app_user(APP_ID, USER_ID, ctx=_CTX)

    client.get_user.assert_not_called()


@pytest.mark.asyncio
@patch(_APPS)
async def test_get_app_user_unknown_login_says_no_such_user(mock_get_client):
    client = AsyncMock()
    client.get_user.return_value = (None, _response(), "E0000007: Not found: Resource not found: nobody")
    mock_get_client.return_value = client

    with pytest.raises(ToolError, match="looking up user"):
        await get_app_user(APP_ID, "nobody@example.com", ctx=_CTX)
    client.get_application_user.assert_not_called()


@pytest.mark.asyncio
@patch(_USERS)
async def test_list_user_devices_resolves_a_login_to_the_user_id(mock_get_client):
    client = AsyncMock()
    client.get_user.return_value = (MagicMock(id=USER_ID), _response(), None)
    client.list_user_devices.return_value = ([], _response(), None)
    mock_get_client.return_value = client

    await list_user_devices("jane.doe@example.com", ctx=_CTX)

    client.list_user_devices.assert_awaited_once_with(USER_ID)


def test_authenticator_scrub_keeps_token_lifetime():
    """The wider profile filter must not change authenticator settings."""
    from okta_mcp_server.utils.summarize import summarize_authenticator

    out = summarize_authenticator({"id": "aut1", "settings": {"tokenLifetimeInMinutes": 5, "secretKey": "x"}})
    assert out["settings"] == {"tokenLifetimeInMinutes": 5}
