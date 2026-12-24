# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Every destructive tool asks the human first and never acts without a confirmation.

The unit tests drive each tool with a fake ``Context``. The end-to-end tests at the
bottom go through FastMCP's in-memory client, so the real ``ctx.elicit`` round trip
and FastMCP's own result types are exercised.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import mcp.types as mcp_types
import pytest
from fastmcp import Client, FastMCP
from fastmcp.client.elicitation import ElicitResult
from fastmcp.exceptions import ToolError
from loguru import logger

from okta_mcp_server.tools.applications import applications
from okta_mcp_server.tools.customization.brands import brands
from okta_mcp_server.tools.customization.custom_domains import custom_domains
from okta_mcp_server.tools.customization.custom_pages import custom_pages
from okta_mcp_server.tools.customization.custom_templates import custom_templates
from okta_mcp_server.tools.customization.email_domains import email_domains
from okta_mcp_server.tools.customization.themes import themes
from okta_mcp_server.tools.device_assurance import device_assurance
from okta_mcp_server.tools.groups import groups
from okta_mcp_server.tools.policies import policies
from okta_mcp_server.tools.users import users
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

ID = "00x1234567890ABCDEF"
BRAND = {"brand_id": ID}
THEME = {"brand_id": ID, "theme_id": ID}

# (module, tool, kwargs, Okta client method that must only run after confirmation)
GATED = [
    (groups, "delete_group", {"group_id": ID}, "delete_group"),
    (applications, "delete_application", {"app_id": ID}, "delete_application"),
    (applications, "deactivate_application", {"app_id": ID}, "deactivate_application"),
    (
        device_assurance,
        "delete_device_assurance_policy",
        {"device_assurance_id": ID},
        "delete_device_assurance_policy",
    ),
    (policies, "delete_policy", {"policy_id": ID}, "delete_policy"),
    (policies, "deactivate_policy", {"policy_id": ID}, "deactivate_policy"),
    (policies, "delete_policy_rule", {"policy_id": ID, "rule_id": ID}, "delete_policy_rule"),
    (policies, "deactivate_policy_rule", {"policy_id": ID, "rule_id": ID}, "deactivate_policy_rule"),
    (users, "deactivate_user", {"user_id": ID}, "deactivate_user"),
    (users, "delete_deactivated_user", {"user_id": ID}, "delete_user"),
    (users, "unlock_user", {"user_id": ID}, "unlock_user"),
    (brands, "delete_brand", BRAND, "delete_brand"),
    (custom_domains, "delete_custom_domain", {"domain_id": ID}, "delete_custom_domain"),
    (email_domains, "delete_email_domain", {"email_domain_id": ID}, "delete_email_domain"),
    (
        custom_templates,
        "delete_email_customization",
        {"brand_id": ID, "template_name": "UserActivation", "customization_id": ID},
        "delete_email_customization",
    ),
    (
        custom_templates,
        "delete_all_email_customizations",
        {"brand_id": ID, "template_name": "UserActivation"},
        "delete_all_customizations",
    ),
    (custom_pages, "delete_customized_error_page", BRAND, "delete_customized_error_page"),
    (custom_pages, "delete_preview_error_page", BRAND, "delete_preview_error_page"),
    (custom_pages, "delete_customized_sign_in_page", BRAND, "delete_customized_sign_in_page"),
    (custom_pages, "delete_preview_sign_in_page", BRAND, "delete_preview_sign_in_page"),
    (themes, "delete_brand_theme_logo", THEME, "delete_brand_theme_logo"),
    (themes, "delete_brand_theme_favicon", THEME, "delete_brand_theme_favicon"),
    (themes, "delete_brand_theme_background_image", THEME, "delete_brand_theme_background_image"),
]
IDS = [g[1] for g in GATED]


async def _call(module, tool, kwargs, ctx, okta_method):
    """Run ``tool`` with a mocked Okta client; return (payload text, Okta method mock)."""
    client = AsyncMock()
    getattr(client, okta_method).return_value = (None, None, None)
    with patch.object(module, "get_okta_client", AsyncMock(return_value=client)):
        try:
            result = await getattr(module, tool)(ctx=ctx, **kwargs)
        except ToolError as exc:  # tools wrapped in json_response raise error payloads
            result = {"tool_error": str(exc)}
    return json.dumps(result, default=str), getattr(client, okta_method)


@pytest.mark.asyncio
@pytest.mark.parametrize(("module", "tool", "kwargs", "okta_method"), GATED, ids=IDS)
@pytest.mark.parametrize(
    "fixture",
    [
        "ctx_no_elicitation",
        "ctx_elicit_exception",
        "ctx_elicit_mcp_error_method_not_found",
        "ctx_elicit_mcp_error_other",
    ],
)
async def test_refused_without_a_way_to_ask(module, tool, kwargs, okta_method, fixture, request):
    payload, okta_call = await _call(module, tool, kwargs, request.getfixturevalue(fixture), okta_method)

    okta_call.assert_not_awaited()
    assert f"'{tool}' was not performed" in payload


@pytest.mark.asyncio
@pytest.mark.parametrize(("module", "tool", "kwargs", "okta_method"), GATED, ids=IDS)
@pytest.mark.parametrize("fixture", ["ctx_elicit_accept_false", "ctx_elicit_decline", "ctx_elicit_cancel"])
async def test_nothing_happens_when_the_human_says_no(module, tool, kwargs, okta_method, fixture, request):
    payload, okta_call = await _call(module, tool, kwargs, request.getfixturevalue(fixture), okta_method)

    okta_call.assert_not_awaited()
    assert "cancelled" in payload.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize(("module", "tool", "kwargs", "okta_method"), GATED, ids=IDS)
async def test_runs_once_the_human_confirms(module, tool, kwargs, okta_method, ctx_elicit_accept_true):
    _, okta_call = await _call(module, tool, kwargs, ctx_elicit_accept_true, okta_method)

    okta_call.assert_awaited_once()


def test_no_model_callable_confirmation_tools():
    assert not [name for name in TOOL_SCOPE_REGISTRY if name.startswith("confirm_")]
    for module in (groups, applications, device_assurance):
        assert not [name for name in vars(module) if name.startswith("confirm_delete")]


# ---------------------------------------------------------------------------
# End to end through FastMCP's in-memory client, on both protocol eras:
# "legacy" pins the initialize handshake (server-initiated elicitation/create),
# "2026-07-28" uses the multi-round-trip InputRequiredResult flow.
# ---------------------------------------------------------------------------

ERAS = ["legacy", "2026-07-28"]


def _server() -> FastMCP:
    mcp = FastMCP("confirmation-e2e")
    mcp.tool()(groups.delete_group)
    mcp.tool()(brands.delete_brand)
    mcp.tool()(users.unlock_user)
    return mcp


async def _accept(message, response_type, params, context):  # ruff: ignore[unused-async] - FastMCP awaits the handler
    return {"confirm": True}


async def _decline(message, response_type, params, context):  # ruff: ignore[unused-async] - FastMCP awaits the handler
    return ElicitResult(action="decline")


async def _call_e2e(tool, args, module, okta_method, *, mode, handler):
    client = AsyncMock()
    getattr(client, okta_method).return_value = (None, None, None)
    records: list = []
    sink = logger.add(lambda m: records.append(m.record["extra"]), level="INFO")
    try:
        with patch.object(module, "get_okta_client", AsyncMock(return_value=client)):
            async with Client(_server(), mode=mode, elicitation_handler=handler) as mcp_client:
                result = await mcp_client.call_tool(tool, args, raise_on_error=False)
                protocol = mcp_client.protocol_version
    finally:
        logger.remove(sink)
    decisions = [r["decision"] for r in records if r.get("audit") == "confirmation"]
    text = " ".join(c.text for c in result.content if isinstance(c, mcp_types.TextContent))
    return getattr(client, okta_method), decisions, text, protocol


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
@pytest.mark.parametrize(
    ("tool", "args", "module", "okta_method"),
    [
        ("delete_group", {"group_id": ID}, groups, "delete_group"),
        ("delete_brand", {"brand_id": ID}, brands, "delete_brand"),
        ("unlock_user", {"user_id": ID}, users, "unlock_user"),
    ],
)
async def test_e2e_accepting_client_runs_the_delete(tool, args, module, okta_method, mode):
    okta_call, decisions, text, protocol = await _call_e2e(tool, args, module, okta_method, mode=mode, handler=_accept)

    assert (protocol == "2026-07-28") is (mode == "2026-07-28")
    okta_call.assert_awaited_once()
    assert decisions == ["approved"]
    assert "deleted" in text.lower() or "unlocked" in text.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_e2e_declining_client_does_not_delete(mode):
    okta_call, decisions, text, _ = await _call_e2e(
        "delete_group", {"group_id": ID}, groups, "delete_group", mode=mode, handler=_decline
    )

    okta_call.assert_not_awaited()
    assert decisions == ["declined"]
    assert "cancelled" in text.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_e2e_client_without_elicitation_is_refused(mode):
    okta_call, decisions, text, _ = await _call_e2e(
        "delete_group", {"group_id": ID}, groups, "delete_group", mode=mode, handler=None
    )

    okta_call.assert_not_awaited()
    assert decisions == ["refused"]
    assert '"performed":false' in text.replace(" ", "").lower()
