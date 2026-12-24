# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""update_policy / update_policy_rule ask before the replace (PUT), on both protocol eras.

"legacy" pins the initialize handshake (server-initiated elicitation/create);
"2026-07-28" uses the InputRequiredResult round trip, where the client calls
the tool again with the answer. Either way the PUT runs at most once, and only
after the user confirms.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import mcp.types as mcp_types
import okta.models as okta_models
import pytest
from fastmcp import Client, FastMCP
from fastmcp.client.elicitation import ElicitResult
from loguru import logger

from okta_mcp_server.tools.policies import policies

ERAS = ["legacy", "2026-07-28"]
POLICY_ID = "00p1a2b3c4d5e6f7g8h9"
RULE_ID = "0pr1a2b3c4d5e6f7g8h9"
POLICY = {
    "type": "PASSWORD",
    "name": "Contractors",
    "conditions": {"people": {"groups": {"include": ["00g1a2b3c4d5e6f7g8h9"]}}},
    "settings": {"password": {"complexity": {"minLength": 12}}},
}
RULE = {"type": "PASSWORD", "name": "Allow self-service reset", "actions": {"passwordChange": {"access": "ALLOW"}}}


#: Messages shown by the accepting handler, so tests can check what was asked.
PROMPTS: list[str] = []


async def _accept(message, response_type, params, context):  # ruff: ignore[unused-async] - FastMCP awaits the handler
    PROMPTS.append(message)
    return {"confirm": True}


async def _decline(message, response_type, params, context):  # ruff: ignore[unused-async] - FastMCP awaits the handler
    return ElicitResult(action="decline")


class _Executor:
    """Policy requests go through the request executor; answers PUT/GET with the policy."""

    def __init__(self):
        self.methods: list[str] = []
        self.create_request = AsyncMock(side_effect=self._create)
        self.execute = AsyncMock(side_effect=self._execute)

    async def _create(self, *, method, url, body, headers, oauth, keep_empty_params):
        self.methods.append(method)
        return {"method": method, "body": body}, None

    async def _execute(self, request):
        status = "INACTIVE" if request["method"] == "GET" else "ACTIVE"
        return MagicMock(), json.dumps({**POLICY, "id": POLICY_ID, "status": status}), None


def _okta_client():
    executor = _Executor()
    client = MagicMock()
    client.get_request_executor.return_value = executor
    client.deactivate_policy = AsyncMock(return_value=(MagicMock(), None))
    rule = okta_models.PasswordPolicyRule.from_dict({**RULE, "id": RULE_ID, "status": "ACTIVE"})
    inactive = okta_models.PasswordPolicyRule.from_dict({**RULE, "id": RULE_ID, "status": "INACTIVE"})
    client.replace_policy_rule = AsyncMock(return_value=(rule, MagicMock(), None))
    client.deactivate_policy_rule = AsyncMock(return_value=(MagicMock(), None))
    client.get_policy_rule = AsyncMock(return_value=(inactive, MagicMock(), None))
    return client, executor


def _server() -> FastMCP:
    mcp = FastMCP("policy-replace-e2e")
    mcp.tool()(policies.update_policy)
    mcp.tool()(policies.update_policy_rule)
    return mcp


async def _call(tool, args, *, mode, handler):
    client, executor = _okta_client()
    records: list = []
    sink = logger.add(lambda m: records.append(m.record["extra"]), level="INFO")
    try:
        with patch.object(policies, "get_okta_client", AsyncMock(return_value=client)):
            async with Client(_server(), mode=mode, elicitation_handler=handler) as mcp_client:
                result = await mcp_client.call_tool(tool, args, raise_on_error=False)
                protocol = mcp_client.protocol_version
    finally:
        logger.remove(sink)
    decisions = [r["decision"] for r in records if r.get("audit") == "confirmation"]
    text = " ".join(c.text for c in result.content if isinstance(c, mcp_types.TextContent))
    assert (protocol == "2026-07-28") is (mode == "2026-07-28")
    return client, executor, decisions, text


def _policy_args(status=None):
    return {"policy_id": POLICY_ID, "policy_data": POLICY if status is None else {**POLICY, "status": status}}


def _rule_args(status=None):
    return {
        "policy_id": POLICY_ID,
        "rule_id": RULE_ID,
        "rule_data": RULE if status is None else {**RULE, "status": status},
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_confirmed_policy_replace_puts_exactly_once(mode):
    PROMPTS.clear()
    _, executor, decisions, text = await _call("update_policy", _policy_args(), mode=mode, handler=_accept)

    assert executor.methods == ["PUT"]
    assert decisions == ["approved"]
    assert len(PROMPTS) == 1
    assert f"replace policy {POLICY_ID}" in PROMPTS[0]
    assert POLICY_ID in text


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_confirmed_replace_and_deactivate_asks_once_and_puts_once(mode):
    PROMPTS.clear()
    client, executor, decisions, _ = await _call("update_policy", _policy_args("INACTIVE"), mode=mode, handler=_accept)

    assert executor.methods == ["PUT", "GET"]
    client.deactivate_policy.assert_awaited_once_with(POLICY_ID)
    assert decisions == ["approved"]
    assert len(PROMPTS) == 1
    assert "deactivate it" in PROMPTS[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
@pytest.mark.parametrize(("handler", "decision"), [(_decline, "declined"), (None, "refused")])
async def test_declined_or_unconfirmable_policy_replace_sends_nothing(mode, handler, decision):
    client, executor, decisions, _ = await _call("update_policy", _policy_args("INACTIVE"), mode=mode, handler=handler)

    assert executor.methods == []
    client.deactivate_policy.assert_not_called()
    assert decisions == [decision]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
async def test_confirmed_rule_replace_puts_exactly_once(mode):
    PROMPTS.clear()
    client, _, decisions, _ = await _call("update_policy_rule", _rule_args("INACTIVE"), mode=mode, handler=_accept)

    assert client.replace_policy_rule.await_count == 1
    client.deactivate_policy_rule.assert_awaited_once_with(POLICY_ID, RULE_ID)
    assert decisions == ["approved"]
    assert len(PROMPTS) == 1
    assert f"replace rule {RULE_ID}" in PROMPTS[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ERAS)
@pytest.mark.parametrize(("handler", "decision"), [(_decline, "declined"), (None, "refused")])
async def test_declined_or_unconfirmable_rule_replace_sends_nothing(mode, handler, decision):
    client, _, decisions, _ = await _call("update_policy_rule", _rule_args(), mode=mode, handler=handler)

    assert client.replace_policy_rule.await_count == 0
    assert decisions == [decision]


# ---------------------------------------------------------------------------
# 2026-07-28: an approval only covers the arguments it was collected for
# ---------------------------------------------------------------------------


def _modern(ctx, *, responses=None, state=None):
    ctx.request_context.protocol_version = "2026-07-28"
    ctx.input_responses = responses
    ctx.request_state = state
    return ctx


ACCEPT = mcp_types.ElicitResult(action="accept", content={"confirm": True})


async def _two_rounds(ctx, tool, first_args, second_args):
    """Run round one with ``first_args``, then answer it on a call with ``second_args``."""
    client, executor = _okta_client()
    with patch.object(policies, "get_okta_client", AsyncMock(return_value=client)):
        first = await tool(ctx=_modern(ctx), **first_args)
        assert isinstance(first, mcp_types.InputRequiredResult)
        assert executor.methods == []
        assert client.replace_policy_rule.await_count == 0
        result = await tool(ctx=_modern(ctx, responses={"confirm": ACCEPT}, state=first.request_state), **second_args)
    return client, executor, result


@pytest.mark.asyncio
async def test_policy_approval_is_not_reused_for_a_changed_body(ctx_elicit_accept_true):
    client, executor, result = await _two_rounds(
        ctx_elicit_accept_true, policies.update_policy, _policy_args(), _policy_args("INACTIVE")
    )

    assert executor.methods == []
    client.deactivate_policy.assert_not_called()
    assert result["performed"] is False


@pytest.mark.asyncio
async def test_policy_approval_with_the_same_body_puts_once(ctx_elicit_accept_true):
    _, executor, result = await _two_rounds(
        ctx_elicit_accept_true, policies.update_policy, _policy_args(), _policy_args()
    )

    assert executor.methods == ["PUT"]
    assert result["id"] == POLICY_ID


@pytest.mark.asyncio
async def test_rule_approval_is_not_reused_for_a_changed_body(ctx_elicit_accept_true):
    client, _, result = await _two_rounds(
        ctx_elicit_accept_true, policies.update_policy_rule, _rule_args(), _rule_args("INACTIVE")
    )

    assert client.replace_policy_rule.await_count == 0
    client.deactivate_policy_rule.assert_not_called()
    assert result["performed"] is False


@pytest.mark.asyncio
async def test_rule_approval_with_the_same_body_puts_once(ctx_elicit_accept_true):
    client, _, _ = await _two_rounds(ctx_elicit_accept_true, policies.update_policy_rule, _rule_args(), _rule_args())

    assert client.replace_policy_rule.await_count == 1
