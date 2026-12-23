# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for okta_mcp_server.utils.elicitation."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import mcp.types as mcp_types
import pytest
from loguru import logger

from okta_mcp_server.utils.elicitation import (
    CONFIRM_INPUT_KEY,
    DeactivateConfirmation,
    DeleteConfirmation,
    ElicitationOutcome,
    build_refusal,
    elicit_or_fallback,
    supports_elicitation,
)

# ---- Schema tests ---------------------------------------------------------


class TestDeleteConfirmationSchema:
    def test_explicit_true(self):
        obj = DeleteConfirmation(confirm=True)
        assert obj.confirm is True

    def test_json_schema_has_description(self):
        schema = DeleteConfirmation.model_json_schema()
        assert "confirm" in schema["properties"]
        assert "description" in schema["properties"]["confirm"]

    def test_only_primitive_fields(self):
        """Elicitation schemas must only contain primitive types."""
        for name, field in DeleteConfirmation.model_fields.items():
            assert field.annotation in (bool, str, int, float), (
                f"Field {name} has non-primitive type {field.annotation}"
            )


class TestDeactivateConfirmationSchema:
    def test_explicit_true(self):
        obj = DeactivateConfirmation(confirm=True)
        assert obj.confirm is True


# ---- supports_elicitation -------------------------------------------------


class TestSupportsElicitation:
    def test_returns_true_when_capability_present(self, ctx_elicit_accept_true):
        assert supports_elicitation(ctx_elicit_accept_true) is True

    def test_returns_false_when_capability_absent(self, ctx_no_elicitation):
        assert supports_elicitation(ctx_no_elicitation) is False

    def test_returns_false_when_session_missing(self):
        ctx = MagicMock()
        ctx.request_context.session = None
        assert supports_elicitation(ctx) is False

    def test_returns_false_when_client_params_missing(self):
        ctx = MagicMock()
        ctx.request_context.session.client_params = None
        assert supports_elicitation(ctx) is False

    def test_returns_false_when_capabilities_missing(self):
        ctx = MagicMock()
        ctx.request_context.session.client_params.capabilities = None
        assert supports_elicitation(ctx) is False

    def test_returns_false_on_exception(self):
        ctx = MagicMock()
        ctx.request_context = property(lambda self: (_ for _ in ()).throw(RuntimeError))
        # Any exception → False
        assert supports_elicitation(ctx) is False


# ---- elicit_or_fallback ---------------------------------------------------


async def _elicit(ctx, schema=DeleteConfirmation):
    return await elicit_or_fallback(ctx, "Delete it?", schema, tool_name="delete_thing", resource="r1")


class TestElicitOrFallback:
    @pytest.mark.asyncio
    async def test_accept_confirmed(self, ctx_elicit_accept_true):
        outcome = await _elicit(ctx_elicit_accept_true)

        assert outcome == ElicitationOutcome(confirmed=True, used_elicitation=True)
        ctx_elicit_accept_true.elicit.assert_awaited_once_with(message="Delete it?", response_type=DeleteConfirmation)

    @pytest.mark.asyncio
    async def test_deactivate_schema_is_passed_through(self, ctx_elicit_accept_true):
        await _elicit(ctx_elicit_accept_true, DeactivateConfirmation)

        assert ctx_elicit_accept_true.elicit.await_args.kwargs["response_type"] is DeactivateConfirmation

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fixture", ["ctx_elicit_accept_false", "ctx_elicit_decline", "ctx_elicit_cancel"])
    async def test_human_says_no(self, fixture, request):
        outcome = await _elicit(request.getfixturevalue(fixture))

        assert outcome == ElicitationOutcome(confirmed=False, used_elicitation=True)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "fixture",
        [
            "ctx_no_elicitation",
            "ctx_elicit_exception",
            "ctx_elicit_mcp_error_method_not_found",
            "ctx_elicit_mcp_error_other",
        ],
    )
    async def test_refuses_when_confirmation_is_unobtainable(self, fixture, request):
        outcome = await _elicit(request.getfixturevalue(fixture))

        assert outcome.confirmed is False
        assert outcome.refused is True
        assert outcome.used_elicitation is False
        assert outcome.fallback_response == build_refusal("delete_thing", "Delete it?")

    @pytest.mark.asyncio
    async def test_refuses_without_context(self):
        outcome = await _elicit(None)

        assert outcome.refused is True

    @pytest.mark.asyncio
    async def test_unexpected_result_is_not_consent(self, ctx_elicit_accept_true):
        ctx_elicit_accept_true.elicit.return_value = object()

        outcome = await _elicit(ctx_elicit_accept_true)

        assert outcome == ElicitationOutcome(confirmed=False, used_elicitation=True)


class TestBuildRefusal:
    def test_says_nothing_was_performed(self):
        payload = build_refusal("delete_group", "Delete group g1?")

        assert payload["performed"] is False
        assert payload["confirmation_unavailable"] is True
        assert payload["tool"] == "delete_group"
        assert payload["pending_action"] == "Delete group g1?"
        assert "elicitation" in payload["remediation"]


class TestAudit:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("fixture", "decision", "used"),
        [
            ("ctx_elicit_accept_true", "approved", True),
            ("ctx_elicit_accept_false", "declined", True),
            ("ctx_elicit_decline", "declined", True),
            ("ctx_no_elicitation", "refused", False),
        ],
    )
    async def test_every_decision_is_recorded(self, fixture, decision, used, request):
        records = []
        sink = logger.add(lambda m: records.append(m.record), level="INFO")
        try:
            await _elicit(request.getfixturevalue(fixture))
        finally:
            logger.remove(sink)

        audits = [r["extra"] for r in records if r["extra"].get("audit") == "confirmation"]
        assert audits == [
            {
                "audit": "confirmation",
                "tool": "delete_thing",
                "resource": "r1",
                "decision": decision,
                "used_elicitation": used,
            }
        ]


class TestModernProtocolRound:
    """2026-07-28 connections: confirmation goes through InputRequiredResult."""

    @staticmethod
    def _modern(ctx, *, responses=None, state=None):
        ctx.request_context.protocol_version = "2026-07-28"
        ctx.input_responses = responses
        ctx.request_state = state
        return ctx

    @pytest.mark.asyncio
    async def test_first_round_asks_for_input(self, ctx_elicit_accept_true):
        ctx = self._modern(ctx_elicit_accept_true)

        outcome = await _elicit(ctx)

        assert outcome.confirmed is False
        assert outcome.refused is False
        ir = outcome.input_required
        assert isinstance(ir, mcp_types.InputRequiredResult)
        form = ir.input_requests[CONFIRM_INPUT_KEY].params
        assert form.message == "Delete it?"
        assert form.requested_schema["properties"]["confirm"]["type"] == "boolean"
        assert json.loads(ir.request_state) == {"tool": "delete_thing", "resource": "r1"}
        ctx.elicit.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("answer", "confirmed"),
        [
            (mcp_types.ElicitResult(action="accept", content={"confirm": True}), True),
            (mcp_types.ElicitResult(action="accept", content={"confirm": False}), False),
            (mcp_types.ElicitResult(action="accept", content={"confirm": "maybe"}), False),
            (mcp_types.ElicitResult(action="decline"), False),
            (mcp_types.ElicitResult(action="cancel"), False),
        ],
    )
    async def test_second_round_reads_the_answer(self, ctx_elicit_accept_true, answer, confirmed):
        state = json.dumps({"resource": "r1", "tool": "delete_thing"}, sort_keys=True)
        ctx = self._modern(ctx_elicit_accept_true, responses={CONFIRM_INPUT_KEY: answer}, state=state)

        outcome = await _elicit(ctx)

        assert outcome == ElicitationOutcome(confirmed=confirmed, used_elicitation=True)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "state",
        [
            None,
            json.dumps({"resource": "other", "tool": "delete_thing"}, sort_keys=True),
            json.dumps({"resource": "r1", "tool": "delete_other"}, sort_keys=True),
        ],
    )
    async def test_answer_for_another_operation_is_refused(self, ctx_elicit_accept_true, state):
        answer = mcp_types.ElicitResult(action="accept", content={"confirm": True})
        ctx = self._modern(ctx_elicit_accept_true, responses={CONFIRM_INPUT_KEY: answer}, state=state)

        outcome = await _elicit(ctx)

        assert outcome.confirmed is False
        assert outcome.refused is True
