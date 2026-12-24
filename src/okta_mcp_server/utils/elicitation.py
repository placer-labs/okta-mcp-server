# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Elicitation utilities for the Okta Open Source MCP Server.

Provides shared Pydantic schemas, capability detection, and a helper that asks
the human for confirmation before a destructive operation via the MCP
elicitation protocol.

Confirmation contract (aligned with upstream v1.1.9):

* Client supports elicitation -> the human is shown a form and decides.
* Client does not, or the attempt fails -> the operation is refused and the
  tool makes no Okta API call. The caller gets a payload with
  ``performed: false`` explaining why.

How the form reaches the human depends on the negotiated protocol era:

* Handshake-era connections (up to 2025-11-25): ``ctx.elicit()`` sends a
  server-initiated ``elicitation/create`` request and waits for the answer.
* 2026-07-28 connections have no server-to-client back-channel. The tool
  instead returns an ``InputRequiredResult`` carrying the same form; the client
  shows it and calls the tool again with the answer in ``input_responses``.
  The tool name and resource travel in ``request_state`` (sealed by FastMCP),
  so an answer is only accepted for the operation it was collected for. Tools
  whose arguments go beyond an ID (a replace body) also pass a ``binding``
  digest of those arguments, so an answer can't be reused with other ones.

Every decision is written to the audit log -- see :func:`_audit`.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

import mcp.types as mcp_types
from fastmcp import Context
from fastmcp.server.elicitation import (
    AcceptedElicitation,
    CancelledElicitation,
    DeclinedElicitation,
    parse_elicit_response_type,
)
from loguru import logger
from mcp.shared.exceptions import MCPError
from mcp.types import METHOD_NOT_FOUND
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import BaseModel, Field, ValidationError

#: Key of the confirmation form in ``InputRequiredResult.input_requests``.
CONFIRM_INPUT_KEY = "confirm"

# ---------------------------------------------------------------------------
# Shared Pydantic schemas for elicitation prompts
# ---------------------------------------------------------------------------


class DeleteConfirmation(BaseModel):
    """Schema presented to the user when a deletion is requested."""

    confirm: bool = Field(
        ...,
        description="Set to true to confirm the deletion. This action cannot be undone.",
    )


class DeactivateConfirmation(BaseModel):
    """Schema presented to the user when a deactivation is requested."""

    confirm: bool = Field(
        ...,
        description="Set to true to confirm the deactivation.",
    )


class ReplaceConfirmation(BaseModel):
    """Schema presented to the user when a full replace (HTTP PUT) is requested."""

    confirm: bool = Field(
        ...,
        description="Set to true to confirm the replace. Fields left out of the request are reset.",
    )


# ---------------------------------------------------------------------------
# Elicitation result wrapper
# ---------------------------------------------------------------------------


@dataclass
class ElicitationOutcome:
    """Normalised result of a confirmation attempt.

    Attributes:
        confirmed: ``True`` only when the user accepted the form with
                   ``confirm=True``.
        used_elicitation: ``True`` if the MCP elicitation protocol was used.
        refused: ``True`` when confirmation could not be obtained, so the
                 operation must not run. ``fallback_response`` then holds the
                 payload the tool should return.
        fallback_response: Caller-facing refusal payload built by
                 :func:`build_refusal`.
        input_required: On a 2026-07-28 connection, the first call returns this
                 instead of an answer. The tool must return it unchanged so the
                 client can show the form and call the tool again.
    """

    confirmed: bool
    used_elicitation: bool
    refused: bool = False
    fallback_response: dict[str, Any] | None = None
    input_required: mcp_types.InputRequiredResult | None = None


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


def _audit(
    tool_name: str,
    resource: str | None,
    decision: str,
    *,
    used_elicitation: bool,
    detail: str | None = None,
) -> None:
    """Record a confirmation decision.

    Fields are attached with ``logger.bind`` so the JSON log sinks emit them as
    discrete keys. ``decision`` is ``approved``, ``declined`` or ``refused``
    (confirmation could not be obtained, so the operation was blocked).
    """
    logger.bind(
        audit="confirmation",
        tool=tool_name,
        resource=resource,
        decision=decision,
        used_elicitation=used_elicitation,
    ).info(
        f"[audit] confirmation {decision}: tool={tool_name} resource={resource}" + (f" ({detail})" if detail else "")
    )


# ---------------------------------------------------------------------------
# Capability detection
# ---------------------------------------------------------------------------


def supports_elicitation(ctx: Context | None) -> bool:
    """Return ``True`` if the connected MCP client advertised elicitation support."""
    if ctx is None:
        return False
    try:
        request_context = ctx.request_context
        if request_context is None:
            return False
        session = request_context.session
        if session.client_params and session.client_params.capabilities:
            return session.client_params.capabilities.elicitation is not None
    except Exception as exc:
        logger.debug(f"supports_elicitation: exception encountered: {exc}")
    return False


# ---------------------------------------------------------------------------
# Refusal payload
# ---------------------------------------------------------------------------


def build_refusal(tool_name: str, message: str) -> dict[str, Any]:
    """Build the caller-facing payload for an operation that was not performed."""
    return {
        "confirmation_unavailable": True,
        "performed": False,
        "error": (
            f"'{tool_name}' was not performed. This operation requires explicit human "
            "confirmation, and this MCP client cannot display a confirmation prompt. "
            "Confirmation cannot be assumed on the user's behalf."
        ),
        "tool": tool_name,
        "pending_action": message,
        "remediation": "Use an MCP client that supports the MCP elicitation protocol.",
    }


# ---------------------------------------------------------------------------
# Elicit-or-refuse helper
# ---------------------------------------------------------------------------


def _unobtainable(tool_name: str, resource: str | None, message: str, reason: str) -> ElicitationOutcome:
    logger.warning(f"{tool_name}: {reason} -- refusing the operation (confirmation is required)")
    _audit(tool_name, resource, "refused", used_elicitation=False, detail=reason)
    return ElicitationOutcome(
        confirmed=False,
        used_elicitation=False,
        refused=True,
        fallback_response=build_refusal(tool_name, message),
    )


def _is_modern_protocol(ctx: Context) -> bool:
    try:
        request_context = ctx.request_context
        return request_context is not None and request_context.protocol_version in MODERN_PROTOCOL_VERSIONS
    except Exception:
        return False


def _request_state(tool_name: str, resource: str | None, binding: str | None = None) -> str:
    state: dict[str, str | None] = {"tool": tool_name, "resource": resource}
    if binding is not None:
        state["binding"] = binding
    return json.dumps(state, sort_keys=True)


def request_binding(*parts: Any) -> str:
    """Digest of a tool's arguments, for ``elicit_or_fallback(binding=...)``."""
    raw = json.dumps(parts, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _accepted_confirm(schema: type[BaseModel], content: Any) -> bool:
    try:
        return bool(getattr(schema.model_validate(content or {}), "confirm", False))
    except ValidationError:
        return False


def _guard_round(
    ctx: Context,
    message: str,
    schema: type[BaseModel],
    tool_name: str,
    resource: str | None,
    binding: str | None = None,
):
    """Multi-round-trip confirmation for 2026-07-28 connections."""
    responses = ctx.input_responses
    answer = responses.get(CONFIRM_INPUT_KEY) if responses else None
    if answer is None:
        logger.info(f"{tool_name}: asking the client to confirm (input required)")
        config = parse_elicit_response_type(schema)
        request = mcp_types.ElicitRequest(
            params=mcp_types.ElicitRequestFormParams(message=message, requested_schema=config.schema)
        )
        return ElicitationOutcome(
            confirmed=False,
            used_elicitation=True,
            input_required=mcp_types.InputRequiredResult(
                input_requests={CONFIRM_INPUT_KEY: request},
                request_state=_request_state(tool_name, resource, binding),
            ),
        )

    if ctx.request_state != _request_state(tool_name, resource, binding):
        return _unobtainable(tool_name, resource, message, "confirmation answer does not match this operation")
    if not isinstance(answer, mcp_types.ElicitResult):
        return _unobtainable(tool_name, resource, message, f"unexpected input response {type(answer).__name__}")

    if answer.action == "accept":
        confirmed = _accepted_confirm(schema, answer.content)
        logger.info(f"{tool_name}: elicitation accepted -- confirm={confirmed}")
        _audit(tool_name, resource, "approved" if confirmed else "declined", used_elicitation=True)
        return ElicitationOutcome(confirmed=confirmed, used_elicitation=True)

    logger.info(f"{tool_name}: elicitation {answer.action} by user")
    _audit(tool_name, resource, "declined", used_elicitation=True, detail=answer.action)
    return ElicitationOutcome(confirmed=False, used_elicitation=True)


async def elicit_or_fallback(
    ctx: Context | None,
    message: str,
    schema: type[BaseModel],
    *,
    tool_name: str,
    resource: str | None = None,
    binding: str | None = None,
) -> ElicitationOutcome:
    """Ask the human to confirm, refusing the operation when that is not possible.

    Parameters
    ----------
    ctx:
        The tool's ``Context`` instance.
    message:
        Human-readable prompt shown to the user.
    schema:
        A Pydantic ``BaseModel`` subclass with a boolean ``confirm`` field.
    tool_name:
        The calling tool's name, for the audit record and refusal payload.
    resource:
        Identifier of the object being acted on, for the audit record.
    binding:
        Optional digest of the other arguments (see :func:`request_binding`).
        On 2026-07-28 connections the answer is only accepted when the retried
        call carries the same arguments it was collected for.

    The caller checks, in order: ``input_required`` (return it as-is),
    ``refused`` (return ``fallback_response``), then ``confirmed``.
    """
    if ctx is None or not supports_elicitation(ctx):
        return _unobtainable(tool_name, resource, message, "client does not support elicitation")

    if _is_modern_protocol(ctx):
        return _guard_round(ctx, message, schema, tool_name, resource, binding)

    try:
        result = await ctx.elicit(message=message, response_type=schema)
    except MCPError as exc:
        if exc.error.code == METHOD_NOT_FOUND:
            reason = "client does not implement elicitation (METHOD_NOT_FOUND)"
        else:
            reason = f"MCP error during elicitation: {exc}"
        return _unobtainable(tool_name, resource, message, reason)
    except Exception as exc:
        return _unobtainable(tool_name, resource, message, f"elicitation failed ({type(exc).__name__}: {exc})")

    if isinstance(result, AcceptedElicitation) and result.data is not None:
        confirmed = bool(getattr(result.data, "confirm", False))
        logger.info(f"{tool_name}: elicitation accepted -- confirm={confirmed}")
        _audit(tool_name, resource, "approved" if confirmed else "declined", used_elicitation=True)
        return ElicitationOutcome(confirmed=confirmed, used_elicitation=True)

    if isinstance(result, (DeclinedElicitation, CancelledElicitation)):
        logger.info(f"{tool_name}: elicitation {result.action} by user")
        _audit(tool_name, resource, "declined", used_elicitation=True, detail=result.action)
        return ElicitationOutcome(confirmed=False, used_elicitation=True)

    logger.warning(f"{tool_name}: elicitation returned unexpected result: {result!r}")
    _audit(tool_name, resource, "declined", used_elicitation=True, detail="unexpected result")
    return ElicitationOutcome(confirmed=False, used_elicitation=True)
