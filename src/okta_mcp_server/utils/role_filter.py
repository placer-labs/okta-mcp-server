# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Show each user only the tools their Okta admin roles can use.

``prune_tools_by_scope`` hides tools whose scope isn't in ``OKTA_SCOPES``, but
every user signs in with the same scopes, so everyone sees the same tools. Okta
then limits what each user can do by their admin role. ``RoleFilterMiddleware``
looks up the caller's admin roles (``GET /api/v1/users/{uid}/roles``), maps
them to the ``okta.*`` scopes in ``TOOL_SCOPE_REGISTRY`` and drops the other
tools from ``tools/list`` and from ``tools/call``.

It only ever narrows: it filters what the server would list anyway, so it never
shows a tool that ``OKTA_SCOPES``, ``OKTA_MCP_READ_ONLY`` or
``OKTA_MCP_TOOLSETS`` hid. When the roles can't be read, or a role can't be
mapped (custom roles, unknown role types), the caller keeps the startup set.

The filter is keyed by the request's token, not by session state, so it works
the same on handshake-era sessions and on stateless 2026-07-28 requests.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware, MiddlewareContext
from loguru import logger

from okta_mcp_server.utils.auth.auth_manager import scopes_from_claims, token_claims, token_scopes
from okta_mcp_server.utils.scope_guard import scope_satisfied
from okta_mcp_server.utils.scope_registry import TOOL_SCOPE_REGISTRY

ROLE_FILTERING_ENV = "OKTA_MCP_ROLE_FILTERING"
ROLE_CACHE_TTL_ENV = "OKTA_MCP_ROLE_CACHE_TTL"
DEFAULT_ROLE_CACHE_TTL = 60
#: Failed lookups are retried sooner than successful ones are refreshed.
MAX_FAILURE_CACHE_TTL = 30
MAX_CACHE_ENTRIES = 10_000
#: Seconds to wait for Okta before falling back. The SDK sets no timeout of its own.
LOOKUP_TIMEOUT = 10.0
ROLES_SCOPE = "okta.roles.read"

#: Tools every caller keeps, so a user whose roles allow nothing still has a way
#: to find out why.
ALWAYS_VISIBLE: frozenset[str] = frozenset({"get_scope_status"})

#: Every okta.* scope the tools need.
ALL_SCOPES: frozenset[str] = frozenset(TOOL_SCOPE_REGISTRY.values())
_READ_SCOPES: frozenset[str] = frozenset(s for s in ALL_SCOPES if s.endswith(".read"))


_RESOURCES: frozenset[str] = frozenset(s.split(".")[1] for s in ALL_SCOPES)


def _scopes(*resources: str, manage: Sequence[str] = ()) -> frozenset[str]:
    """``okta.<r>.read`` for each resource and ``okta.<r>.manage`` for those in ``manage``.

    Kept to scopes some tool needs, so a role granted ``manage`` on a resource
    with only read tools today picks up its write tools when they are added.
    """
    unknown = (set(resources) | set(manage)) - _RESOURCES
    if unknown:
        raise ValueError(f"no tool uses resource(s) {sorted(unknown)}")
    wanted = {f"okta.{r}.read" for r in resources} | {f"okta.{r}.manage" for r in manage}
    return frozenset(wanted & ALL_SCOPES)


#: Standard admin role → the tool scopes it can use. Based on Okta's standard
#: administrator role comparison
#: (https://help.okta.com/en-us/content/topics/security/administrators-admin-comparison.htm)
#: and, for the IAM-based standard roles, the permissions listed in
#: https://developer.okta.com/docs/api/openapi/okta-management/guides/roles.
#: Where a role can act on part of a resource (a targeted group, app sign-on
#: policies) it gets the resource's scope: Okta still refuses what the role
#: can't do, and hiding a tool the user could use costs more than showing one.
#: Role types not listed here (and CUSTOM) are not narrowed.
ROLE_SCOPES: dict[str, frozenset[str]] = {
    "SUPER_ADMIN": ALL_SCOPES,
    # Everything but apps (view only) and admin role assignments (Super Admin only).
    "ORG_ADMIN": _scopes(
        "users",
        "groups",
        "apps",
        "policies",
        "deviceAssurance",
        "apiTokens",
        "authenticators",
        "networkZones",
        "logs",
        "brands",
        "templates",
        "domains",
        "emailDomains",
        manage=(
            "users",
            "groups",
            "policies",
            "deviceAssurance",
            "apiTokens",
            "authenticators",
            "networkZones",
            "brands",
            "templates",
            "domains",
            "emailDomains",
        ),
    ),
    # Views everything except admin role assignments.
    "READ_ONLY_ADMIN": _READ_SCOPES - {ROLES_SCOPE},
    # Manages apps (optionally targeted) and their sign-on policies.
    "APP_ADMIN": _scopes("users", "groups", "apps", "policies", "logs", manage=("apps", "policies")),
    # "Group Administrator": manages users and groups it is targeted to.
    "USER_ADMIN": _scopes("users", "groups", "logs", manage=("users", "groups")),
    # Adds and removes members of the groups it is targeted to.
    "GROUP_MEMBERSHIP_ADMIN": _scopes("users", "groups", manage=("groups",)),
    # Resets passwords and factors and unlocks users; none of the user write
    # tools here (create, update, deactivate, delete) are open to it. It can
    # unlock users in Okta, but unlock_user needs okta.users.manage, so this
    # scope-based mapping hides it from this role (a known limitation).
    "HELP_DESK_ADMIN": _scopes("users", "groups"),
    "MOBILE_ADMIN": _scopes(
        "users",
        "groups",
        "apps",
        "policies",
        "deviceAssurance",
        "authenticators",
        "networkZones",
        "logs",
        "brands",
        manage=("policies", "deviceAssurance"),
    ),
    "REPORT_ADMIN": _scopes("logs"),
    # Manages authorization servers and OIDC apps.
    "API_ACCESS_MANAGEMENT_ADMIN": _scopes("users", "groups", "apps", "logs", manage=("apps",)),
    # IAM-based standard roles with documented permission sets.
    "ACCESS_CERTIFICATIONS_ADMIN": _scopes("users", "groups", "apps"),
    "ACCESS_REQUESTS_ADMIN": _scopes("users", "groups", "apps", manage=("apps",)),
    "WORKFLOWS_ADMIN": frozenset(),
}


def role_filtering_enabled() -> bool:
    """``OKTA_MCP_ROLE_FILTERING`` (default on)."""
    return os.environ.get(ROLE_FILTERING_ENV, "true").strip().lower() not in ("0", "false", "no", "off")


def role_cache_ttl() -> int:
    """Seconds to keep a caller's roles.

    ``OKTA_MCP_ROLE_CACHE_TTL``, else ``OKTA_TOKEN_CACHE_TTL`` (the token
    introspection cache), else 60. A value of 0 means 60: tokens are still
    introspected on every request, so this only sets how soon a role change
    shows up, and it must not turn into a role lookup per request.
    """
    for env in (ROLE_CACHE_TTL_ENV, "OKTA_TOKEN_CACHE_TTL"):
        raw = os.environ.get(env, "").strip()
        if raw:
            try:
                value = int(raw)
            except ValueError:
                logger.warning(f"[role-filter] Ignoring non-integer {env}={raw!r}")
                continue
            return value if value > 0 else DEFAULT_ROLE_CACHE_TTL
    return DEFAULT_ROLE_CACHE_TTL


@dataclass(frozen=True)
class Caller:
    """Who is calling and the Okta token to look up their roles with."""

    user_id: str
    token: str
    #: Scopes the token carries, when known. ``None`` means "not reported".
    scopes: frozenset[str] | None = None


@dataclass(frozen=True)
class RoleDecision:
    """What the role filter decided for a caller.

    ``allowed_scopes`` is ``None`` when the caller isn't narrowed (lookup failed,
    custom or unknown role) and keeps the startup tool set.
    """

    status: str  # "filtered" | "not_narrowed" | "fallback"
    roles: tuple[str, ...] = ()
    allowed_scopes: frozenset[str] | None = None
    reason: str = ""

    def allows(self, tool_name: str) -> bool:
        if self.allowed_scopes is None or tool_name in ALWAYS_VISIBLE:
            return True
        required = TOOL_SCOPE_REGISTRY.get(tool_name)
        if required is None:
            # Unmapped tools are the scope guard's call; this filter only narrows mapped ones.
            return True
        return scope_satisfied(required, set(self.allowed_scopes))


class RoleLookupError(Exception):
    """The caller's roles could not be read."""


def decide(assignments: list[dict[str, Any]]) -> RoleDecision:
    """Map ``/api/v1/users/{id}/roles`` entries to the scopes the caller can use."""
    roles: list[str] = []
    allowed: set[str] = set()
    unmapped: list[str] = []
    for assignment in assignments:
        if not isinstance(assignment, dict):
            continue
        status = assignment.get("status")
        if status is not None and str(status).upper() != "ACTIVE":
            continue
        role_type = str(assignment.get("type") or "").upper()
        if not role_type:
            continue
        roles.append(role_type)
        scopes = ROLE_SCOPES.get(role_type)
        if scopes is None:
            unmapped.append(role_type)
        else:
            allowed |= scopes
    roles_t = tuple(sorted(set(roles)))
    if unmapped:
        return RoleDecision(
            status="not_narrowed",
            roles=roles_t,
            reason=f"role(s) {', '.join(sorted(set(unmapped)))} are not narrowed; showing every tool OKTA_SCOPES allows",
        )
    if not roles_t:
        return RoleDecision(
            status="filtered",
            roles=(),
            allowed_scopes=frozenset(),
            reason="no Okta admin role is assigned to this user",
        )
    return RoleDecision(status="filtered", roles=roles_t, allowed_scopes=frozenset(allowed))


def _okta_client(caller: Caller, org_url: str) -> Any:
    from okta_mcp_server.utils.client import OktaClient

    return OktaClient(
        {"orgUrl": org_url, "token": caller.token, "authorizationMode": "Bearer", "userAgent": "okta-mcp-server/0.0.1"}
    )


async def fetch_role_assignments(caller: Caller, org_url: str) -> list[dict[str, Any]]:
    """``GET /api/v1/users/{uid}/roles`` with the caller's own token.

    Goes through the SDK's request executor but reads raw JSON: the SDK's typed
    ``list_assigned_roles_for_user`` validates ``type`` against a ``RoleType``
    enum that lacks some live role types (``MOBILE_ADMIN``).
    """
    if not org_url:
        raise RoleLookupError("OKTA_ORG_URL is not set")
    response_body: Any = None
    try:
        executor = _okta_client(caller, org_url).get_request_executor()
        request, err = await executor.create_request(
            method="GET",
            url=f"/api/v1/users/{quote(caller.user_id, safe='')}/roles",
            body=None,
            headers={},
            oauth=False,
        )
        if not err:
            _, response_body, err = await executor.execute(request)
    except Exception as e:
        raise RoleLookupError(f"request failed: {type(e).__name__}") from e
    if err:
        status = getattr(err, "status", None) or getattr(err, "status_code", None)
        raise RoleLookupError(f"HTTP {status}" if status else f"request failed: {type(err).__name__}")
    try:
        body = json.loads(response_body) if response_body else None
    except ValueError as e:
        raise RoleLookupError("response is not JSON") from e
    if not isinstance(body, list):
        raise RoleLookupError("response is not a list")
    return body


@dataclass
class _Entry:
    decision: RoleDecision
    expires_at: float


@dataclass
class RoleCache:
    """Per-user role decisions with a TTL, one lookup in flight per user."""

    ttl: int = DEFAULT_ROLE_CACHE_TTL
    _entries: dict[str, _Entry] = field(default_factory=dict)
    _inflight: dict[str, asyncio.Task[RoleDecision]] = field(default_factory=dict)

    def get(self, key: str) -> RoleDecision | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.expires_at <= time.monotonic():
            del self._entries[key]
            return None
        return entry.decision

    def put(self, key: str, decision: RoleDecision, ttl: float) -> None:
        now = time.monotonic()
        if len(self._entries) >= MAX_CACHE_ENTRIES:
            for k in [k for k, e in self._entries.items() if e.expires_at <= now]:
                del self._entries[k]
            while len(self._entries) >= MAX_CACHE_ENTRIES:
                del self._entries[next(iter(self._entries))]
        self._entries[key] = _Entry(decision, now + ttl)

    def clear(self) -> None:
        self._entries.clear()
        self._inflight.clear()


class RoleFilter:
    """Resolves a caller's ``RoleDecision``, cached per user."""

    def __init__(self, org_url: str | None = None, ttl: int | None = None) -> None:
        self.org_url = org_url if org_url is not None else os.environ.get("OKTA_ORG_URL", "")
        self.cache = RoleCache(ttl=ttl if ttl is not None else role_cache_ttl())

    async def _lookup(self, caller: Caller) -> RoleDecision:
        if caller.scopes is not None and not ({ROLES_SCOPE, "okta.roles.manage"} & caller.scopes):
            return RoleDecision(status="fallback", reason=f"the token does not carry {ROLES_SCOPE}")
        try:
            try:
                assignments = await asyncio.wait_for(fetch_role_assignments(caller, self.org_url), LOOKUP_TIMEOUT)
            except TimeoutError as e:
                raise RoleLookupError(f"no answer within {LOOKUP_TIMEOUT:g}s") from e
        except RoleLookupError as e:
            # Fail safe: keep the startup set rather than guess.
            logger.warning(
                f"[role-filter] Could not read admin roles for {caller.user_id} ({e}); "
                "showing every tool OKTA_SCOPES allows"
            )
            return RoleDecision(status="fallback", reason=f"admin roles could not be read ({e})")
        decision = decide(assignments)
        if decision.status == "not_narrowed":
            logger.info(f"[role-filter] {caller.user_id}: {decision.reason}")
        else:
            logger.info(
                f"[role-filter] {caller.user_id} roles={list(decision.roles) or 'none'} "
                f"scopes={sorted(decision.allowed_scopes or ())}"
            )
        return decision

    async def _lookup_and_store(self, caller: Caller) -> RoleDecision:
        decision = await self._lookup(caller)
        ttl = self.cache.ttl if decision.status != "fallback" else min(self.cache.ttl, MAX_FAILURE_CACHE_TTL)
        self.cache.put(caller.user_id, decision, ttl)
        return decision

    async def decision_for(self, caller: Caller) -> RoleDecision:
        key = caller.user_id
        cached = self.cache.get(key)
        if cached is not None:
            return cached
        task = self.cache._inflight.get(key)
        if task is None:
            # Its own task, so one cancelled request doesn't cancel the lookup
            # the user's other requests are waiting on.
            task = asyncio.ensure_future(self._lookup_and_store(caller))
            self.cache._inflight[key] = task

            def _done(t: asyncio.Task[RoleDecision]) -> None:
                if self.cache._inflight.get(key) is t:
                    del self.cache._inflight[key]

            task.add_done_callback(_done)
        return await asyncio.shield(task)


def http_caller() -> Caller | None:
    """The authenticated HTTP caller (OAuthProxy passes the upstream Okta token through)."""
    from okta_mcp_server.utils.caller import _access_token, caller_identity

    token = _access_token()
    if token is None:
        return None
    raw = getattr(token, "token", None)
    user_id = caller_identity()
    if not raw or not user_id:
        return None
    scopes = getattr(token, "scopes", None)
    return Caller(user_id=user_id, token=raw, scopes=frozenset(scopes) if scopes else None)


def _manager_from(context: MiddlewareContext) -> Any:
    fctx = context.fastmcp_context
    rc = getattr(fctx, "request_context", None) if fctx is not None else None
    return getattr(getattr(rc, "lifespan_context", None), "okta_auth_manager", None)


def stdio_caller(manager: Any) -> Caller | None:
    """The device-flow user, if an unexpired token is already in the keyring.

    Never starts authentication: a ``tools/list`` must not open a browser or
    exit the process. Private Key JWT (service app) tokens have no user, so
    they keep today's behaviour.
    """
    if manager is None or getattr(manager, "use_browserless_auth", False):
        return None
    try:
        import keyring

        raw = keyring.get_password(manager.keyring_service, "api_token")
        if not raw or not manager._token_is_unexpired(raw):
            return None
    except Exception:
        return None
    claims = token_claims(raw)
    user_id = claims.get("uid")
    if not isinstance(user_id, str) or not user_id:
        return None
    return Caller(user_id=user_id, token=raw, scopes=scopes_from_claims(claims))


def granted_scopes(manager: Any) -> frozenset[str] | None:
    """The scopes Okta granted to the caller's token, or ``None`` when they can't be read.

    HTTP: the request's token (OAuthProxy passes the Okta token through, and
    introspection reports its scopes). stdio: the token cached in the keyring,
    for device flow and Private Key JWT alike. Never starts authentication.
    """
    from okta_mcp_server.utils.caller import _access_token

    token = _access_token()
    if token is not None:
        scopes = getattr(token, "scopes", None)
        return frozenset(scopes) if scopes else token_scopes(getattr(token, "token", None))
    if manager is None:
        return None
    try:
        import keyring

        raw = keyring.get_password(manager.keyring_service, "api_token")
    except Exception:
        return None
    return token_scopes(raw)


class RoleFilterMiddleware(Middleware):
    """Drop tools the caller's admin roles can't use from ``tools/list`` and ``tools/call``.

    Plain middleware rather than FastMCP's ``AuthMiddleware``: that one skips
    stdio, and its checks turn any exception into a denial, which would hide
    every tool when the role lookup fails instead of falling back.
    """

    def __init__(self, role_filter: RoleFilter | None = None) -> None:
        self.role_filter = role_filter or RoleFilter()

    def caller(self, context: MiddlewareContext) -> Caller | None:
        return http_caller() or stdio_caller(_manager_from(context))

    async def decision(self, context: MiddlewareContext) -> RoleDecision | None:
        caller = self.caller(context)
        if caller is None:
            return None
        return await self.role_filter.decision_for(caller)

    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        decision = await self.decision(context)
        if decision is None or decision.allowed_scopes is None:
            return tools
        return [t for t in tools if decision.allows(t.name)]

    async def on_call_tool(self, context, call_next):
        name = context.message.name
        if name not in ALWAYS_VISIBLE:
            decision = await self.decision(context)
            if decision is not None and not decision.allows(name):
                roles = ", ".join(decision.roles) or "none"
                raise ToolError(
                    f"Tool '{name}' is not available to you: your Okta admin roles ({roles}) don't allow it. "
                    "Call get_scope_status to see which tools your roles allow."
                )
        return await call_next(context)


#: The middleware registered by ``install_role_filter``, for ``get_scope_status``.
_ACTIVE: RoleFilterMiddleware | None = None


def install_role_filter(server: Any, configured_scopes: set[str]) -> RoleFilterMiddleware | None:
    """Register ``RoleFilterMiddleware`` unless it is turned off or can't work."""
    global _ACTIVE
    _ACTIVE = None
    if not role_filtering_enabled():
        logger.info(f"[role-filter] Off ({ROLE_FILTERING_ENV}=false)")
        return None
    if not scope_satisfied(ROLES_SCOPE, configured_scopes):
        logger.warning(
            f"[role-filter] Off: add {ROLES_SCOPE} to OKTA_SCOPES (and grant it to the Okta app) to show each "
            "user only the tools their admin roles allow"
        )
        return None
    middleware = RoleFilterMiddleware()
    server.add_middleware(middleware)
    _ACTIVE = middleware
    logger.info(f"[role-filter] On; role cache TTL {middleware.role_filter.cache.ttl}s")
    return middleware


def active_role_filter() -> RoleFilterMiddleware | None:
    return _ACTIVE
