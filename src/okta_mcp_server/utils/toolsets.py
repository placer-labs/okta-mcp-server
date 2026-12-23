# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Opt-in toolsets: load only some tool groups.

A toolset is a top-level package under ``okta_mcp_server/tools/`` (``users``,
``groups``, ``customization``...). ``OKTA_MCP_TOOLSETS=users,groups`` keeps
only those groups; unset, every group loads. It runs at startup, before the
scope guard, and the per-user role filter narrows the result further.
"""

from __future__ import annotations

import os
from typing import Any

from loguru import logger

TOOLSETS_ENV = "OKTA_MCP_TOOLSETS"
_TOOLS_PACKAGE = "okta_mcp_server.tools."

#: One per directory under ``okta_mcp_server/tools/``.
TOOLSETS: frozenset[str] = frozenset(
    {
        "api_tokens",
        "applications",
        "authenticators",
        "customization",
        "device_assurance",
        "group_rules",
        "groups",
        "network_zones",
        "policies",
        "roles",
        "system_logs",
        "users",
    }
)

#: Tools disabled by ``OKTA_MCP_TOOLSETS`` at startup.
_TOOLSET_DISABLED: set[str] = set()


def configured_toolsets(raw: str | None = None) -> set[str] | None:
    """Parse ``OKTA_MCP_TOOLSETS``; ``None`` when unset (load everything).

    Raises ``ValueError`` on an unknown name, so a typo fails at startup rather
    than silently hiding a group.
    """
    if raw is None:
        raw = os.environ.get(TOOLSETS_ENV, "")
    names = {n.strip().lower().replace("-", "_") for n in raw.split(",") if n.strip()}
    if not names:
        return None
    unknown = names - TOOLSETS
    if unknown:
        raise ValueError(f"Unknown {TOOLSETS_ENV} value(s) {sorted(unknown)}; choose from {sorted(TOOLSETS)}")
    return names


def toolset_of(tool: Any) -> str | None:
    """The toolset a tool belongs to, from the module that defines it; ``None`` for core tools."""
    module = getattr(getattr(tool, "fn", None), "__module__", "") or ""
    if not module.startswith(_TOOLS_PACKAGE):
        return None
    return module.removeprefix(_TOOLS_PACKAGE).split(".", 1)[0]


def get_toolset_disabled() -> set[str]:
    return set(_TOOLSET_DISABLED)


async def apply_toolsets(server: Any, raw: str | None = None) -> None:
    """Disable every tool outside the configured toolsets. Core tools (``get_scope_status``) stay."""
    global _TOOLSET_DISABLED
    _TOOLSET_DISABLED = set()
    selected = configured_toolsets(raw)
    if selected is None:
        return
    for tool in await server.list_tools():
        group = toolset_of(tool)
        if group is not None and group not in selected:
            _TOOLSET_DISABLED.add(tool.name)
    if _TOOLSET_DISABLED:
        server.disable(names=set(_TOOLSET_DISABLED), components={"tool"})
    logger.info(f"[toolsets] Loading {sorted(selected)}; {len(_TOOLSET_DISABLED)} tools in other toolsets disabled")
