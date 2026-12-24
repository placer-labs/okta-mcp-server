# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Utilities to produce compact summaries of Okta SDK objects.

Okta SDK model objects carry many nested fields (_links, embedded resources,
internal metadata) that balloon MCP tool responses to tens of thousands of
characters.  The helpers here convert SDK objects to slim dictionaries that
retain the fields an LLM actually needs for reasoning while dramatically
reducing token usage.
"""

from __future__ import annotations

import re
from typing import Any


def _obj_to_dict(obj: Any) -> dict[str, Any]:
    """Convert an Okta SDK object to a plain dictionary.

    Tries ``as_dict()`` first (available on most Okta SDK models),
    falls back to ``vars()``, and finally treats the object as already
    a dict.
    """
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "model_dump"):
        # by_alias keys the dump the way the API does (camelCase), matching the
        # field lists below; the snake_case default made them all miss.
        # warnings=False suppresses Pydantic serializer warnings for models that
        # were reconstructed leniently (see okta_compat) and therefore hold raw
        # enum strings / nested dicts instead of typed sub-models.
        return obj.model_dump(by_alias=True, warnings=False)
    if hasattr(obj, "as_dict"):
        return obj.as_dict()
    if hasattr(obj, "__dict__"):
        return vars(obj)
    return {"value": str(obj)}


def _pick(source: dict[str, Any], keys: list[str]) -> dict[str, Any]:
    """Return a new dict containing only *keys* that exist in *source*."""
    return {k: source[k] for k in keys if k in source}


def _snake(key: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", key).lower()


def _sub(source: Any, key: str) -> dict[str, Any]:
    """Return the nested object at *key* (camelCase or snake_case) as a dict, or {}."""
    if not isinstance(source, dict):
        return {}
    value = source.get(key)
    if value is None:
        value = source.get(_snake(key))
    if value is None:
        return {}
    return _obj_to_dict(value)


def _pick_either(source: dict[str, Any], keys: list[str]) -> dict[str, Any]:
    """Like ``_pick`` but also matches the snake_case form; output is keyed by *keys*."""
    out: dict[str, Any] = {}
    for k in keys:
        v = source.get(k)
        if v is None:
            v = source.get(_snake(k))
        if v is not None:
            out[k] = v
    return out


# ── Applications ──────────────────────────────────────────────────────────

_APP_FIELDS = [
    "id",
    "name",
    "label",
    "status",
    "signOnMode",
    "created",
    "lastUpdated",
    "features",
    "accessibility",
]


def summarize_application(app: Any) -> dict[str, Any]:
    """Return a compact summary of an Application object."""
    d = _obj_to_dict(app)
    return _pick(d, _APP_FIELDS)


def summarize_applications(apps: list[Any]) -> list[dict[str, Any]]:
    """Summarize a list of Application objects."""
    return [summarize_application(a) for a in apps]


# Allowlists only: settings.app and credential secrets must never be surfaced.
_APP_VISIBILITY_FIELDS = ["autoLaunch", "autoSubmitToolbar", "hide"]
_APP_OAUTH_SETTINGS_FIELDS = [
    "redirect_uris",
    "post_logout_redirect_uris",
    "grant_types",
    "response_types",
    "application_type",
    "consent_method",
    "issuer_mode",
    "wildcard_redirect",
    "pkce_required",
    "initiate_login_uri",
    "idp_initiated_login",
]
_APP_OAUTH_CREDENTIAL_FIELDS = ["client_id", "token_endpoint_auth_method", "pkce_required", "autoKeyRotation"]
_APP_SIGNING_FIELDS = ["kid", "rotationMode"]
_APP_SAML_SIGN_ON_FIELDS = [
    "ssoAcsUrl",
    "audience",
    "recipient",
    "destination",
    "assertionSigned",
    "responseSigned",
    "signatureAlgorithm",
    "digestAlgorithm",
    "honorForceAuthn",
    "authnContextClassRef",
    "subjectNameIdFormat",
    "idpIssuer",
    "requestCompressed",
    "allowMultipleAcsEndpoints",
]


# EXPRESSION statements carry ``values``; GROUP statements carry the filter pair.
_SAML_ATTRIBUTE_STATEMENT_FIELDS = ["type", "name", "namespace", "values", "filterType", "filterValue"]


def _compact(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, {})}


def _saml_attribute_statements(statements: Any) -> list[dict[str, Any]]:
    """Return SAML attribute statements as plain ``name``/``namespace``/``type``/... dicts.

    Accepts raw API dicts as well as the SDK's ``SamlAttributeStatement`` anyOf
    wrappers. A wrapper whose ``actual_instance`` is empty (what the SDK builds
    when it validates a raw app dict) carries no data and is skipped.
    """
    if not isinstance(statements, list):
        return []
    out: list[dict[str, Any]] = []
    for item in statements:
        d = _obj_to_dict(item)
        if "actual_instance" in d:
            if d["actual_instance"] is None:
                continue
            d = _obj_to_dict(d["actual_instance"])
        picked = _pick_either(d, _SAML_ATTRIBUTE_STATEMENT_FIELDS)
        if picked:
            out.append(picked)
    return out


def summarize_application_detail(app: Any, raw: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return the compact summary plus allowlisted security-relevant settings and credentials.

    ``raw`` is the app's JSON as the API returned it. When given, SAML attribute
    statements are read from it: the SDK's typed Application loses their content
    (it builds empty anyOf wrappers), so the model alone can't supply them.
    """
    d = _obj_to_dict(app)
    result = _pick(d, _APP_FIELDS)

    visibility = _pick_either(_sub(d, "visibility"), _APP_VISIBILITY_FIELDS)
    if visibility:
        result["visibility"] = visibility

    settings = _sub(d, "settings")
    sign_on = _pick_either(_sub(settings, "signOn"), _APP_SAML_SIGN_ON_FIELDS)
    slo_enabled = _sub(_sub(settings, "signOn"), "slo").get("enabled")
    if slo_enabled is not None:
        sign_on["slo"] = {"enabled": slo_enabled}
    statements_source = _sub(_sub(raw, "settings"), "signOn") if isinstance(raw, dict) else _sub(settings, "signOn")
    attribute_statements = _saml_attribute_statements(
        statements_source.get("attributeStatements", statements_source.get("attribute_statements"))
    )
    if attribute_statements:
        sign_on["attributeStatements"] = attribute_statements
    admin_note = _sub(settings, "notes").get("admin")
    settings_out = _compact(
        {
            "oauthClient": _pick_either(_sub(settings, "oauthClient"), _APP_OAUTH_SETTINGS_FIELDS),
            "signOn": sign_on,
            "notes": {"admin": admin_note} if admin_note is not None else None,
        }
    )
    if settings_out:
        result["settings"] = settings_out

    credentials = _sub(d, "credentials")
    credentials_out = _compact(
        {
            "oauthClient": _pick_either(_sub(credentials, "oauthClient"), _APP_OAUTH_CREDENTIAL_FIELDS),
            "signing": _pick_either(_sub(credentials, "signing"), _APP_SIGNING_FIELDS),
        }
    )
    if credentials_out:
        result["credentials"] = credentials_out
    return result


# ── Groups ────────────────────────────────────────────────────────────────

_GROUP_FIELDS = [
    "id",
    "type",
    "profile",
    "created",
    "lastUpdated",
    "lastMembershipUpdated",
    "objectClass",
]


def _pick_alias(d: dict[str, Any], *keys: str) -> Any:
    """Return the first present value across alias / snake_case key variants."""
    for k in keys:
        v = d.get(k)
        if v is not None:
            return v
    return None


def summarize_group(group: Any) -> dict[str, Any]:
    """Return a compact summary of a Group object.

    When the group was fetched with ``expand=stats``, the embedded counts
    are surfaced as ``users_count``, ``apps_count``, and
    ``has_admin_privilege`` so callers can audit groups without separately
    listing members or apps. The SDK's underlying field names use both
    snake_case (Python attr) and camelCase (alias) depending on whether the
    upstream dump used ``by_alias=True``, so both variants are handled.

    Note: the Okta SDK exposes the admin-privilege field as
    ``has_admin_privlege`` (with a missing 'i' — a typo inherited from the
    Okta API spec). It is surfaced here under the corrected key
    ``has_admin_privilege``.
    """
    d = _obj_to_dict(group)
    out = _pick(d, _GROUP_FIELDS)
    embedded = d.get("embedded") or d.get("_embedded")
    if isinstance(embedded, dict):
        stats = embedded.get("stats")
        if isinstance(stats, dict):
            users_count = _pick_alias(stats, "usersCount", "users_count")
            if users_count is not None:
                out["users_count"] = users_count
            apps_count = _pick_alias(stats, "appsCount", "apps_count")
            if apps_count is not None:
                out["apps_count"] = apps_count
            push_count = _pick_alias(stats, "groupPushMappingsCount", "group_push_mappings_count")
            if push_count is not None:
                out["group_push_mappings_count"] = push_count
            has_admin = _pick_alias(stats, "hasAdminPrivlege", "has_admin_privlege")
            if has_admin is not None:
                out["has_admin_privilege"] = has_admin
    return out


def summarize_groups(groups: list[Any]) -> list[dict[str, Any]]:
    """Summarize a list of Group objects."""
    return [summarize_group(g) for g in groups]


# ── Users ─────────────────────────────────────────────────────────────────

_USER_FIELDS = [
    "id",
    "status",
    "created",
    "lastUpdated",
    "profile",
    "type",
]

_USER_PROFILE_FIELDS = [
    "login",
    "email",
    "firstName",
    "lastName",
    "displayName",
    "department",
    "title",
    "organization",
]


def _summarize_profile(profile: Any) -> dict[str, Any]:
    """Return a compact summary of a user profile."""
    d = _obj_to_dict(profile)
    return _pick(d, _USER_PROFILE_FIELDS)


def summarize_user(user: Any) -> dict[str, Any]:
    """Return a compact summary of a User object."""
    d = _obj_to_dict(user)
    result = _pick(d, _USER_FIELDS)
    if "profile" in result and result["profile"] is not None:
        result["profile"] = _summarize_profile(result["profile"])
    return result


def summarize_users(users: list[Any]) -> list[dict[str, Any]]:
    """Summarize a list of User objects."""
    return [summarize_user(u) for u in users]


# ── App assignments and user devices ──────────────────────────────────────

# App profiles hold arbitrary per-app attributes, so they get a wider filter
# than authenticator settings (where keys like tokenLifetimeInMinutes matter).
_PROFILE_SECRET_KEY_RE = re.compile(
    r"secret|password|passwd|passphrase|private|hmac|credential|token|api_?key|access_?key|shared_?key|integration_?key"
    r"|session|cookie|signature",
    re.IGNORECASE,
)

_APP_USER_FIELDS = [
    "id",
    "scope",
    "status",
    "syncState",
    "externalId",
    "created",
    "lastUpdated",
    "statusChanged",
    "lastSync",
]


def summarize_app_user(app_user: Any, include_profile: bool = False) -> dict[str, Any]:
    """Return a user's assignment to an app: who, how (``scope`` USER or GROUP) and its status.

    ``userName`` is the app username Okta sends to the app. The app-specific
    profile (roles, entitlements) is returned only with ``include_profile``, with
    secret-looking keys dropped. Credentials other than the username never are.
    """
    d = _obj_to_dict(app_user)
    result = _pick_either(d, _APP_USER_FIELDS)
    user_name = _pick_either(_sub(d, "credentials"), ["userName"]).get("userName")
    if user_name:
        result["userName"] = user_name
    if include_profile:
        profile = _scrub(_sub(d, "profile"), _PROFILE_SECRET_KEY_RE)
        if profile:
            result["profile"] = profile
    return result


def summarize_app_users(app_users: list[Any]) -> list[dict[str, Any]]:
    return [summarize_app_user(u) for u in app_users]


def summarize_app_group_assignment(assignment: Any) -> dict[str, Any]:
    """Return a group's assignment to an app: the group ID and name, priority and the assignment profile."""
    d = _obj_to_dict(assignment)
    result = _pick_either(d, ["id", "priority", "lastUpdated"])
    group = _sub(d, "_embedded").get("group") or {}
    name = _sub(_obj_to_dict(group), "profile").get("name")
    if name:
        result["groupName"] = name
    profile = _scrub(_sub(d, "profile"), _PROFILE_SECRET_KEY_RE)
    if profile:
        result["profile"] = profile
    return result


def summarize_app_group_assignments(assignments: list[Any]) -> list[dict[str, Any]]:
    return [summarize_app_group_assignment(a) for a in assignments]


_DEVICE_FIELDS = ["id", "status", "created", "lastUpdated"]
# Posture and identity fields only; hardware identifiers (serial number, IMEI,
# MEID, UDID, SID, TPM key hash) are left out.
_DEVICE_PROFILE_FIELDS = [
    "displayName",
    "platform",
    "manufacturer",
    "model",
    "osVersion",
    "registered",
    "managed",
    "secureHardwarePresent",
    "diskEncryptionType",
    "integrityJailbreak",
]


def summarize_user_device(user_device: Any) -> dict[str, Any]:
    """Return a device enrolled by a user: the device's identity, status and posture, plus when the user enrolled it."""
    d = _obj_to_dict(user_device)
    device = _sub(d, "device")
    result = _pick_either(device, _DEVICE_FIELDS)
    result.update(_pick_either(_sub(device, "profile"), _DEVICE_PROFILE_FIELDS))
    enrolled = d.get("created")
    if enrolled is not None:
        result["enrolledAt"] = enrolled
    return result


def summarize_user_devices(user_devices: list[Any]) -> list[dict[str, Any]]:
    return [summarize_user_device(u) for u in user_devices]


# ── System Logs ───────────────────────────────────────────────────────────

_LOG_FIELDS = [
    "published",
    "eventType",
    "severity",
    "displayMessage",
    "outcome",
]

_LOG_ACTOR_FIELDS = ["id", "type", "displayName", "alternateId"]
_LOG_TARGET_FIELDS = ["id", "type", "displayName", "alternateId"]
_LOG_GEO_FIELDS = ["country", "state", "city"]
_LOG_SECURITY_CONTEXT_FIELDS = ["asNumber", "asOrg", "isp", "isProxy"]


_MAX_UA_LEN = 256


def _summarize_log_client(d: dict[str, Any]) -> dict[str, Any]:
    client = _sub(d, "client")
    out = _pick_either(client, ["ipAddress", "zone"])
    geo = _pick_either(_sub(client, "geographicalContext"), _LOG_GEO_FIELDS)
    if geo:
        out["geographicalContext"] = geo
    raw_ua = _pick_either(_sub(client, "userAgent"), ["rawUserAgent"])
    if isinstance(raw_ua.get("rawUserAgent"), str):
        # Caller-controlled; cap it so it can't carry a long injected payload.
        raw_ua["rawUserAgent"] = raw_ua["rawUserAgent"][:_MAX_UA_LEN]
    if raw_ua:
        out["userAgent"] = raw_ua
    return out


def summarize_log(log: Any) -> dict[str, Any]:
    """Return a compact summary of a LogEvent object."""
    d = _obj_to_dict(log)
    result = _pick(d, _LOG_FIELDS)
    # Slim down actor
    if "actor" in d and d["actor"] is not None:
        actor = _obj_to_dict(d["actor"])
        result["actor"] = _pick(actor, _LOG_ACTOR_FIELDS)
    # Slim down targets
    if "target" in d and d["target"] is not None:
        targets = d["target"]
        if isinstance(targets, list):
            result["target"] = [_pick(_obj_to_dict(t), _LOG_TARGET_FIELDS) for t in targets]
        else:
            result["target"] = _obj_to_dict(targets)
    client = _summarize_log_client(d)
    if client:
        result["client"] = client
    security_context = _pick_either(_sub(d, "securityContext"), _LOG_SECURITY_CONTEXT_FIELDS)
    if security_context:
        result["securityContext"] = security_context
    return result


def summarize_logs(logs: list[Any]) -> list[dict[str, Any]]:
    """Summarize a list of LogEvent objects."""
    return [summarize_log(log) for log in logs]


# ── Policies ──────────────────────────────────────────────────────────────

_POLICY_FIELDS = [
    "id",
    "name",
    "type",
    "status",
    "description",
    "priority",
    "created",
    "lastUpdated",
    "conditions",
    "settings",
    "system",
]

_POLICY_RULE_FIELDS = [
    "id",
    "name",
    "type",
    "status",
    "priority",
    "created",
    "lastUpdated",
    "conditions",
    "actions",
    "system",
]


def summarize_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Return a compact summary of a Policy dict (already from as_dict())."""
    if not isinstance(policy, dict):
        policy = _obj_to_dict(policy)
    return _pick(policy, _POLICY_FIELDS)


def summarize_policies(policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Summarize a list of Policy dicts."""
    return [summarize_policy(p) for p in policies]


def summarize_policy_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Return a compact summary of a PolicyRule dict."""
    if not isinstance(rule, dict):
        rule = _obj_to_dict(rule)
    return _pick(rule, _POLICY_RULE_FIELDS)


def summarize_policy_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Summarize a list of PolicyRule dicts."""
    return [summarize_policy_rule(r) for r in rules]


# ── Group Rules ──────────────────────────────────────────────
_GROUP_RULE_FIELDS = [
    "id",
    "name",
    "type",
    "status",
    "created",
    "lastUpdated",
    "conditions",
    "actions",
]


def summarize_group_rule(rule: Any) -> dict[str, Any]:
    """Return a compact summary of a GroupRule dict."""
    if not isinstance(rule, dict):
        rule = _obj_to_dict(rule)
    return _pick(rule, _GROUP_RULE_FIELDS)


def summarize_group_rules(rules: list[Any]) -> list[dict[str, Any]]:
    """Summarize a list of GroupRule dicts."""
    return [summarize_group_rule(r) for r in rules]


# ── Device Assurance ──────────────────────────────────────────

_DEVICE_ASSURANCE_DROP_KEYS = {"_links", "links"}


def summarize_device_assurance_policy(policy: Any) -> dict[str, Any]:
    """Return a device assurance policy without its HAL link metadata.

    Every other field is kept: the set of compliance attributes differs per platform
    and grows with the SDK, so an allow-list here would silently hide new checks.
    """
    if not isinstance(policy, dict):
        # to_dict() omits unset fields, so an absent attribute reads as
        # "not configured"; a full model dump would spell out every null.
        policy = policy.to_dict() if hasattr(policy, "to_dict") else _obj_to_dict(policy)
    return {k: v for k, v in policy.items() if k not in _DEVICE_ASSURANCE_DROP_KEYS}


def summarize_device_assurance_policies(policies: list[Any]) -> list[dict[str, Any]]:
    """Summarize a list of device assurance policies."""
    return [summarize_device_assurance_policy(p) for p in policies]


# ── API tokens ────────────────────────────────────────────────

_API_TOKEN_FIELDS = [
    "id",
    "name",
    "userId",
    "clientName",
    "created",
    "lastUpdated",
    "expiresAt",
    "network",
    "tokenWindow",
]


def summarize_api_token(token: Any) -> dict[str, Any]:
    """Return API token metadata. The API never returns token values; this allowlist keeps it that way."""
    return _pick_either(_obj_to_dict(token), _API_TOKEN_FIELDS)


def summarize_api_tokens(tokens: list[Any]) -> list[dict[str, Any]]:
    return [summarize_api_token(t) for t in tokens]


# ── Authenticators ────────────────────────────────────────────

_AUTHENTICATOR_FIELDS = ["id", "key", "name", "status", "type", "created", "lastUpdated"]
_SECRET_KEY_RE = re.compile(r"secret|password|private|hmac|credential|integration_?key|api_?key", re.IGNORECASE)


def _scrub(value: Any, pattern: re.Pattern[str] = _SECRET_KEY_RE) -> Any:
    """Recursively drop keys that match ``pattern`` (default: keys that look like secrets)."""
    if isinstance(value, dict):
        return {k: _scrub(v, pattern) for k, v in value.items() if not pattern.search(str(k))}
    if isinstance(value, list):
        return [_scrub(v, pattern) for v in value]
    if hasattr(value, "model_dump"):
        return _scrub(_obj_to_dict(value), pattern)
    return value


def summarize_authenticator(authenticator: Any) -> dict[str, Any]:
    """Return an authenticator's identity, status and settings; provider configuration (Duo keys etc.) is omitted."""
    d = _obj_to_dict(authenticator)
    result = _pick_either(d, _AUTHENTICATOR_FIELDS)
    settings = _sub(d, "settings")
    if settings:
        result["settings"] = _scrub(settings)
    provider_type = _sub(d, "provider").get("type")
    if provider_type is not None:
        result["provider"] = {"type": provider_type}
    return result


def summarize_authenticators(authenticators: list[Any]) -> list[dict[str, Any]]:
    return [summarize_authenticator(a) for a in authenticators]


# ── Admin roles ───────────────────────────────────────────────

_ROLE_FIELDS = ["id", "type", "label", "assignmentType", "status", "role", "resource-set", "created", "lastUpdated"]


def summarize_role(role: Any) -> dict[str, Any]:
    """Return a role assignment, unwrapping the SDK's oneOf (StandardRole | CustomRole) container."""
    inner: Any | None = getattr(role, "actual_instance", None)
    d = _obj_to_dict(inner if inner is not None else role)
    out = _pick_either(d, _ROLE_FIELDS)
    if "resource-set" not in out and d.get("resource_set") is not None:
        out["resource-set"] = d["resource_set"]
    return out


def summarize_roles(roles: list[Any]) -> list[dict[str, Any]]:
    return [summarize_role(r) for r in roles]


# ── Network zones ─────────────────────────────────────────────

_NETWORK_ZONE_FIELDS = [
    "id",
    "name",
    "type",
    "status",
    "usage",
    "system",
    "created",
    "lastUpdated",
    "gateways",
    "proxies",
    "proxyType",
    "locations",
    "asns",
    "ipServiceCategories",
]


def summarize_network_zone(zone: Any) -> dict[str, Any]:
    """Return a zone's definition (IP ranges, locations, ASNs), unwrapping the SDK's per-type subclass."""
    inner: Any | None = getattr(zone, "actual_instance", None)
    return _pick_either(_obj_to_dict(inner if inner is not None else zone), _NETWORK_ZONE_FIELDS)


def summarize_network_zones(zones: list[Any]) -> list[dict[str, Any]]:
    return [summarize_network_zone(z) for z in zones]


# ── User factors ──────────────────────────────────────────────

_USER_FACTOR_FIELDS = ["id", "factorType", "provider", "vendorName", "status", "created", "lastUpdated"]


def summarize_user_factor(factor: Any) -> dict[str, Any]:
    """Return a factor enrollment's type and status; the profile (phone number, email, device details) is omitted."""
    inner: Any | None = getattr(factor, "actual_instance", None)
    return _pick_either(_obj_to_dict(inner if inner is not None else factor), _USER_FACTOR_FIELDS)


def summarize_user_factors(factors: list[Any]) -> list[dict[str, Any]]:
    return [summarize_user_factor(f) for f in factors]


# ── Custom admin roles ────────────────────────────────────────

_CUSTOM_ROLE_FIELDS = ["id", "label", "description", "created", "lastUpdated"]
_PERMISSION_FIELDS = ["label", "conditions"]


def summarize_custom_role(role: Any, permissions: list[Any] | None = None) -> dict[str, Any]:
    out = _pick_either(_obj_to_dict(role), _CUSTOM_ROLE_FIELDS)
    if permissions is not None:
        out["permissions"] = [_pick_either(_obj_to_dict(p), _PERMISSION_FIELDS) for p in permissions]
    return out
