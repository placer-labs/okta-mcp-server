# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for the Okta SDK leniency shim (okta_compat).

These reproduce field-validation failures that abort a whole listing response
when a single record violates the SDK's strict generated models, for example:

1. SAML apps missing required ``settings.signOn.*`` fields.
2. Browser-plugin apps whose ``name`` is outside the SDK's hard-coded enum.
3. Policies and policy rules carrying values the SDK's enums or types don't
   allow (IdP discovery ``OKTA`` provider, null ``userType`` lists,
   ``smart_card_idp`` authenticators, scalar ``_embedded`` values).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from okta_mcp_server.utils.okta_compat import apply_okta_sdk_leniency
from okta_mcp_server.utils.summarize import summarize_applications

# A healthy app the SDK parses without help.
_GOOD_APP = {
    "id": "0oagood",
    "name": "oidc_client",
    "label": "Healthy App",
    "status": "ACTIVE",
    "signOnMode": "AUTO_LOGIN",
    "created": "2020-01-01T00:00:00.000Z",
    "lastUpdated": "2021-01-01T00:00:00.000Z",
}

# SAML app missing the fields the SDK marks required on settings.signOn.
_BAD_SAML_APP = {
    "id": "0oasaml",
    "name": "saml_app",
    "label": "SAML App",
    "status": "ACTIVE",
    "signOnMode": "SAML_2_0",
    "settings": {"signOn": {"defaultRelayState": ""}},
}

# Browser-plugin app with a name outside the SDK's template enum and no app fields.
_BAD_BROWSER_PLUGIN_APP = {
    "id": "0oabp",
    "name": "hellosign_hellofax",
    "label": "HelloSign",
    "status": "ACTIVE",
    "signOnMode": "BROWSER_PLUGIN",
    "settings": {"app": {}},
}


@pytest.fixture
def deserializer():
    """An ApiClient instance with the leniency patch applied.

    ``ApiClient.__init__`` requires a full Configuration, but ``deserialize`` and
    the patched ``__deserialize_model`` do not touch instance state, so we build
    the instance without running ``__init__``.
    """
    apply_okta_sdk_leniency()
    from okta.api_client import ApiClient

    return ApiClient.__new__(ApiClient)


def _deserialize_app_list(client, apps):
    return client.deserialize(json.dumps(apps), "List[Application]")


def test_strict_browser_plugin_app_aborts_without_patch():
    """Sanity check: without the shim the browser-plugin app raises ValidationError.

    okta 3.4.6 relaxed the SAML ``settings.signOn`` fields, but the browser-plugin
    ``name`` enum is still strict, so the shim is still needed.
    """
    from okta.models.application import Application

    with pytest.raises(Exception, match="BrowserPluginApplication"):
        Application.from_dict(_BAD_BROWSER_PLUGIN_APP)


def test_bad_saml_app_survives_deserialization(deserializer):
    result = _deserialize_app_list(deserializer, [_GOOD_APP, _BAD_SAML_APP])

    assert len(result) == 2
    assert type(result[0]).__name__ == "AutoLoginApplication"
    # The offending app comes back as its correct concrete type, not dropped.
    assert type(result[1]).__name__ == "SamlApplication"
    assert result[1].id == "0oasaml"


def test_bad_browser_plugin_app_survives_deserialization(deserializer):
    result = _deserialize_app_list(deserializer, [_GOOD_APP, _BAD_BROWSER_PLUGIN_APP])

    assert len(result) == 2
    assert type(result[1]).__name__ == "BrowserPluginApplication"
    assert result[1].id == "0oabp"


def test_full_list_summarizes_cleanly(deserializer):
    """The end-to-end path the MCP tools use: deserialize then summarize."""
    result = _deserialize_app_list(deserializer, [_GOOD_APP, _BAD_SAML_APP, _BAD_BROWSER_PLUGIN_APP])
    summaries = summarize_applications(result)

    assert len(summaries) == 3
    ids = {s["id"] for s in summaries}
    assert ids == {"0oagood", "0oasaml", "0oabp"}
    # No exception raised and every app retained its identity fields.
    for summary in summaries:
        assert summary["id"]
        assert summary["name"]


def test_patch_is_idempotent():
    """Calling apply twice must not double-wrap the deserializer."""
    apply_okta_sdk_leniency()
    from okta.api_client import ApiClient

    first = ApiClient._ApiClient__deserialize_model
    apply_okta_sdk_leniency()
    second = ApiClient._ApiClient__deserialize_model
    assert first is second


_STANDARD_ROLE = {"id": "ra1", "type": "SUPER_ADMIN", "label": "Super Administrator", "assignmentType": "CLIENT"}
_CUSTOM_ROLE = {"id": "ra2", "type": "CUSTOM", "label": "Helpdesk", "role": "cr0", "resource-set": "iam0"}


def test_ambiguous_one_of_roles_resolve_to_a_concrete_schema(deserializer):
    roles = deserializer.deserialize(
        json.dumps([_STANDARD_ROLE, _CUSTOM_ROLE]), "List[ListRolesForClient200ResponseInner]"
    )

    standard, custom = (r.actual_instance for r in roles)
    assert type(standard).__name__ == "StandardRole"
    assert standard.label == "Super Administrator"
    assert type(custom).__name__ == "CustomRole"
    assert custom.resource_set == "iam0"


# Policy rules whose platform condition targets LINUX or CHROMEOS: the Okta API
# returns them, but okta 3.4.7's PolicyPlatformOperatingSystemType enum only lists
# ANDROID, ANY, IOS, OSX, OTHER and WINDOWS (okta/okta-mcp-server#125, #136). The
# leniency shim already covers this, so no model-specific workaround is needed.
_LINUX_POLICY_RULE = {
    "id": "0pr1",
    "name": "Linux desktops",
    "type": "ACCESS_POLICY",
    "status": "ACTIVE",
    "priority": 1,
    "system": False,
    "conditions": {
        "platform": {
            "include": [
                {"type": "DESKTOP", "os": {"type": "LINUX"}},
                {"type": "DESKTOP", "os": {"type": "CHROMEOS"}},
            ],
            "exclude": [],
        }
    },
    "actions": {"appSignOn": {"access": "ALLOW"}},
}


def test_strict_policy_rule_with_linux_platform_fails_without_patch():
    from okta.models.policy_rule import PolicyRule

    with pytest.raises(Exception, match="WINDOWS"):
        PolicyRule.from_dict(_LINUX_POLICY_RULE)


@pytest.mark.parametrize("type_name", ["List[PolicyRule]", "PolicyRule"])
def test_policy_rule_with_linux_platform_survives_deserialization(deserializer, type_name):
    from okta_mcp_server.utils.summarize import summarize_policy_rule

    payload = [_LINUX_POLICY_RULE] if type_name.startswith("List") else _LINUX_POLICY_RULE
    result = deserializer.deserialize(json.dumps(payload), type_name)
    rule = result[0] if isinstance(result, list) else result

    assert type(rule).__name__ == "AccessPolicyRule"
    summary = summarize_policy_rule(rule)
    os_types = [entry["os"]["type"] for entry in summary["conditions"]["platform"]["include"]]
    assert os_types == ["LINUX", "CHROMEOS"]


# Regression fixtures for SDK models stricter than the API. Every fixture is
# synthetic (example.invalid hosts, fake IDs); most come from okta/okta-mcp-server#107.
# Each case pairs the strict failure with the lenient read path the tools use:
# ApiClient.deserialize(List[...]) followed by the matching summarize_* helper.
_FIXTURES = Path(__file__).parent / "fixtures" / "okta_compat"


def _fixture(name: str) -> dict:
    return json.loads((_FIXTURES / f"{name}.json").read_text())


def _summarize_listed(deserializer, payloads, list_type, summarize):
    """Deserialize *payloads* as one listing page and summarize it like the tools do."""
    from okta_mcp_server.utils.summarize import _obj_to_dict

    items = deserializer.deserialize(json.dumps(payloads), list_type)
    assert len(items) == len(payloads)
    return items, summarize([_obj_to_dict(item) for item in items])


def test_idp_discovery_rule_with_okta_provider_fails_strictly():
    """okta/okta-mcp-server#144: IdentityProviderType has no OKTA member."""
    from okta.models.policy_rule import PolicyRule

    with pytest.raises(Exception, match="input_value='OKTA'"):
        PolicyRule.from_dict(_fixture("idp_discovery_rule_okta_provider"))


def test_idp_discovery_rule_with_okta_provider_lists(deserializer):
    from okta_mcp_server.utils.summarize import summarize_policy_rules

    items, summaries = _summarize_listed(
        deserializer,
        [_fixture("idp_discovery_rule_okta_provider"), _LINUX_POLICY_RULE],
        "List[PolicyRule]",
        summarize_policy_rules,
    )

    assert type(items[0]).__name__ == "IdpDiscoveryPolicyRule"
    assert summaries[0]["id"] == "0pr000000000000000000"
    assert summaries[0]["actions"]["idp"]["providers"] == [{"type": "OKTA"}]
    assert summaries[1]["id"] == "0pr1"


def test_rule_with_null_user_type_fails_strictly():
    """okta/okta-mcp-server#106: UserTypeCondition requires lists where Okta sends null."""
    from okta.models.policy_rule import PolicyRule

    with pytest.raises(Exception, match="UserTypeCondition"):
        PolicyRule.from_dict(_fixture("access_policy_rule_null_user_type"))


def test_rule_with_null_user_type_lists(deserializer):
    from okta_mcp_server.utils.summarize import summarize_policy_rules

    _, summaries = _summarize_listed(
        deserializer,
        [_fixture("access_policy_rule_null_user_type"), _fixture("access_policy_rule_empty_user_type")],
        "List[PolicyRule]",
        summarize_policy_rules,
    )

    assert summaries[0]["conditions"]["userType"] == {"exclude": None, "include": None}
    assert summaries[0]["conditions"]["people"]["groups"]["include"] == ["00g000000000000000000"]
    # Control: explicit lists parse strictly and keep [] distinct from null.
    assert summaries[1]["conditions"]["userType"] == {"exclude": [], "include": ["otyp00000000000000000"]}


def test_empty_user_type_control_parses_strictly():
    from okta.models.policy_rule import PolicyRule

    rule = PolicyRule.from_dict(_fixture("access_policy_rule_empty_user_type"))
    assert rule is not None
    assert rule.to_dict()["conditions"]["userType"]["exclude"] == []


@pytest.mark.parametrize(
    "fixture_name", ["mfa_enroll_policy_smart_card_idp", "mfa_enroll_policy_future_authenticator"]
)
def test_mfa_enroll_policy_with_unlisted_authenticator_fails_strictly(fixture_name):
    """okta/okta-mcp-server#101: the authenticator key enum lacks smart_card_idp (and future keys)."""
    from okta.models.policy import Policy

    with pytest.raises(Exception, match="AuthenticatorEnrollmentPolicyAuthenticatorSettings"):
        Policy.from_dict(_fixture(fixture_name))


def test_mfa_enroll_policies_with_unlisted_authenticators_list(deserializer):
    from okta_mcp_server.utils.summarize import summarize_policies

    items, summaries = _summarize_listed(
        deserializer,
        [_fixture("mfa_enroll_policy_smart_card_idp"), _fixture("mfa_enroll_policy_future_authenticator")],
        "List[Policy]",
        summarize_policies,
    )

    assert {type(item).__name__ for item in items} == {"AuthenticatorEnrollmentPolicy"}
    keys = [[a["key"] for a in s["settings"]["authenticators"]] for s in summaries]
    assert keys == [["okta_password", "smart_card_idp"], ["some_future_authenticator"]]


def test_access_policy_with_scalar_embedded_fails_strictly():
    """okta/okta-mcp-server#100: Policy._embedded expects dict values; Okta sends resourceType as a string."""
    from okta.models.policy import Policy

    with pytest.raises(Exception, match=r"_embedded\.resourceType"):
        Policy.from_dict(_fixture("access_policy_scalar_embedded"))


def test_access_policy_with_scalar_embedded_lists(deserializer):
    from okta_mcp_server.utils.summarize import summarize_policies

    items, summaries = _summarize_listed(
        deserializer,
        [_fixture("access_policy_scalar_embedded"), _fixture("access_policy_nested_embedded")],
        "List[Policy]",
        summarize_policies,
    )

    assert [type(item).__name__ for item in items] == ["AccessPolicy", "AccessPolicy"]
    assert [s["id"] for s in summaries] == ["rst000000000000000000", "rst000000000000000001"]
    assert summaries[0]["name"] == "Example Access Policy"


def test_nested_embedded_control_parses_strictly():
    from okta.models.policy import Policy

    policy = Policy.from_dict(_fixture("access_policy_nested_embedded"))
    assert policy is not None
    assert policy.embedded == {"mappings": {"type": "APP", "id": "0oa000000000000000000"}}


@pytest.mark.parametrize(
    "fixture_name",
    [
        "saml_app_signon_missing_four_booleans",
        "saml_app_signon_missing_all_five_booleans",
        "saml_app_signon_explicit_null_booleans",
    ],
)
def test_saml_app_with_unset_sign_on_booleans_reports_them_as_absent(deserializer, fixture_name):
    """Unset signing flags stay absent in the detail summary; they never read as False."""
    from okta_mcp_server.utils.summarize import summarize_application_detail

    (app,) = _deserialize_app_list(deserializer, [_fixture(fixture_name)])
    sign_on = summarize_application_detail(app)["settings"]["signOn"]

    assert type(app).__name__ == "SamlApplication"
    assert sign_on["ssoAcsUrl"] == "https://sso.example.invalid/saml/acs"
    for flag in ("assertionSigned", "responseSigned", "requestCompressed", "allowMultipleAcsEndpoints"):
        assert flag not in sign_on


def test_saml_app_with_populated_sign_on_booleans_keeps_them(deserializer):
    from okta_mcp_server.utils.summarize import summarize_application_detail

    (app,) = _deserialize_app_list(deserializer, [_fixture("saml_app_signon_fully_populated")])
    sign_on = summarize_application_detail(app)["settings"]["signOn"]

    assert sign_on["assertionSigned"] is True
    assert sign_on["responseSigned"] is True
    assert sign_on["honorForceAuthn"] is True
    assert sign_on["allowMultipleAcsEndpoints"] is False
    assert sign_on["requestCompressed"] is False
