# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2026-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Unit tests for OktaAuthManager."""

from __future__ import annotations

import json
import time
from unittest.mock import AsyncMock, MagicMock, patch

import jwt
import keyring.errors
import pytest
import requests

from okta_mcp_server.utils.auth.auth_manager import OktaAuthError, OktaAuthManager


@pytest.fixture(autouse=True)
def _okta_env(monkeypatch):
    monkeypatch.setenv("OKTA_ORG_URL", "https://test.okta.com")
    monkeypatch.setenv("OKTA_CLIENT_ID", "test-client-id")
    monkeypatch.delenv("OKTA_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("OKTA_KEY_ID", raising=False)
    monkeypatch.delenv("OKTA_SCOPES", raising=False)


def _jwt_with_exp(exp_offset_seconds: int) -> str:
    return jwt.encode({"exp": int(time.time()) + exp_offset_seconds}, "test-secret", algorithm="HS256")


def _jwt_without_exp() -> str:
    return jwt.encode({"sub": "x"}, "test-secret", algorithm="HS256")


def _keyring_returns(api_token=None, refresh_token=None):
    def _side_effect(_service, key):
        if key == "api_token":
            return api_token
        if key == "refresh_token":
            return refresh_token
        return None

    return _side_effect


class TestIsValidToken:
    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_cold_start_with_valid_cached_jwt_skips_auth(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(api_token=_jwt_with_exp(3600))
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock()) as mock_refresh,
        ):
            result = await manager.is_valid_token()
        assert result is True
        mock_auth.assert_not_called()
        mock_refresh.assert_not_called()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_expired_jwt_with_refresh_token_uses_refresh(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(
            api_token=_jwt_with_exp(-60), refresh_token="refresh-abc"
        )
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock(return_value=True)) as mock_refresh,
        ):
            result = await manager.is_valid_token()
        assert result is True
        mock_refresh.assert_called_once()
        mock_auth.assert_not_called()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_expired_jwt_without_refresh_token_invokes_authenticate(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(api_token=_jwt_with_exp(-60), refresh_token=None)
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock(return_value=False)) as mock_refresh,
        ):
            await manager.is_valid_token()
        mock_refresh.assert_called_once()
        mock_auth.assert_awaited_once()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_expired_jwt_with_failed_refresh_invokes_authenticate(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(
            api_token=_jwt_with_exp(-60), refresh_token="refresh-abc"
        )
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock(return_value=False)) as mock_refresh,
        ):
            await manager.is_valid_token()
        mock_refresh.assert_called_once()
        mock_auth.assert_awaited_once()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_no_cached_token_triggers_device_flow(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(api_token=None, refresh_token=None)
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock(return_value=False)) as mock_refresh,
        ):
            await manager.is_valid_token()
        mock_refresh.assert_called_once()
        mock_auth.assert_awaited_once()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_opaque_token_falls_through_to_refresh(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(
            api_token="opaque-abc-123", refresh_token="refresh-abc"
        )
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()),
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock(return_value=True)) as mock_refresh,
        ):
            await manager.is_valid_token()
        mock_refresh.assert_called_once()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_malformed_jwt_falls_through_to_refresh(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(api_token="a.b.c", refresh_token="refresh-abc")
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()),
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock(return_value=True)) as mock_refresh,
        ):
            await manager.is_valid_token()
        mock_refresh.assert_called_once()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_jwt_without_exp_claim_falls_through(self, mock_keyring):
        mock_keyring.get_password.side_effect = _keyring_returns(
            api_token=_jwt_without_exp(), refresh_token="refresh-abc"
        )
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()),
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock(return_value=True)) as mock_refresh,
        ):
            await manager.is_valid_token()
        mock_refresh.assert_called_once()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_browserless_with_valid_cached_jwt_skips_auth(self, mock_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_PRIVATE_KEY", "fake-key")
        monkeypatch.setenv("OKTA_KEY_ID", "fake-kid")
        mock_keyring.get_password.side_effect = _keyring_returns(api_token=_jwt_with_exp(3600))
        manager = OktaAuthManager()
        assert manager.use_browserless_auth is True
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock()) as mock_refresh,
        ):
            result = await manager.is_valid_token()
        assert result is True
        mock_auth.assert_not_called()
        mock_refresh.assert_not_called()

    @pytest.mark.asyncio
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    async def test_browserless_with_expired_jwt_reauths_without_refresh(self, mock_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_PRIVATE_KEY", "fake-key")
        monkeypatch.setenv("OKTA_KEY_ID", "fake-kid")
        mock_keyring.get_password.side_effect = _keyring_returns(api_token=_jwt_with_exp(-60))
        manager = OktaAuthManager()
        assert manager.use_browserless_auth is True
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock()) as mock_refresh,
        ):
            await manager.is_valid_token()
        mock_auth.assert_awaited_once()
        mock_refresh.assert_not_called()


class TestTokenIsUnexpired:
    @patch("okta_mcp_server.utils.auth.auth_manager.time.time")
    def test_token_expiring_within_safety_margin_is_treated_as_expired(self, mock_time):
        mock_time.return_value = 1_000_000.0
        token = jwt.encode({"exp": 1_000_030}, "test-secret", algorithm="HS256")
        assert OktaAuthManager._token_is_unexpired(token) is False

    @patch("okta_mcp_server.utils.auth.auth_manager.time.time")
    def test_token_expiring_outside_safety_margin_is_valid(self, mock_time):
        mock_time.return_value = 1_000_000.0
        token = jwt.encode({"exp": 1_000_090}, "test-secret", algorithm="HS256")
        assert OktaAuthManager._token_is_unexpired(token) is True

    def test_empty_string_returns_false(self):
        assert OktaAuthManager._token_is_unexpired("") is False


class TestClearTokens:
    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    def test_swallows_password_delete_errors(self, mock_keyring):
        mock_keyring.delete_password.side_effect = keyring.errors.PasswordDeleteError("missing")
        mock_keyring.backend.errors.KeyringError = keyring.errors.KeyringError
        OktaAuthManager().clear_tokens()
        assert mock_keyring.delete_password.call_count == 2

    @patch("okta_mcp_server.utils.auth.auth_manager.keyring")
    def test_success_path(self, mock_keyring):
        mock_keyring.delete_password.return_value = None
        mock_keyring.backend.errors.KeyringError = keyring.errors.KeyringError
        OktaAuthManager().clear_tokens()
        assert mock_keyring.delete_password.call_count == 2


# --- shared in-memory keyring -------------------------------------------------


class _MemoryKeyring:
    """A dict-backed keyring, shared like the real one between "processes"."""

    def __init__(self, **entries: str):
        self.store: dict[str, str] = dict(entries)

    def get_password(self, _service: str, key: str) -> str | None:
        return self.store.get(key)

    def set_password(self, _service: str, key: str, value: str) -> None:
        self.store[key] = value


def _jwt(exp_offset_seconds: int = 3600, scp: list[str] | None = None) -> str:
    claims: dict = {"exp": int(time.time()) + exp_offset_seconds, "uid": "00u1"}
    if scp is not None:
        claims["scp"] = scp
    return jwt.encode(claims, "test-secret-test-secret-test-secret", algorithm="HS256")


@pytest.fixture
def memory_keyring(monkeypatch):
    kr = _MemoryKeyring()
    monkeypatch.setattr("okta_mcp_server.utils.auth.auth_manager.keyring", kr)
    return kr


class TestScopeReauth:
    @pytest.mark.asyncio
    async def test_cached_token_missing_a_newly_configured_scope_signs_in_again(self, memory_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read okta.groups.read")
        memory_keyring.store["api_token"] = _jwt(scp=["openid", "okta.users.read"])
        manager = OktaAuthManager()

        async def sign_in():  # ruff: ignore[unused-async] - replaces an async method
            memory_keyring.store["api_token"] = _jwt(scp=["openid", "okta.users.read", "okta.groups.read"])

        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock(side_effect=sign_in)) as mock_auth,
            patch.object(OktaAuthManager, "refresh_access_token", new=MagicMock()) as mock_refresh,
        ):
            assert await manager.is_valid_token() is True
            assert await manager.is_valid_token() is True
        mock_auth.assert_awaited_once()
        # A refresh keeps the original grant, so it can't add the scope.
        mock_refresh.assert_not_called()

    @pytest.mark.asyncio
    async def test_cached_token_with_every_configured_scope_is_used(self, memory_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read okta.groups.read")
        memory_keyring.store["api_token"] = _jwt(scp=["openid", "okta.groups.read", "okta.users.read"])
        manager = OktaAuthManager()
        with patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth:
            assert await manager.is_valid_token() is True
        mock_auth.assert_not_called()

    @pytest.mark.asyncio
    async def test_scope_okta_will_not_grant_is_asked_for_only_once(self, memory_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read okta.roles.read")
        memory_keyring.store["api_token"] = _jwt(scp=["okta.users.read"])
        manager = OktaAuthManager()
        # Okta issues a token without the scope again.
        with patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth:
            for _ in range(3):
                assert await manager.is_valid_token() is True
        mock_auth.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_a_new_process_does_not_ask_again_for_the_same_scope(self, memory_keyring, monkeypatch):
        """Each stdio session is a new process; the attempt is remembered in the keyring."""
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read okta.roles.read")
        memory_keyring.store["api_token"] = _jwt(scp=["okta.users.read"])
        with patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth:
            assert await OktaAuthManager().is_valid_token() is True
            assert await OktaAuthManager().is_valid_token() is True
        mock_auth.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "record",
        [
            {"missing": "okta.roles.read", "at": int(time.time()) - 25 * 3600},
            {"missing": "okta.apps.read", "at": int(time.time())},
            "not json",
        ],
    )
    async def test_an_old_or_different_attempt_does_not_block_signing_in(self, memory_keyring, monkeypatch, record):
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read okta.roles.read")
        memory_keyring.store["api_token"] = _jwt(scp=["okta.users.read"])
        memory_keyring.store["scope_reauth_attempt"] = record if isinstance(record, str) else json.dumps(record)
        with patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth:
            assert await OktaAuthManager().is_valid_token() is True
        mock_auth.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_failed_sign_in_for_scopes_keeps_the_cached_token(self, memory_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read okta.roles.read")
        cached = _jwt(scp=["okta.users.read"])
        memory_keyring.store["api_token"] = cached
        manager = OktaAuthManager()
        with patch.object(OktaAuthManager, "authenticate", new=AsyncMock(side_effect=OktaAuthError("400"))) as auth:
            assert await manager.is_valid_token() is True
            assert await manager.is_valid_token() is True
        auth.assert_awaited_once()
        assert memory_keyring.store["api_token"] == cached

    @pytest.mark.asyncio
    @pytest.mark.parametrize("token", [_jwt(scp=None), "opaque-token"])
    async def test_token_without_a_scope_list_is_not_compared(self, memory_keyring, monkeypatch, token):
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read")
        memory_keyring.store["api_token"] = token
        manager = OktaAuthManager()
        manager.token_timestamp = int(time.time())
        with patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth:
            assert await manager.is_valid_token() is True
        mock_auth.assert_not_called()

    @pytest.mark.asyncio
    async def test_browserless_token_missing_a_scope_requests_a_new_one(self, memory_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_PRIVATE_KEY", "fake-key")
        monkeypatch.setenv("OKTA_KEY_ID", "fake-kid")
        monkeypatch.setenv("OKTA_SCOPES", "okta.users.read okta.apps.read")
        memory_keyring.store["api_token"] = _jwt(scp=["okta.users.read"])
        manager = OktaAuthManager()
        with patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth:
            await manager.is_valid_token()
        mock_auth.assert_awaited_once()


def _http_response(status: int, body: dict) -> MagicMock:
    resp = MagicMock(status_code=status, text=str(body))
    resp.json.return_value = body
    return resp


class TestConcurrentRefresh:
    @pytest.mark.asyncio
    async def test_refresh_lost_to_another_process_uses_the_token_it_stored(self, memory_keyring):
        memory_keyring.store.update(api_token=_jwt(-120), refresh_token="rt-1")
        fresh = _jwt(3600)
        posts: list[str] = []

        def post(url, headers=None, data=None, timeout=None):
            posts.append(url)
            # Another server process refreshed first: it rotated the refresh
            # token and stored a new access token, so this refresh is rejected.
            memory_keyring.store.update(api_token=fresh, refresh_token="rt-2")
            return _http_response(400, {"error": "invalid_grant"})

        manager = OktaAuthManager()
        with (
            patch("okta_mcp_server.utils.auth.auth_manager.requests.post", side_effect=post),
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
        ):
            assert await manager.is_valid_token() is True

        mock_auth.assert_not_called()
        assert posts == ["https://test.okta.com/oauth2/v1/token"]
        assert not any("device/authorize" in u for u in posts)
        assert memory_keyring.store["api_token"] == fresh

    @pytest.mark.asyncio
    async def test_failed_refresh_with_nothing_new_in_the_keyring_signs_in(self, memory_keyring):
        memory_keyring.store.update(api_token=_jwt(-120), refresh_token="rt-1")
        manager = OktaAuthManager()
        with (
            patch(
                "okta_mcp_server.utils.auth.auth_manager.requests.post",
                return_value=_http_response(400, {"error": "invalid_grant"}),
            ),
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock()) as mock_auth,
        ):
            await manager.is_valid_token()
        mock_auth.assert_awaited_once()


class TestAuthFailuresDoNotExit:
    def test_device_authorization_failure_raises(self, memory_keyring):
        manager = OktaAuthManager()
        with (
            patch(
                "okta_mcp_server.utils.auth.auth_manager.requests.post",
                side_effect=requests.ConnectionError("unreachable"),
            ),
            pytest.raises(OktaAuthError, match="device authorization"),
        ):
            manager._initiate_device_authorization()

    @pytest.mark.asyncio
    async def test_browserless_failure_raises(self, memory_keyring, monkeypatch):
        monkeypatch.setenv("OKTA_PRIVATE_KEY", "fake-key")
        monkeypatch.setenv("OKTA_KEY_ID", "fake-kid")
        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "_browserless_authenticate", return_value=None),
            pytest.raises(OktaAuthError, match="Private Key JWT"),
        ):
            await manager.authenticate()

    @pytest.mark.asyncio
    async def test_device_flow_that_does_not_complete_raises(self, memory_keyring):
        manager = OktaAuthManager()
        device = {"verification_uri_complete": "https://test.okta.com/activate?code=X"}
        with (
            patch.object(OktaAuthManager, "_initiate_device_authorization", return_value=device),
            patch.object(OktaAuthManager, "_poll_for_token", return_value=None),
            patch("okta_mcp_server.utils.auth.auth_manager.webbrowser.open"),
            pytest.raises(OktaAuthError),
        ):
            await manager.authenticate()

    @pytest.mark.asyncio
    async def test_tool_calls_get_a_tool_error(self, memory_keyring):
        from fastmcp.exceptions import ToolError

        from okta_mcp_server.utils.client import get_okta_client

        manager = OktaAuthManager()
        with (
            patch.object(OktaAuthManager, "authenticate", new=AsyncMock(side_effect=OktaAuthError("no network"))),
            pytest.raises(ToolError, match="Okta authentication failed: no network"),
        ):
            await get_okta_client(manager)
