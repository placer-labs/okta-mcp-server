# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

# This module handles the authentication flow for Okta using the Device Authorization Grant.
# It initiates the device authorization, polls for the access token, and manages the Okta API token lifecycle.

import json
import os
import sys
import time
import webbrowser
from dataclasses import dataclass, field

import jwt
import keyring
import keyring.backend
import requests
from loguru import logger

SERVICE_NAME = "OktaAuthManager"
# Treat JWTs this close to expiry as expired, to absorb clock skew.
_TOKEN_EXPIRY_SAFETY_MARGIN_SECONDS = 60
_HTTP_TIMEOUT_SECONDS = 30
# Keyring entry recording the last sign-in tried for scopes missing from the
# cached token, so new server processes (each stdio session is one) don't
# prompt again for a scope Okta won't grant.
_SCOPE_REAUTH_KEY = "scope_reauth_attempt"
_SCOPE_REAUTH_RETRY_SECONDS = 24 * 3600


class OktaAuthError(Exception):
    """Authentication with Okta failed.

    Raised from paths a tool call can reach, so the failure reaches the client
    as a tool error instead of ending the server process.
    """


def token_claims(raw: str | None) -> dict:
    """The claims of a JWT access token, unverified; ``{}`` for an opaque or malformed token."""
    if not raw:
        return {}
    try:
        claims = jwt.decode(raw, options={"verify_signature": False})
    except jwt.PyJWTError:
        return {}
    return claims if isinstance(claims, dict) else {}


def scopes_from_claims(claims: dict) -> frozenset[str] | None:
    """The token's granted scopes (``scp``), or ``None`` when the token doesn't say."""
    scp = claims.get("scp")
    return frozenset(scp) if isinstance(scp, list) else None


def token_scopes(raw: str | None) -> frozenset[str] | None:
    """The scopes granted to a JWT access token, or ``None`` when they can't be read."""
    return scopes_from_claims(token_claims(raw))


@dataclass
class OktaAuthManager:
    """Manages Okta configuration, authentication, and token state."""

    org_url: str | None = field(init=False)
    client_id: str | None = field(init=False)
    token_timestamp: int = 0
    scopes: str = "openid profile email offline_access"
    private_key: str | None = field(init=False, default=None)
    key_id: str | None = field(init=False, default=None)
    use_browserless_auth: bool = field(init=False, default=False)
    # Set once a re-authentication for scopes missing from the cached token has
    # been tried, so a scope Okta won't grant can't cause a loop of sign-ins.
    scope_reauth_attempted: bool = field(init=False, default=False)

    # TODO: Implement a way to set scopes dynamically by the user if needed.

    def __init__(self):
        """Initialize and validate Okta configuration from environment variables."""
        logger.debug("Initializing OktaAuthManager")
        self.org_url = os.environ.get("OKTA_ORG_URL")
        self.client_id = os.environ.get("OKTA_CLIENT_ID")
        self.scopes = f"{self.scopes} {os.environ.get('OKTA_SCOPES', '').strip()}"

        # Check for browserless auth configuration
        self.private_key = os.environ.get("OKTA_PRIVATE_KEY")
        self.key_id = os.environ.get("OKTA_KEY_ID")

        if self.private_key and self.key_id:
            self.use_browserless_auth = True
            logger.info("Browserless authentication is available and will be used")
            # Process private key if it contains escaped newlines
            if "\\n" in self.private_key:
                self.private_key = self.private_key.replace("\\n", "\n")
        else:
            if self.private_key and not self.key_id:
                logger.warning("Private key found but OKTA_KEY_ID is missing. Using device flow instead.")
            logger.info("Using device authorization flow for authentication")

        if not self.org_url or not self.client_id:
            logger.error("OKTA_ORG_URL and OKTA_CLIENT_ID must be set in environment variables")
            sys.exit(1)

        if not self.org_url.startswith("https://"):
            self.org_url = "https://" + self.org_url
            logger.debug(f"Added https:// prefix to org_url: {self.org_url}")

        # Keyring service for this org and client: tokens are stored per org URL and
        # client ID, so two server configs (for example a sandbox org and a production
        # org) don't overwrite each other's tokens.
        self.keyring_service = f"{SERVICE_NAME}:{self.org_url.rstrip('/')}:{self.client_id}"

        logger.info(f"OktaAuthManager initialized with org_url: {self.org_url}, client_id: {self.client_id}")
        logger.debug(f"Keyring service for this org and client: {self.keyring_service}")
        logger.debug(f"Configured scopes: {self.scopes}")

    def _get_client_assertion(self) -> str:
        """Generate a JWT client assertion for browserless authentication."""
        logger.debug("Generating client assertion JWT")

        token_url = f"{self.org_url}/oauth2/v1/token"

        headers = {"alg": "RS256", "kid": self.key_id}

        payload = {
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": token_url,
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,  # 5 minutes expiration
        }

        try:
            # Ensure the key is in bytes format
            private_key = self.private_key
            if private_key is None:
                raise ValueError("Private key is not set")
            if isinstance(private_key, str):
                private_key = private_key.encode("utf-8")

            client_assertion = jwt.encode(payload, private_key, algorithm="RS256", headers=headers)

            logger.debug("Client assertion JWT generated successfully")
            return client_assertion

        except Exception as e:
            logger.error(f"Failed to generate client assertion: {e}")
            raise

    def _browserless_authenticate(self) -> str | None:
        """Perform browserless authentication using client credentials with JWT assertion."""
        logger.info("Starting browserless authentication")

        self.org_url = (self.org_url or "").rstrip("/")
        env_scopes = os.environ.get("OKTA_SCOPES", "").strip()
        if env_scopes:
            self.scopes = env_scopes
        token_url = f"{self.org_url}/oauth2/v1/token"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }

        try:
            client_assertion = self._get_client_assertion()

            data = {
                "grant_type": "client_credentials",
                "scope": self.scopes,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": client_assertion,
            }

            logger.debug(f"Requesting token from: {token_url}")
            logger.debug(f"Scopes: {self.scopes}")

            response = requests.post(token_url, headers=headers, data=data, timeout=_HTTP_TIMEOUT_SECONDS)
            logger.debug(f"Response status code: {response.status_code}")

            if response.status_code == 200:
                resp_json = response.json()
                access_token = resp_json.get("access_token")

                if access_token:
                    logger.info("Successfully obtained access token via browserless authentication")
                    keyring.set_password(self.keyring_service, "api_token", access_token)
                    self.token_timestamp = int(time.time())

                    # Note: Client credentials flow doesn't provide refresh tokens
                    logger.debug("Note: Client credentials flow does not provide refresh tokens")

                    return access_token

                logger.error("No access token in response")
                return None

            logger.error(f"Failed to get token: HTTP {response.status_code} - {response.text}")
            return None

        except requests.RequestException as e:
            logger.error(f"Request error during browserless authentication: {e}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error during browserless authentication: {e}")
            return None

    def _initiate_device_authorization(self) -> dict:
        """Initiate the OAuth 2.0 Device Grant authorization flow"""
        auth_url = f"{self.org_url}/oauth2/v1/device/authorize"
        headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        data = {"client_id": self.client_id, "scope": self.scopes}

        logger.info("Initiating device authorization flow")
        logger.debug(f"Request URL: {auth_url}")
        logger.debug(f"Request data: client_id={self.client_id}, scope={self.scopes}")

        try:
            response = requests.post(auth_url, headers=headers, data=data, timeout=_HTTP_TIMEOUT_SECONDS)
            logger.debug(f"Response status code: {response.status_code}")

            response.raise_for_status()
            result = response.json()
            result.update({"start_time": time.time()})

            logger.info("Device authorization initiated successfully")
            logger.debug(f"Expires in: {result.get('expires_in')} seconds")

            return result

        except requests.RequestException as e:
            logger.error(f"Failed to initiate device authorization: {e}")
            raise OktaAuthError(f"Could not start Okta device authorization: {e}") from e

    def _poll_for_token(self, device_data):
        """Poll token endpoint until success or timeout."""
        token_url = f"{self.org_url}/oauth2/v1/token"
        headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        data = {
            "client_id": self.client_id,
            "device_code": device_data["device_code"],
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        }

        logger.info("Starting token polling")
        logger.debug(f"Token endpoint: {token_url}")
        poll_count = 0

        while time.time() - device_data["start_time"] < device_data["expires_in"]:
            poll_count += 1
            logger.debug(f"Polling attempt #{poll_count}")

            try:
                response = requests.post(token_url, headers=headers, data=data, timeout=_HTTP_TIMEOUT_SECONDS)
                resp_json = response.json()
                logger.debug(f"Poll response status: {response.status_code}")

                if response.status_code == 200 and "access_token" in resp_json:
                    logger.info("Successfully obtained access token")
                    keyring.set_password(self.keyring_service, "api_token", resp_json["access_token"])
                    self.token_timestamp = int(time.time())

                    if "refresh_token" in resp_json:
                        logger.debug("Refresh token received and stored")
                        keyring.set_password(self.keyring_service, "refresh_token", resp_json["refresh_token"])

                    return resp_json["access_token"]

                if resp_json.get("error") == "authorization_pending":
                    logger.debug(f"Authorization pending, waiting {device_data['interval']} seconds")
                    sys.stdout.flush()
                    time.sleep(device_data["interval"])

                elif resp_json.get("error") == "access_denied":
                    logger.error("Access denied by user")
                    return None

                else:
                    error_msg = resp_json.get("error_description", "Unknown error")
                    logger.error(f"Token polling error: {error_msg}")
                    return None

            except requests.RequestException as e:
                logger.warning(f"Token polling request failed: {e}")
                time.sleep(device_data["interval"])

        logger.error("Token polling timed out")
        return None

    def refresh_access_token(self) -> bool:
        """Attempt to refresh the access token using the stored refresh token."""
        logger.info("Attempting to refresh access token")

        refresh_token = keyring.get_password(self.keyring_service, "refresh_token")
        if not refresh_token:
            logger.warning("No refresh token available")
            return False

        token_url = f"{self.org_url}/oauth2/v1/token"
        headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        data = {
            "client_id": self.client_id,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }

        logger.debug(f"Refresh token request URL: {token_url}")

        try:
            response = requests.post(token_url, headers=headers, data=data, timeout=_HTTP_TIMEOUT_SECONDS)
            logger.debug(f"Refresh response status: {response.status_code}")

            if response.status_code == 200:
                resp_json = response.json()
                keyring.set_password(self.keyring_service, "api_token", resp_json["access_token"])

                if "refresh_token" in resp_json:
                    logger.debug("New refresh token received and stored")
                    keyring.set_password(self.keyring_service, "refresh_token", resp_json["refresh_token"])

                self.token_timestamp = int(time.time())
                logger.info("Token refreshed successfully")
                return True
            logger.error(f"Failed to refresh token: HTTP {response.status_code} - {response.text}")
            return self._token_stored_by_another_process()

        except requests.RequestException as e:
            logger.error(f"Error during token refresh: {e}")
            return False

    def _token_stored_by_another_process(self) -> bool:
        """After a failed refresh, accept a valid token another server process stored meanwhile.

        Two servers for the same org and client share one keyring entry. With
        refresh token rotation, the first to refresh invalidates the refresh
        token the other one holds, so the second refresh fails even though a
        new, valid token is already in the keyring. A refresh only starts when
        the cached token is expired or unreadable, so an unexpired token found
        now was stored after that check.
        """
        api_token = keyring.get_password(self.keyring_service, "api_token")
        if api_token and self._token_is_unexpired(api_token):
            logger.info("Refresh failed, but another process stored a new valid token; using it")
            return True
        return False

    async def authenticate(self):
        """Perform full authentication using the appropriate flow."""
        if self.use_browserless_auth:
            logger.info("Using browserless authentication flow")
            token = self._browserless_authenticate()
            if token:
                logger.info("Browserless authentication completed successfully")
            else:
                # Don't fall back to device flow for security reasons:
                # - Browserless auth is typically used in server environments where user interaction isn't possible
                # - Falling back could expose credentials or allow unintended authentication paths
                # - The choice of auth method should be explicit based on environment configuration
                raise OktaAuthError(
                    "Private Key JWT authentication with Okta failed; see the server log for the reason"
                )
        else:
            logger.info("Starting device flow authentication process")
            device_data = self._initiate_device_authorization()

            logger.info(f"Authentication URL: {device_data['verification_uri_complete']}")
            if device_data.get("user_code"):
                logger.info(f"User code: {device_data['user_code']}")

            try:
                webbrowser.open(device_data["verification_uri_complete"])
                logger.info("Opened authentication URL in web browser")
            except webbrowser.Error:
                logger.warning("Failed to open web browser, user must open URL manually")

            token = self._poll_for_token(device_data)

            if token:
                logger.info("Authentication completed successfully")
            else:
                logger.error("Authentication failed")
                raise OktaAuthError("Okta device authorization did not complete; see the server log for the reason")

    async def is_valid_token(self, expiry_duration: int = 3600) -> bool:
        """Ensure that a valid token is available. Refresh or re-authenticate if needed."""
        logger.debug("Checking token validity")

        api_token = keyring.get_password(self.keyring_service, "api_token")

        if api_token:
            # Prefer reading the actual exp claim from the JWT so validity survives
            # process restarts (token_timestamp is in-memory and resets to 0).
            if self._token_is_unexpired(api_token):
                missing = self.missing_scopes(api_token)
                if not missing:
                    return True
                return await self._reauth_for_scopes(missing)
            if not self._is_jwt(api_token):
                # Non-JWT token (opaque): fall back to timestamp-based check
                token_age = time.time() - self.token_timestamp
                if token_age < expiry_duration:
                    logger.debug(f"Token is valid (age: {token_age:.0f}s)")
                    return True
                logger.info(f"Token is expired or missing (age: {token_age:.0f}s)")

        if not api_token:
            logger.info("No token found in keyring")
        if self.use_browserless_auth:
            # For browserless auth, we can't refresh, so re-authenticate
            logger.info("Re-authenticating using browserless flow")
            await self.authenticate()
        else:
            # For device flow, try to refresh first
            refreshed = self.refresh_access_token()

            # If refresh token is not available or refresh failed, re-authenticate
            if not refreshed:
                logger.warning("Token refresh failed, initiating re-authentication")
                await self.authenticate()

        return keyring.get_password(self.keyring_service, "api_token") is not None

    def missing_scopes(self, api_token: str) -> set[str]:
        """Configured ``okta.*`` scopes the token wasn't granted.

        Empty when the token doesn't list its scopes (opaque, or no ``scp``):
        then there is nothing to compare, so it is not treated as missing any.
        """
        granted = token_scopes(api_token)
        if granted is None:
            return set()
        return {s for s in self.scopes.split() if s.startswith("okta.")} - granted

    async def _reauth_for_scopes(self, missing: set[str]) -> bool:
        """Sign in again to pick up scopes added to OKTA_SCOPES after the token was issued.

        A refresh can't add scopes (it keeps the original grant), so this goes
        straight to a new sign-in. For the same missing scopes it is tried at
        most once per process and once a day across processes (the attempt is
        recorded in the keyring): if Okta still doesn't grant a scope, the
        cached token is kept and tools that need it fail with Okta's error
        instead of prompting at every start.
        """
        names = " ".join(sorted(missing))
        if self.scope_reauth_attempted or self._scope_reauth_recently_tried(names):
            logger.warning(f"Cached token still lacks configured scopes ({names}); not signing in again")
            return True
        self.scope_reauth_attempted = True
        try:
            keyring.set_password(
                self.keyring_service, _SCOPE_REAUTH_KEY, json.dumps({"missing": names, "at": int(time.time())})
            )
        except Exception as e:
            logger.debug(f"Could not record the scope sign-in attempt: {e}")
        logger.info(f"Cached token lacks configured scopes ({names}); signing in again to request them")
        try:
            await self.authenticate()
        except OktaAuthError as e:
            logger.warning(f"Signing in again for missing scopes failed ({e}); keeping the cached token")
        return keyring.get_password(self.keyring_service, "api_token") is not None

    def _scope_reauth_recently_tried(self, names: str) -> bool:
        """Whether a server process already tried signing in for these missing scopes in the last day."""
        try:
            record = json.loads(keyring.get_password(self.keyring_service, _SCOPE_REAUTH_KEY) or "null")
        except Exception:
            return False
        if not isinstance(record, dict) or record.get("missing") != names:
            return False
        at = record.get("at")
        return isinstance(at, int) and time.time() - at < _SCOPE_REAUTH_RETRY_SECONDS

    @staticmethod
    def _is_jwt(token: str) -> bool:
        try:
            jwt.decode(token, options={"verify_signature": False})
        except jwt.DecodeError:
            return False
        return True

    @staticmethod
    def _token_is_unexpired(token: str) -> bool:
        """Return True if ``token`` is a JWT whose ``exp`` claim is more than 60s in the future.

        Opaque tokens (non-JWT), JWTs missing an ``exp`` claim, or JWTs that fail to decode
        return False.
        """
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
        except jwt.DecodeError:
            return False

        exp = claims.get("exp")
        if exp is None:
            logger.debug("JWT has no exp claim; treating as expired")
            return False

        seconds_remaining = exp - time.time()
        if seconds_remaining > _TOKEN_EXPIRY_SAFETY_MARGIN_SECONDS:
            logger.debug(f"Token is valid (exp in {seconds_remaining:.0f}s)")
            return True

        logger.info(f"Token expires in {seconds_remaining:.0f}s, within safety margin; treating as expired")
        return False

    def clear_tokens(self):
        """Clear all stored tokens from keyring."""
        logger.info("Clearing stored tokens")

        try:
            keyring.delete_password(self.keyring_service, "api_token")
            logger.debug("API token deleted from keyring")
        except keyring.backend.errors.KeyringError as e:
            logger.warning(f"Failed to delete api_token from keyring: {e}")

        try:
            keyring.delete_password(self.keyring_service, "refresh_token")
            logger.debug("Refresh token deleted from keyring")
        except keyring.backend.errors.KeyringError as e:
            logger.warning(f"Failed to delete refresh_token from keyring: {e}")

        self.token_timestamp = 0
        logger.info("Token cleanup completed")
