# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.


from fastmcp import Context
from fastmcp.exceptions import ToolError
from loguru import logger
from okta.models.create_user_request import CreateUserRequest
from okta.models.update_user_request import UpdateUserRequest
from okta.models.user_profile import UserProfile
from pydantic import BaseModel, Field

from okta_mcp_server.server import mcp
from okta_mcp_server.utils.caller import loggable_user_id, scrub_user_id
from okta_mcp_server.utils.client import _resolve_manager, get_okta_client, resolve_user_id
from okta_mcp_server.utils.elicitation import DeactivateConfirmation, DeleteConfirmation, elicit_or_fallback
from okta_mcp_server.utils.messages import DEACTIVATE_USER, DELETE_USER, UNLOCK_USER
from okta_mcp_server.utils.pagination import (
    build_query_params,
    create_paginated_response,
    has_next_page,
    paginate_all_results,
)
from okta_mcp_server.utils.serialization import describe_exception, none_body_error
from okta_mcp_server.utils.summarize import (
    summarize_groups,
    summarize_user,
    summarize_user_devices,
    summarize_user_factors,
    summarize_users,
)
from okta_mcp_server.utils.validation import validate_ids


def _profile_with_only(profile: dict) -> UserProfile:
    """Build a UserProfile holding exactly the keys the caller passed.

    Passing a plain dict lets the SDK drop custom attributes, and
    ``UpdateUserRequest.from_dict`` marks every standard field as set, so the
    omitted ones go out as JSON null and Okta clears them. Here standard
    attributes (by field name or camelCase alias) become model fields and the
    rest go in ``additional_properties``. A key the caller sets to None is kept,
    so it still clears that attribute.
    """
    field_by_key: dict[str, str] = {}
    for name, info in UserProfile.model_fields.items():
        field_by_key[name] = name
        if info.alias:
            field_by_key[info.alias] = name

    standard: dict = {}
    custom: dict = {}
    for key, value in profile.items():
        if key in field_by_key:
            standard[field_by_key[key]] = value
        else:
            custom[key] = value

    user_profile = UserProfile(**standard)
    user_profile.additional_properties = custom
    return user_profile


@mcp.tool()
async def list_users(
    ctx: Context,
    search: str = "",
    filter: str | None = None,
    q: str | None = None,
    fetch_all: bool = False,
    after: str | None = None,
    limit: int | None = None,
):
    """List all the users from the Okta organization with pagination support.
    If search, filter, or q is specified, it will list only those users that satisfy the condition.
    Use after and limit for pagination.
    Use fetch_all=True to automatically fetch all pages of results.
    By default, it will only fetch users whose status is not "DEPROVISIONED".

    Parameters:
        search (str, optional): The value of the search string when searching for some specific set of users.
        filter (str, optional): A filter string to filter users by Okta profile attributes.
        q (str, optional): A query string to search users by Okta profile attributes.
        fetch_all (bool, optional): If True, automatically fetch all pages of results. Default: False.
        after (str, optional): Pagination cursor for fetching results after this point.
        limit (int, optional): Maximum number of users to return per page (min 20, max 100).
        The search, filter, and q are performed on user profile attributes.

    Examples:
        To search users whose organization is Okta use search=profile.organization eq "Okta"
        To search users updated after 06/01/2013 but with a status of LOCKED_OUT or RECOVERY use
        search=lastUpdated gt "2013-06-01T00:00:00.000Z" and (status eq "LOCKED_OUT" or status eq "RECOVERY")

        For pagination:
        - First call: list_users(search="profile.department eq \"Engineering\"")
        - Next page: list_users(search="profile.department eq \"Engineering\"", after="cursor_value")
        - All pages: list_users(search="profile.department eq \"Engineering\"", fetch_all=True)

    Returns:
        Dict containing:
        - items: List of (user.profile, user.id) tuples
        - total_fetched: Number of users returned
        - has_more: Boolean indicating if more results are available
        - next_cursor: Cursor for the next page (if has_more is True)
        - fetch_all_used: Boolean indicating if fetch_all was used
        - pagination_info: Additional pagination metadata (when fetch_all=True)
    """
    logger.info("Listing users from Okta organization")
    logger.debug(
        f"search set: {bool(search)}, filter set: {bool(filter)}, q set: {bool(q)}, fetch_all: {fetch_all}, "
        f"after: '{after}', limit: {limit}"
    )

    # Validate limit parameter range
    if limit is not None:
        if limit < 20:
            logger.warning(f"Limit {limit} is below minimum (20), setting to 20")
            limit = 20
        elif limit > 100:
            logger.warning(f"Limit {limit} exceeds maximum (100), setting to 100")
            limit = 100

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        query_params = build_query_params(search=search, filter=filter, q=q, after=after, limit=limit)

        logger.debug("Calling Okta API to list users")
        users, response, err = await client.list_users(**query_params)

        if err:
            logger.error(f"Okta API error while listing users: {err}")
            raise ToolError(f"Okta API error: {err}")

        if not users:
            logger.info("No users found")
            return create_paginated_response([], response, fetch_all_used=fetch_all)

        if fetch_all and has_next_page(response):
            logger.info(f"fetch_all=True, auto-paginating from initial {len(users)} users")
            all_users, pagination_info = await paginate_all_results(client.list_users, query_params, users, response)

            logger.info(
                f"Successfully retrieved {len(all_users)} users across {pagination_info['pages_fetched']} pages"
            )
            return create_paginated_response(
                summarize_users(all_users), response, fetch_all_used=True, pagination_info=pagination_info
            )
        logger.info(f"Successfully retrieved {len(users)} users")
        return create_paginated_response(summarize_users(users), response, fetch_all_used=fetch_all)

    except ToolError:
        raise
    except Exception as e:
        logger.error(f"Exception while listing users: {type(e).__name__}: {describe_exception(e)}")
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def get_user_profile_attributes(user_id: str | None = None, ctx: Context | None = None):
    """List the user profile attributes supported by your Okta org.

    Use this to check whether a profile attribute name is valid before filtering or
    searching on it. The prompt may contain an attribute that does not exist, in which
    case list the most similar ones and ask the user which they meant.

    The attribute set is read off one real user, so the values belong to whichever user
    was sampled. To read a specific person's profile, use get_user instead.

    Parameters:
        user_id (str, optional): Read the attributes off this user (ID or login) instead
            of an arbitrary one. Use this when the question is about a named person.

    Returns:
        A dict of user profile attributes.
    """
    logger.info(f"Fetching user profile attributes (user_id={loggable_user_id(user_id) or 'sampled'})")

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)

        if user_id:
            user, _, err = await client.get_user(user_id)
            users = [user] if user else []
        else:
            logger.debug("Fetching first user to extract profile attributes")
            users, _, err = await client.list_users(limit=1)

        if err:
            logger.error(f"Okta API error while fetching profile attributes: {err}")
            raise ToolError(f"Okta API error: {err}")

        if users and len(users) > 0:
            attributes = vars(users[0].profile)
            logger.info(f"Successfully retrieved {len(attributes)} profile attributes")
            logger.debug(f"Profile attributes: {list(attributes.keys())}")
            return attributes

        logger.warning(
            f"No user found to read profile attributes from (user_id={loggable_user_id(user_id) or 'sampled'})"
        )
        return []
    except ToolError:
        raise
    except Exception as e:
        logger.error(f"Exception while fetching profile attributes: {type(e).__name__}: {describe_exception(e)}")
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def list_user_groups(
    user_id: str,
    ctx: Context | None = None,
):
    """List all groups that a user belongs to in the Okta organization.

    This tool retrieves all groups for a specific user by their ID from the Okta organization.

    Parameters:
        user_id (str, required): The ID of the user to retrieve groups for.

    Returns:
        List containing the groups the user belongs to.
    """
    logger.info(f"Listing groups for user: {loggable_user_id(user_id)}")

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        logger.debug(f"Calling Okta API to list groups for user {loggable_user_id(user_id)}")

        groups, _, err = await client.list_user_groups(user_id)

        if err:
            logger.error(
                f"Okta API error while listing groups for user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        if not groups:
            logger.info(f"No groups found for user {loggable_user_id(user_id)}")
            return []

        logger.info(f"Successfully retrieved {len(groups)} groups for user {loggable_user_id(user_id)}")
        return summarize_groups(groups)
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while listing groups for user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def list_user_factors(
    user_id: str,
    ctx: Context | None = None,
):
    """List the authentication factors a user has enrolled (Okta Verify, TOTP, security question, SMS, WebAuthn...).

    Use this to check whether a user relies on weak factors or lacks a phishing-resistant one.

    Parameters:
        user_id (str, required): The ID of the user.

    Returns:
        Dict containing:
        - items: List of {id, factorType, provider, vendorName, status, created, lastUpdated}.
            Factor profiles (phone numbers, emails, device details) are not returned.
        - total_fetched: Number of factors returned.
    """
    logger.info(f"Listing factors for user: {loggable_user_id(user_id)}")
    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        factors, _, err = await client.list_factors(user_id)

        if err:
            logger.error(
                f"Okta API error while listing factors for user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        items = summarize_user_factors(list(factors or []))
        logger.info(f"Retrieved {len(items)} factor(s) for user {loggable_user_id(user_id)}")
        return {"items": items, "total_fetched": len(items)}
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while listing factors for user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def list_user_devices(
    user_id: str,
    ctx: Context | None = None,
):
    """List the devices a user has enrolled (Okta Verify, FastPass and other registered devices).

    Use this to see which devices can sign a user in, and their platform, OS version,
    management and security posture.

    Parameters:
        user_id (str, required): The Okta user ID or login (a login is looked up first).

    Returns:
        Dict containing:
        - items: List of {id, status, created, lastUpdated, displayName, platform, manufacturer,
            model, osVersion, registered, managed, secureHardwarePresent, diskEncryptionType,
            integrityJailbreak, enrolledAt}. Hardware identifiers (serial number, IMEI, UDID...)
            are not returned.
        - total_fetched: Number of devices returned.
    """
    logger.info(f"Listing devices for user: {loggable_user_id(user_id)}")
    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        devices, _, err = await client.list_user_devices(await resolve_user_id(client, user_id))

        if err:
            logger.error(
                f"Okta API error while listing devices for user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        items = summarize_user_devices(list(devices or []))
        logger.info(f"Retrieved {len(items)} device(s) for user {loggable_user_id(user_id)}")
        return {"items": items, "total_fetched": len(items)}
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while listing devices for user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def get_user(user_id: str, ctx: Context | None = None):
    """Get a user by ID from the Okta organization

    This tool retrieves a user by their ID from the Okta organization.

    Parameters:
        user_id (str, required): The ID of the user to retrieve.

    Returns:
        List containing the user details.
    """
    logger.info(f"Getting user with ID: {loggable_user_id(user_id)}")

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        logger.debug(f"Calling Okta API to get user {loggable_user_id(user_id)}")

        user, _, err = await client.get_user(user_id)

        if err:
            logger.error(
                f"Okta API error while getting user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        if user is None:
            logger.info(f"User not found: {loggable_user_id(user_id)}")
            return []

        logger.info(f"Successfully retrieved user: {loggable_user_id(user_id)}")
        return [summarize_user(user)]
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while getting user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
async def create_user(profile: dict, activate: bool = True, ctx: Context | None = None):
    """Create a user in the Okta organization.

    This tool creates a new user in the Okta organization with the provided profile.

    Parameters:
        profile (dict, required): The profile of the user to create.
        activate (bool, optional): Whether to activate the user on creation. Pass False to
            create the user in STAGED status, which sends no activation email. Default: True.

    Examples:
        - Active user, activation email sent: create_user(profile=user_profile)
        - STAGED user, no email: create_user(profile=user_profile, activate=False)

    Returns:
        List containing the created user details.
    """
    logger.info("Creating new user in Okta organization")
    logger.debug(f"User profile fields: {sorted(profile)}, activate={activate}")

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        user_data = CreateUserRequest(profile=_profile_with_only(profile))
        logger.debug("Calling Okta API to create user")

        user, _, err = await client.create_user(user_data, activate)

        if err:
            logger.error(f"Okta API error while creating user: {err}")
            raise ToolError(f"Okta API error: {err}")

        if user is None:
            raise ToolError(
                none_body_error(
                    "create_user",
                    "creating the user",
                    "Use list_users() to confirm and retrieve the new user.",
                )["error"]
            )

        logger.info(f"Successfully created user: {user.id if user else 'unknown'}")
        return [summarize_user(user)]
    except ToolError:
        raise
    except Exception as e:
        logger.error(f"Exception while creating user: {type(e).__name__}: {describe_exception(e)}")
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def update_user(user_id: str, profile: dict, ctx: Context | None = None):
    """Update a user in the Okta organization.

    Partial update: only the profile attributes you pass change, and the rest
    are left as they are. Set an attribute to null to clear it.

    Parameters:
        user_id (str, required): The ID of the user to update.
        profile (dict, required): The profile attributes to change.

    Returns:
        List containing the updated user details.
    """
    logger.info(f"Updating user with ID: {loggable_user_id(user_id)}")

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        user_data = UpdateUserRequest(profile=_profile_with_only(profile))
        logger.debug(f"Calling Okta API to update user {loggable_user_id(user_id)}")

        user, _, err = await client.update_user(user_id, user_data)

        if err:
            logger.error(
                f"Okta API error while updating user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        if user is None:
            raise ToolError(
                none_body_error(
                    "update_user",
                    f"updating user {user_id!r}",
                    "Re-fetch with get_user() to confirm the current state.",
                )["error"]
            )

        logger.info(f"Successfully updated user: {loggable_user_id(user_id)}")
        return [summarize_user(user)]
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while updating user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def deactivate_user(user_id: str, ctx: Context | None = None):
    """Deactivates a user from the Okta organization.

    This tool deactivates a user from the Okta organization by their ID.
    Deactivating the user is a prerequisite for deleting the user.

    Parameters:
        user_id (str, required): The ID of the user to delete.

    The user is asked to confirm through the MCP client first. If the client cannot show a
    confirmation prompt, nothing is changed.

    Returns:
        List containing the result of the deactivation operation.
    """
    logger.info(f"Deactivation requested for user: {loggable_user_id(user_id)}")

    outcome = await elicit_or_fallback(
        ctx,
        DEACTIVATE_USER.format(user_id=user_id),
        DeactivateConfirmation,
        tool_name="deactivate_user",
        resource=loggable_user_id(user_id),
    )
    if outcome.input_required is not None:
        return outcome.input_required
    if outcome.refused:
        return [outcome.fallback_response]
    if not outcome.confirmed:
        logger.info(f"User deactivation cancelled for {loggable_user_id(user_id)}")
        return [{"message": "User deactivation cancelled by user."}]

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        logger.debug(f"Calling Okta API to deactivate user {loggable_user_id(user_id)}")

        _, _, err = await client.deactivate_user(user_id)

        if err:
            logger.error(
                f"Okta API error while deactivating user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        logger.info(f"Successfully deactivated user: {loggable_user_id(user_id)}")
        return [f"User {user_id} deactivated successfully."]
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while deactivating user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e


@mcp.tool()
@validate_ids("user_id")
async def delete_deactivated_user(user_id: str, ctx: Context | None = None):
    """Delete a user from the Okta organization who has already been deactivated or deprovisioned.

    This tool deletes a user from the Okta organization by their ID who has already been deactivated or deprovisioned.

    Parameters:
        user_id (str, required): The ID of the deactivated or deprovisioned user to delete.

    The user is asked to confirm through the MCP client first. If the client cannot show a
    confirmation prompt, nothing is deleted.

    Returns:
        List containing the result of the deletion operation.
    """
    logger.info(f"Deletion requested for deactivated user: {loggable_user_id(user_id)}")

    outcome = await elicit_or_fallback(
        ctx,
        DELETE_USER.format(user_id=user_id),
        DeleteConfirmation,
        tool_name="delete_deactivated_user",
        resource=loggable_user_id(user_id),
    )
    if outcome.input_required is not None:
        return outcome.input_required
    if outcome.refused:
        return [outcome.fallback_response]
    if not outcome.confirmed:
        logger.info(f"User deletion cancelled for {loggable_user_id(user_id)}")
        return [{"message": "User deletion cancelled by user."}]

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        logger.debug(f"Calling Okta API to delete user {loggable_user_id(user_id)}")

        _, _, err = await client.delete_user(user_id)

        if err:
            logger.error(
                f"Okta API error while deleting user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        logger.info(f"Successfully deleted user: {loggable_user_id(user_id)}")
        return [f"User {user_id} deleted successfully."]
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while deleting user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e


class UnlockConfirmation(BaseModel):
    """Schema presented to the user when an unlock is requested."""

    confirm: bool = Field(..., description="Set to true to confirm the unlock.")


@mcp.tool()
@validate_ids("user_id")
async def unlock_user(user_id: str, ctx: Context | None = None):
    """Unlock a user whose account is locked out, so they can sign in again.

    Clears a LOCKED_OUT status (too many failed sign-ins), or the block on an ACTIVE
    user from unknown devices. The password and factors are left as they are, so the
    user signs in with their existing credentials. Okta returns an error if the user
    is not locked.

    A lockout can be what is stopping someone from guessing the user's password, so
    the user is asked to confirm through the MCP client first. If the client cannot
    show a confirmation prompt, nothing is changed.

    Parameters:
        user_id (str, required): The ID of the user to unlock.

    Returns:
        List containing the result of the unlock operation.
    """
    logger.info(f"Unlock requested for user: {loggable_user_id(user_id)}")

    outcome = await elicit_or_fallback(
        ctx,
        UNLOCK_USER.format(user_id=user_id),
        UnlockConfirmation,
        tool_name="unlock_user",
        resource=loggable_user_id(user_id),
    )
    if outcome.input_required is not None:
        return outcome.input_required
    if outcome.refused:
        return [outcome.fallback_response]
    if not outcome.confirmed:
        logger.info(f"User unlock cancelled for {loggable_user_id(user_id)}")
        return [{"message": "User unlock cancelled by user."}]

    manager = _resolve_manager(ctx)

    try:
        client = await get_okta_client(manager)
        # The SDK returns (response, error) on an error response and
        # (None, response, None) on an empty body whatever the status, so read
        # the error from the end and check the status as well.
        result = await client.unlock_user(user_id)
        err = result[-1]
        status = getattr(result[1], "status_code", None) if len(result) == 3 else None
        if not err and status is not None and not 200 <= status <= 299:
            err = f"HTTP {status} with no response body"

        if err:
            logger.error(
                f"Okta API error while unlocking user {loggable_user_id(user_id)}: {scrub_user_id(err, user_id)}"
            )
            raise ToolError(f"Okta API error: {err}")

        logger.info(f"Successfully unlocked user: {loggable_user_id(user_id)}")
        return [f"User {user_id} unlocked successfully."]
    except ToolError:
        raise
    except Exception as e:
        logger.error(
            f"Exception while unlocking user {loggable_user_id(user_id)}: {type(e).__name__}: {scrub_user_id(describe_exception(e), user_id)}"
        )
        raise ToolError(f"Exception: {describe_exception(e)}") from e
