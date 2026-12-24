<div align="center">

![Okta MCP Server](assets/thumbnail.png)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python Version](https://img.shields.io/badge/python-%3E%3D3.8-brightgreen.svg)](https://python.org/)

</div>

[MCP (Model Context Protocol)](https://modelcontextprotocol.io/introduction) is an open protocol introduced by Anthropic that standardizes how large language models communicate with external tools, resources or remote services.

The Okta MCP Server integrates with LLMs and AI agents, allowing you to perform various Okta management operations using natural language. For instance, you could simply ask Claude Desktop to perform Okta management operations:

- > Create a new user and add them to the Engineering group
- > Show me all failed login attempts from the last 24 hours
- > List all applications that haven't been used in the past month

**Empower your LLM Agents to Manage your Okta Organization**

This server is an [Model Context Protocol](https://modelcontextprotocol.io/introduction) server that provides seamless integration with Okta's Admin Management APIs. It allows LLM agents to interact with Okta in a programmatic way, enabling automation and enhanced management capabilities.

## Key Features

* **LLM-Driven Okta Management:** Allows your LLM agents to perform administrative tasks within your Okta environment based on natural language instructions.
* **Secure Authentication:** Supports both Device Authorization Grant for interactive use and Private Key JWT for secure, automated server-to-server communication.
* **Integration with Okta Admin Management APIs:** Leverages the official Okta APIs to ensure secure and reliable interaction with your Okta org.
* **Extensible Architecture:** Designed to be easily extended with new functionalities and support for additional Okta API endpoints.
* **Comprehensive Tool Support:** Full CRUD operations for users, groups, applications, policies, and more.

This MCP server utilizes [Okta's Python SDK](https://github.com/okta/okta-sdk-python) to communicate with the Okta APIs, ensuring a robust and well-supported integration.

## 🚀 Getting Started

**Prerequisites:**

- [Python 3.8+](https://python.org/downloads) OR [Docker](https://docs.docker.com/get-docker/)
- [uv](https://docs.astral.sh/uv/getting-started/installation/) package manager (if not using Docker)
- [Claude Desktop](https://claude.ai/download) or any other [MCP Client](https://modelcontextprotocol.io/clients)
- [Okta](https://okta.com/) account with appropriate permissions

<br/>

### Install the Okta MCP Server

Install Okta MCP Server and configure it to work with your preferred MCP Client.

Choose one of the following installation methods:

<details open>
<summary><b>🐳 Option 1: Docker (Recommended)</b></summary>

Docker provides a consistent environment without needing to install Python or uv locally.

1. Clone the repository:
   ```bash
   git clone https://github.com/okta/okta-mcp-server.git
   cd okta-mcp-server
   ```

2. Create a `.env` file from the example:
   ```bash
   cp .env.example .env
   # Edit .env and add your Okta credentials
   ```

3. Build and run with Docker Compose:
   ```bash
   docker compose up -d
   curl http://localhost:8000/health
   ```
   This runs the image's default streamable HTTP mode on `http://localhost:8000`,
   with sign-in through your Okta app: set `OKTA_CLIENT_SECRET` in `.env`, and add
   `http://localhost:8000/auth/callback` (or `${MCP_SERVER_URL}/auth/callback`) to
   the app's sign-in redirect URIs. Point an HTTP-capable MCP client at
   `http://localhost:8000/mcp`.

4. Or let your MCP client start the container over stdio. The image defaults to
   HTTP, so stdio runs set `MCP_TRANSPORT=stdio`:

**Claude Desktop with Docker (Private Key JWT - Recommended for Docker):**

This method requires no browser interaction and is ideal for containerized environments.

```json
{
  "mcpServers": {
    "okta-mcp-server": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "MCP_TRANSPORT=stdio",
        "-e", "OKTA_ORG_URL",
        "-e", "OKTA_CLIENT_ID",
        "-e", "OKTA_SCOPES",
        "-e", "OKTA_PRIVATE_KEY",
        "-e", "OKTA_KEY_ID",
        "okta-mcp-server"
      ],
      "env": {
        "OKTA_ORG_URL": "https://your-org.okta.com",
        "OKTA_CLIENT_ID": "your-client-id",
        "OKTA_SCOPES": "okta.users.read okta.groups.read",
        "OKTA_PRIVATE_KEY": "-----BEGIN RSA PRIVATE KEY-----\nYour private key content here\n-----END RSA PRIVATE KEY-----",
        "OKTA_KEY_ID": "your-key-id"
      }
    }
  }
}
```

**Claude Desktop with Docker (Device Authorization Grant):**

This method requires browser-based authentication. When the server starts, it will display an authentication URL in the logs. Copy and paste this URL into your browser to complete the authentication.

> **Note:** Docker containers cannot open a browser on the host automatically. You must manually copy the URL from `docker logs okta-mcp-server` and paste it into your browser.

```json
{
  "mcpServers": {
    "okta-mcp-server": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "MCP_TRANSPORT=stdio",
        "-v", "okta-keyring:/home/appuser/.local/share/python_keyring",
        "-e", "OKTA_ORG_URL",
        "-e", "OKTA_CLIENT_ID",
        "-e", "OKTA_SCOPES",
        "-e", "PYTHON_KEYRING_BACKEND=keyrings.alt.file.PlaintextKeyring",
        "okta-mcp-server"
      ],
      "env": {
        "OKTA_ORG_URL": "https://your-org.okta.com",
        "OKTA_CLIENT_ID": "your-client-id",
        "OKTA_SCOPES": "okta.users.read okta.groups.read"
      }
    }
  }
}
```

The `-v okta-keyring:/home/appuser/.local/share/python_keyring` volume persists tokens between container restarts.

**VS Code with Docker (Private Key JWT - Recommended for Docker):**

```json
{
  "mcp": {
    "inputs": [
      {
        "type": "promptString",
        "description": "Okta Organization URL (e.g., https://dev-123456.okta.com)",
        "id": "OKTA_ORG_URL"
      },
      {
        "type": "promptString",
        "description": "Okta Client ID",
        "id": "OKTA_CLIENT_ID",
        "password": true
      },
      {
        "type": "promptString",
        "description": "Okta Scopes (separated by whitespace)",
        "id": "OKTA_SCOPES"
      },
      {
        "type": "promptString",
        "description": "Okta Private Key (for browserless auth)",
        "id": "OKTA_PRIVATE_KEY",
        "password": true
      },
      {
        "type": "promptString",
        "description": "Okta Key ID (for browserless auth)",
        "id": "OKTA_KEY_ID",
        "password": true
      }
    ],
    "servers": {
      "okta-mcp-server": {
        "command": "docker",
        "args": [
          "run", "-i", "--rm",
          "-e", "MCP_TRANSPORT=stdio",
          "-e", "OKTA_ORG_URL=${input:OKTA_ORG_URL}",
          "-e", "OKTA_CLIENT_ID=${input:OKTA_CLIENT_ID}",
          "-e", "OKTA_SCOPES=${input:OKTA_SCOPES}",
          "-e", "OKTA_PRIVATE_KEY=${input:OKTA_PRIVATE_KEY}",
          "-e", "OKTA_KEY_ID=${input:OKTA_KEY_ID}",
          "okta-mcp-server"
        ]
      }
    }
  }
}
```

**VS Code with Docker (Device Authorization Grant):**

> **Note:** Device Authorization requires manual browser interaction. When the server starts, check the MCP output panel for the authentication URL, then copy and paste it into your browser.

```json
{
  "mcp": {
    "inputs": [
      {
        "type": "promptString",
        "description": "Okta Organization URL (e.g., https://dev-123456.okta.com)",
        "id": "OKTA_ORG_URL"
      },
      {
        "type": "promptString",
        "description": "Okta Client ID",
        "id": "OKTA_CLIENT_ID",
        "password": true
      },
      {
        "type": "promptString",
        "description": "Okta Scopes (separated by whitespace)",
        "id": "OKTA_SCOPES"
      }
    ],
    "servers": {
      "okta-mcp-server": {
        "command": "docker",
        "args": [
          "run", "-i", "--rm",
          "-e", "MCP_TRANSPORT=stdio",
          "-v", "okta-keyring:/home/appuser/.local/share/python_keyring",
          "-e", "OKTA_ORG_URL=${input:OKTA_ORG_URL}",
          "-e", "OKTA_CLIENT_ID=${input:OKTA_CLIENT_ID}",
          "-e", "OKTA_SCOPES=${input:OKTA_SCOPES}",
          "-e", "PYTHON_KEYRING_BACKEND=keyrings.alt.file.PlaintextKeyring",
          "okta-mcp-server"
        ]
      }
    }
  }
}
```

**Alternatively, use docker-compose (requires .env file):**
```json
{
  "mcp": {
    "servers": {
      "okta-mcp-server": {
        "command": "docker-compose",
        "args": [
          "-f",
          "/path/to/okta-mcp-server/docker-compose.yml",
          "run",
          "--rm",
          "-T",
          "okta-mcp-server-stdio"
        ]
      }
    }
  }
}
```

**Alternatively, build and run directly:**
```bash
# Build the image
docker build -t okta-mcp-server .

# Run the container
docker run -i --rm \
  -e MCP_TRANSPORT=stdio \
  -e OKTA_ORG_URL="<OKTA_ORG_URL>" \
  -e OKTA_CLIENT_ID="<OKTA_CLIENT_ID>" \
  -e OKTA_SCOPES="<OKTA_SCOPES>" \
  okta-mcp-server
```

</details>

<details>
<summary><b>📦 Option 2: uv (Python Package Manager)</b></summary>

1. Clone and install the server:
   ```bash
   git clone https://github.com/okta/okta-mcp-server.git
   cd okta-mcp-server
   uv sync
   ```

2. Configure Claude Desktop by adding the following to your `claude_desktop_config.json`:
   ```json
   {
     "mcpServers": {
       "okta-mcp-server": {
         "command": "uv",
         "args": [
           "run",
           "--directory",
           "/path/to/okta-mcp-server",
           "okta-mcp-server"
         ],
         "env": {
           "OKTA_ORG_URL": "<OKTA_ORG_URL>",
           "OKTA_CLIENT_ID": "<OKTA_CLIENT_ID>",
           "OKTA_SCOPES": "<OKTA_SCOPES>",
           "OKTA_PRIVATE_KEY": "<PRIVATE_KEY_IF_NEEDED>",
           "OKTA_KEY_ID": "<KEY_ID_IF_NEEDED>"
         }
       }
     }
   }
   ```

</details>

### Configure with Different MCP Clients

<details>
<summary><b>VS Code</b></summary>

Add the following to your VS Code `settings.json`:
```json
{
  "mcp": {
    "inputs": [
      {
        "type": "promptString",
        "description": "Okta Organization URL (e.g., https://dev-123456.okta.com)",
        "id": "OKTA_ORG_URL"
      },
      {
        "type": "promptString",
        "description": "Okta Client ID",
        "id": "OKTA_CLIENT_ID",
        "password": true
      },
      {
        "type": "promptString",
        "description": "Okta Scopes (separated by whitespace, e.g., 'okta.users.read okta.groups.manage')",
        "id": "OKTA_SCOPES"
      },
      {
        "type": "promptString",
        "description": "Okta Private Key. Required for 'browserless' auth.",
        "id": "OKTA_PRIVATE_KEY",
        "password": true
      },
      {
        "type": "promptString",
        "description": "Okta Key ID (KID) for the private key. Required for 'browserless' auth.",
        "id": "OKTA_KEY_ID",
        "password": true
      }
    ],
    "servers": {
      "okta-mcp-server": {
        "command": "uv",
        "args": [
          "run",
          "--directory",
          "/path/to/the/okta-mcp-server",
          "okta-mcp-server"
        ],
        "env": {
          "OKTA_ORG_URL": "${input:OKTA_ORG_URL}",
          "OKTA_CLIENT_ID": "${input:OKTA_CLIENT_ID}",
          "OKTA_SCOPES": "${input:OKTA_SCOPES}",
          "OKTA_PRIVATE_KEY": "${input:OKTA_PRIVATE_KEY}",
          "OKTA_KEY_ID": "${input:OKTA_KEY_ID}"
        }
      }
    }
  }
}
```

</details>

<details>
<summary><b>Other MCP Clients</b></summary>

To use Okta MCP Server with any other MCP Client, you can manually add this configuration to the client and restart for changes to take effect:

```json
{
  "mcpServers": {
    "okta-mcp-server": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "/path/to/okta-mcp-server",
        "okta-mcp-server"
      ],
      "env": {
        "OKTA_ORG_URL": "<OKTA_ORG_URL>",
        "OKTA_CLIENT_ID": "<OKTA_CLIENT_ID>",
        "OKTA_SCOPES": "<OKTA_SCOPES>",
        "OKTA_PRIVATE_KEY": "<PRIVATE_KEY_IF_NEEDED>",
        "OKTA_KEY_ID": "<KEY_ID_IF_NEEDED>"
      }
    }
  }
}
```

</details>

### Authenticate with Okta

The server supports two authentication methods. Choose the one that best fits your use case.

**Method 1: Device Authorization Grant (Interactive)**

1. In your Okta org, create a **new App Integration**.
2. Select **OIDC - OpenID Connect** and **Native Application**.
3. Under **Grant type**, ensure **Device Authorization** is checked.
4. Go to the Okta API Scopes tab and Grant permissions for the APIs you need (e.g., okta.users.read, okta.groups.manage).
5. Save the application and copy the **Client ID**.
6. **Documentation:** [Okta Device Authorization Grant Guide](https://developer.okta.com/docs/guides/device-authorization-grant/main/)

**Method 2: Private Key JWT (Browserless)**

1. **Create App:** In your Okta org, create a **new App Integration**. Select **API Services**. Save the app and copy the **Client ID**.
2. **Configure Client Authentication:**
   * On the app's **General** tab, find the **Client Credentials** section and click **Edit**.
   * Disable **Require Demonstrating Proof of Possession (DPoP) header in token requests**.
   * Select **Public key / Private key** for the authentication method.
3. **Add a Public Key:** You have two options for adding a key.
   * **Option A: Generate Key in Okta (Recommended)**
     1. In the **Public keys** section, click **Add key**.
     2. In the dialog, choose **Generate new key**.
     3. Okta will instantly generate a key pair. **Download or save the private key** (`private.pem`) and store it securely.
     4. Copy the **Key ID (KID)** displayed for the newly generated key.
   * **Option B: Use Your Own Key**
     1. Generate a key pair locally using the following `openssl` commands:
        ```bash
        # Generate a 2048-bit RSA private key
        openssl genpkey -algorithm RSA -out private.pem -pkeyopt rsa_keygen_bits:2048
        
        # Extract the public key from the private key
        openssl rsa -in private.pem -pubout -out public.pem
        ```
     2. Click **Add key** and paste the contents of your **public key** (`public.pem`) into the dialog.
     3. Copy the **Key ID (KID)** displayed for the key you added.
4. **Grant API Scopes:** Go to the **Okta API Scopes** tab and **Grant** permissions for the APIs you need.
5. **Assign Admin Roles:** Go to the **Admin roles** tab and assign the appropriate admin role to this application.

### Verify your integration

Restart your MCP Client (Claude Desktop, VS Code, etc.) and ask it to help you manage your Okta tenant:

> Show me the users in my Okta organization

## 🛠️ Supported Tools

The Okta MCP Server provides the following tools for LLMs to interact with your Okta tenant:

Tools marked *requires confirmation* (every delete and deactivate tool, `unlock_user`, and `update_policy` and `update_policy_rule`, which replace the whole policy or rule) ask you to confirm through your MCP client's elicitation prompt before calling Okta. This works on both the handshake-era protocol (up to `2025-11-25`) and `2026-07-28`. If the client cannot show a confirmation prompt, the tool does nothing and returns `"performed": false` with the reason. Every decision (approved, declined or refused) is written to the server log with the tool name and target.

`get_logs` and `get_login_failures` wrap externally supplied text in log events (User-Agent, attempted username, outcome reasons, IdP debug data) in `[UNTRUSTED_DATA] ... [/UNTRUSTED_DATA]` and add a `_meta.untrusted_content` note, so the model treats those values as data.

### Users

| Tool                            | Description                                              | Usage Examples                                                                                                                                                |
| ------------------------------- | -------------------------------------------------------- |---------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `list_users`                    | List all users in your Okta organization                | - `Show me the users in my Okta org` <br> - `Find users with 'john' in their name` <br> - `What users do I have in the Engineering department?`                 |
| `get_user`                      | Get detailed information about a specific user          | - `Show me details for user john.doe@company.com` <br> - `Get information about user ID 00u1234567890` <br> - `What groups is Jane Smith a member of?`        |
| `create_user`                   | Create a new user in your Okta organization             | - `Create a new user named John Doe with email john.doe@company.com` <br> - `Add a new employee to the Sales department` <br> - `Set up a contractor account` |
| `update_user`                   | Update an existing user's profile information           | - `Update John Doe's department to Engineering` <br> - `Change the phone number for user jane.smith@company.com` <br> - `Update the manager for this user`    |
| `deactivate_user`               | Deactivate a user, making them inactive (requires confirmation) | - `Deactivate the user john.doe@company.com` <br> - `Disable access for former employee Jane Smith` <br> - `Suspend the contractor account temporarily`       |
| `delete_deactivated_user`       | Permanently delete a deactivated user (requires confirmation) | - `Delete the deactivated user john.doe@company.com` <br> - `Remove former employee Jane Smith permanently` <br> - `Clean up old contractor accounts`         |
| `unlock_user`                   | Unlock a locked-out user so they can sign in with their existing credentials (requires confirmation) | - `Unlock jane.doe@company.com, she is locked out` <br> - `Clear the lockout on this account` |
| `get_user_profile_attributes`   | Retrieve all supported user profile attributes          | - `What user profile fields are available?` <br> - `Show me all the custom attributes we can set` <br> - `List the standard Okta user attributes`             |
| `list_user_devices`             | List the devices a user has enrolled, with platform, OS and posture (no hardware identifiers) | - `Which devices has jane.doe@company.com enrolled?` <br> - `Is this admin signing in from a managed device?` |

### Groups

| Tool                    | Description                                       | Usage Examples                                                                                                                                                |
| ----------------------- | ------------------------------------------------- |---------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `list_groups`           | List all groups in your Okta organization        | - `Show me the groups in my Okta org` <br> - `Find groups with 'Engineering' in their name` <br> - `What security groups do we have?`                         |
| `get_group`             | Get detailed information about a specific group  | - `Show me details for the Engineering group` <br> - `How many members are in the Administrators group?` <br> - `What applications are assigned to Sales?`    |
| `create_group`          | Create a new group                                | - `Create a new group called DevOps Team` <br> - `Set up a security group for the Finance department` <br> - `Add a group for temporary contractors`          |
| `update_group`          | Update an existing group's information            | - `Update the description for the Engineering group` <br> - `Change the name of the Sales group to Revenue Team` <br> - `Modify the Finance group settings`   |
| `delete_group`          | Delete a group (requires confirmation)            | - `Delete the old Marketing group` <br> - `Remove the temporary project group` <br> - `Clean up unused security groups`                                       |
| `list_group_users`      | List all users who are members of a group        | - `Who are the members of the Engineering group?` <br> - `Show me all administrators` <br> - `List users in the Finance department`                           |
| `list_group_apps`       | List all applications assigned to a group        | - `What applications does the Engineering group have access to?` <br> - `Show apps assigned to Sales team` <br> - `List all applications for Administrators`  |
| `add_user_to_group`     | Add a user to a group                             | - `Add john.doe@company.com to the Engineering group` <br> - `Give Jane Smith access to the Finance applications` <br> - `Add the new hire to the Sales team` |
| `remove_user_from_group`| Remove a user from a group                        | - `Remove john.doe@company.com from the Engineering group` <br> - `Revoke Jane's admin privileges` <br> - `Remove the contractor from the Finance group`      |

### Applications

| Tool                          | Description                                       | Usage Examples                                                                                                                                                |
| ----------------------------- | ------------------------------------------------- |---------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `list_applications`           | List all applications in your Okta organization  | - `Show me the applications in my Okta org` <br> - `Find applications with 'API' in their name` <br> - `What SSO applications do we have configured?`         |
| `get_application`             | Get detailed information about a specific app    | - `Show me details for the Salesforce application` <br> - `What are the callback URLs for our mobile app?` <br> - `Get the client ID for our web application` <br> - `Which SAML attributes does the Salesforce app send?` |
| `create_application`          | Create a new application                          | - `Create a new SAML application for our HR system` <br> - `Set up a new API service application` <br> - `Add a mobile app integration`                       |
| `update_application`          | Update an existing application                    | - `Update the callback URLs for our web app` <br> - `Change the logo for the Salesforce application` <br> - `Modify the SAML settings for our HR system`      |
| `delete_application`          | Delete an application (requires confirmation)     | - `Delete the old legacy application` <br> - `Remove the unused test application` <br> - `Clean up deprecated integrations`                                   |
| `activate_application`        | Activate an application                           | - `Activate the new HR application` <br> - `Enable the Salesforce integration` <br> - `Turn on the mobile app for users`                                      |
| `deactivate_application`      | Deactivate an application (requires confirmation) | - `Deactivate the legacy CRM application` <br> - `Temporarily disable the mobile app` <br> - `Turn off access to the test environment`                        |
| `list_catalog_apps`           | Browse the OIN app catalog (find an app's `name` + features) | - `Find a SCIM 2.0 test app in the catalog` <br> - `Search the OIN catalog for Slack`                                                                        |
| `get_catalog_app`             | Get a single OIN catalog app definition (incl. schema) | - `Show the catalog definition for the SCIM 2.0 test app`                                                                                                    |
| `install_oin_app`             | Install an instance of an OIN catalog app (e.g. a provisioning-capable SCIM app) | - `Install the SCIM 2.0 test app as "HR Directory Sync"` <br> - `Add the Slack OIN app to my org`                                                            |
| `list_application_users`      | List the users assigned to an app, directly (`USER`) or through a group (`GROUP`) | - `Who has access to Salesforce?` <br> - `Which users got the AWS app through a group?`                                                             |
| `list_application_group_assignments` | List the groups assigned to an app, with each assignment's profile | - `Which groups give access to Workday?` <br> - `What role does the Engineering group get in Jira?`                                                 |
| `get_app_user`                | Get one user's assignment to an app, including the app profile | - `Is jane.doe@company.com assigned to Slack, and with what role?`                                                                                  |

### Policies

| Tool                        | Description                                    | Usage Examples                                                                                                                                                |
| --------------------------- | ---------------------------------------------- |---------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `list_policies`             | List all policies in your Okta organization   | - `Show me the security policies` <br> - `What password policies do we have?` <br> - `List all MFA enrollment policies`                                       |
| `get_policy`                | Get detailed information about a policy       | - `Show me the details of our password policy` <br> - `What are the MFA requirements?` <br> - `Display the sign-on policy for contractors`                    |
| `create_policy`             | Create a new policy                            | - `Create a new password policy for contractors` <br> - `Set up MFA requirements for high-risk applications` <br> - `Add a sign-on policy for remote workers` |
| `update_policy`             | Replace an existing policy (requires confirmation) | - `Update the password complexity requirements` <br> - `Modify the MFA policy for executives` <br> - `Change the session timeout for contractors`             |
| `delete_policy`             | Delete a policy (requires confirmation)        | - `Delete the old password policy` <br> - `Remove the deprecated MFA policy` <br> - `Clean up unused security policies`                                       |
| `activate_policy`           | Activate a policy                              | - `Activate the new password policy` <br> - `Enable the MFA requirements` <br> - `Turn on the contractor sign-on policy`                                      |
| `deactivate_policy`         | Deactivate a policy (requires confirmation)    | - `Deactivate the old security policy` <br> - `Temporarily disable MFA for testing` <br> - `Turn off the strict password requirements`                        |
| `list_policy_rules`         | List all rules for a specific policy          | - `Show me all rules for the password policy` <br> - `What MFA rules are configured?` <br> - `List the exceptions in our sign-on policy`                      |
| `get_policy_rule`           | Get detailed information about a policy rule  | - `Show me the details of the contractor MFA rule` <br> - `What are the conditions for the VPN access rule?` <br> - `Display the emergency access rule`       |
| `create_policy_rule`        | Create a new rule for a policy                 | - `Add an exception rule for executives` <br> - `Create a rule for contractor access` <br> - `Set up emergency access rules for IT admins`                    |
| `update_policy_rule`        | Replace an existing policy rule (requires confirmation) | - `Update the location restrictions for remote workers` <br> - `Modify the device trust requirements` <br> - `Change the risk-based authentication settings`  |
| `delete_policy_rule`        | Delete a rule from a policy (requires confirmation) | - `Delete the old contractor exception` <br> - `Remove the deprecated VPN rule` <br> - `Clean up unused policy exceptions`                                    |
| `activate_policy_rule`      | Activate a policy rule                         | - `Activate the new emergency access rule` <br> - `Enable the contractor restrictions` <br> - `Turn on the location-based access rule`                        |
| `deactivate_policy_rule`    | Deactivate a policy rule (requires confirmation) | - `Deactivate the old emergency rule` <br> - `Temporarily disable location restrictions` <br> - `Turn off the device trust requirements for testing`          |

### Logs

| Tool        | Description                              | Usage Examples                                                                                                                                             |
| ----------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `get_logs`  | Retrieve system logs from your Okta org | - `Show me recent login attempts` <br> - `Find failed logins from the past 24 hours` <br> - `Get authentication logs for user john.doe@company.com`     |
| `get_login_failures` | Investigate a login failure — returns authentication failures (`FAILURE`) **and** policy-blocked sign-ins (`DENY`) in one call, and names the policy rule behind each denial | - `Why can't jane.doe@company.com log in?` <br> - `Show me denied sign-ins from the last hour` <br> - `Investigate login failures for this user`     |

For `DENY` events, both log tools surface the denying policy rule's identity — `policy_id`, `rule_id`,
`rule_name`, `rule_priority` and `policy_type`, each present only when the event reported it — under
`denying_rules`, together with a `guidance` list telling the model to call `get_policy_rule` /
`list_policy_rules` (which need `okta.policies.read`) to read what the rule actually required. A DENY
event records only *that* a rule denied, never *what* it required, so the rule itself must be fetched
before a root cause is stated. The identity is read from `debugContext.debugData`, which Okta documents
as a troubleshooting aid rather than a stable data contract; a missing field means "not reported by this
event" and is never a meaningful negative. Because `debugData` is third-party data, `denying_rules`
follows the same untrusted-content boundary as the log events: `rule_name` and `policy_type` are wrapped
in `[UNTRUSTED_DATA]` markers, `policy_id` / `rule_id` are kept only when they are an exact Okta object ID (20 letters/digits),
and the server-written `summary` and `guidance` never repeat any of these values. A `DENY` query that
returns no events gets no `guidance`. The guidance also explains how to read `policyRulePriority`:
rules evaluate in priority order, a lower number evaluates earlier, the first match wins, and a denial
from the policy's catch-all rule means **no permissive rule matched** — not that a specific rule examined
and rejected the user. The two call for different fixes.

### Security Visibility (read-only)

| Tool                          | Scope                      | Description                                                        | Usage Examples                                                                                       |
| ----------------------------- | -------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `list_api_tokens`             | `okta.apiTokens.read`      | List API token metadata (owner, client, expiry, network); never token values | - `Which API tokens exist and who owns them?` <br> - `Are any API tokens unrestricted by network?`   |
| `list_authenticators`         | `okta.authenticators.read` | List authenticators with status and non-secret settings            | - `Which authenticators are active?` <br> - `Is email allowed for authentication or only recovery?` |
| `list_admin_role_assignments` | `okta.roles.read`          | List users holding admin roles and the roles assigned to each      | - `Who are our Super Admins?` <br> - `Which admin roles come from group assignment?`                |
| `list_app_admin_roles`        | `okta.roles.read`          | List admin roles assigned to a service app by OAuth `client_id`    | - `What admin roles does our Terraform service app hold?`                                           |
| `list_custom_roles`           | `okta.roles.read`          | List custom admin roles and the permissions each grants            | - `What can the custom role assigned to our automation user do?`                                    |
| `list_network_zones`          | `okta.networkZones.read`   | List network zones with their IP ranges, locations and ASNs        | - `Which IPs does the zone in our VPN sign-on rule allow?`                                          |
| `list_policy_apps`            | `okta.policies.read`       | List the apps an app sign-in policy is applied to                  | - `Which apps use the Password only policy?`                                                        |
| `list_user_factors`           | `okta.users.read`          | List a user's enrolled factors (type and status, no profile)       | - `Does this admin have a security key enrolled?`                                                   |

Set `OKTA_MCP_READ_ONLY=true` to disable every tool that needs a `.manage` scope, and any tool without a scope mapping, regardless of `OKTA_SCOPES`. Direct calls to write tools are rejected as well.

### Limiting which tools load

Fewer tools means less of the client's context spent on tool descriptions and fewer calls that Okta refuses. Three settings narrow the tool list, applied in this order. Each one can only hide tools, never bring back one an earlier step hid. `get_scope_status` always stays, and it reports what each step hid and why.

1. **Toolsets** (`OKTA_MCP_TOOLSETS`, at startup). A comma-separated list of tool groups to load, for example `OKTA_MCP_TOOLSETS=users,groups,system_logs`. When unset, every group loads. An unknown name stops the server at startup. The groups match the folders under `src/okta_mcp_server/tools/`:

   | Toolset            | Tools                                                                  |
   | ------------------ | ---------------------------------------------------------------------- |
   | `users`            | Users, user profile attributes, a user's groups, factors and devices |
   | `groups`           | Groups and group membership                                            |
   | `group_rules`      | Group rules                                                            |
   | `applications`     | Applications, app user and group assignments, group push mappings, OIN catalog |
   | `policies`         | Policies and policy rules                                              |
   | `device_assurance` | Device assurance policies                                              |
   | `system_logs`      | System log and login failure analysis                                  |
   | `roles`            | Admin role assignments and custom roles                                |
   | `api_tokens`       | API token metadata                                                     |
   | `authenticators`   | Authenticators                                                         |
   | `network_zones`    | Network zones                                                          |
   | `customization`    | Brands, themes, sign-in and error pages, email templates, domains      |

2. **Scopes** (`OKTA_SCOPES` and `OKTA_MCP_READ_ONLY`, at startup), as described above.

3. **Okta admin role** (`OKTA_MCP_ROLE_FILTERING`, per user). Show each user only the tools their Okta admin roles can use. Every user who signs in to the HTTP server gets the same OAuth scopes, but Okta then limits what each user can do by their admin role, so without this a Help Desk Administrator sees the same write tools as a Super Administrator. The server reads the signed-in user's role assignments (`GET /api/v1/users/{userId}/roles`, with the user's own token), hides the tools those roles can't use from `tools/list`, and refuses calls to them.

   - **On by default**, but it only runs when `okta.roles.read` is in `OKTA_SCOPES`, because the lookup needs it. Without that scope the server logs a warning at startup and keeps the scope-based list. Set `OKTA_MCP_ROLE_FILTERING=false` to turn it off. It defaults to on because it can only hide tools that Okta would refuse anyway, and on any doubt it keeps today's list.
   - **Fail safe.** If the roles can't be read (network error, an error response from Okta, or a token without `okta.roles.read`), the user keeps the scope-based list and the server logs a warning. Okta may only let some admins read role assignments, possibly only Super Administrators, so other admins may see the scope-based list. `get_scope_status` reports `"status": "fallback"` when this happens.
   - **Custom roles and unknown role types are not narrowed.** A user holding one keeps the scope-based list, and the server logs it. Only `ACTIVE` assignments count, and a user with several roles gets the union of what they allow.
   - **Users with no admin role** see only `get_scope_status`, which tells them why.
   - **Cache.** Each user's roles are kept for `OKTA_MCP_ROLE_CACHE_TTL` seconds. This defaults to `OKTA_TOKEN_CACHE_TTL`, or 60 when that is unset or `0`. A failed lookup is retried after at most 30 seconds. A role change can take up to the TTL to show up.
   - **stdio.** With the device authorization flow, filtering uses the user token already stored in the keyring, once one exists. Listing tools never starts a sign-in, so the first session before sign-in shows the scope-based list. Private Key JWT (service app) tokens have no user, so they keep the scope-based list.
   - The filter works per request from the caller's token, not from session state, so it behaves the same on session-based connections and on the stateless 2026-07-28 protocol.

   Role to tool mapping, based on Okta's [standard administrator role comparison](https://help.okta.com/en-us/content/topics/security/administrators-admin-comparison.htm) and the [IAM-based standard roles](https://developer.okta.com/docs/api/openapi/okta-management/guides/roles). A role that can act on part of a resource, such as targeted groups or app sign-on policies, gets that resource's tools. Okta still refuses what the role can't do.

   | Role                          | Read tools                                                                  | Write tools                                                                                  |
   | ----------------------------- | --------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
   | `SUPER_ADMIN`                 | All                                                                         | All                                                                                          |
   | `ORG_ADMIN`                   | All except admin roles                                                      | Users, groups, policies, device assurance, customization (brands, templates, domains)        |
   | `READ_ONLY_ADMIN`             | All except admin roles                                                      | None                                                                                         |
   | `APP_ADMIN`                   | Users, groups, apps, policies, logs                                         | Apps, policies                                                                               |
   | `USER_ADMIN` (Group Admin)    | Users, groups, logs                                                         | Users, groups                                                                                |
   | `GROUP_MEMBERSHIP_ADMIN`      | Users, groups                                                               | Groups                                                                                       |
   | `HELP_DESK_ADMIN`             | Users, groups                                                               | None                                                                                         |
   | `MOBILE_ADMIN`                | Users, groups, apps, policies, device assurance, authenticators, network zones, logs, brands | Policies, device assurance                                                   |
   | `REPORT_ADMIN`                | Logs                                                                        | None                                                                                         |
   | `API_ACCESS_MANAGEMENT_ADMIN` | Users, groups, apps, logs                                                   | Apps                                                                                         |
   | `ACCESS_CERTIFICATIONS_ADMIN` | Users, groups, apps                                                         | None                                                                                         |
   | `ACCESS_REQUESTS_ADMIN`       | Users, groups, apps                                                         | Apps                                                                                         |
   | `WORKFLOWS_ADMIN`             | None                                                                        | None                                                                                         |
   | `CUSTOM`, other types         | Not narrowed                                                                | Not narrowed                                                                                 |

   "Groups" includes group rules. The mapping is by scope, so it can't tell apart operations that share one: a Group Membership Administrator also sees `create_group`, which Okta refuses for that role. It can also hide a tool the role is allowed to use: a Help Desk Administrator can unlock users in Okta, but `unlock_user` needs `okta.users.manage`, which that role isn't mapped to, so it doesn't see the tool.

## 🔐 Authentication

The Okta MCP Server uses the Okta Management API and requires authentication to access your Okta tenant.

### Authentication Flow

The server uses OAuth 2.0 device authorization flow for secure authentication with Okta, or Private Key JWT for browserless authentication. Your credentials are managed securely and are never exposed in plain text.

### Initial Setup

The MCP Server will automatically initiate the appropriate authentication flow based on your configuration:

- **Device Authorization Grant**: Interactive browser-based authentication
- **Private Key JWT**: Browserless authentication using client credentials

Tokens are kept in the system keyring, per org URL and client ID, and refreshed when they expire. If you add an `okta.*` scope to `OKTA_SCOPES` after signing in, the next tool call notices the cached token lacks it and signs in again to request it (a refresh can't add scopes). If Okta still doesn't grant it, usually because the scope isn't granted to the Okta app, the server keeps the existing token and doesn't ask again for the same scopes for a day, across restarts. `get_scope_status` lists the scopes the current token holds (`granted_scopes`) and the configured ones it is missing (`configured_not_granted`).

If a sign-in or refresh fails during a tool call, that call returns an error and the server keeps running. When several server processes share one keyring entry (same org and client), a process whose refresh is rejected because another process refreshed first uses the token that process stored instead of starting a new sign-in.

> [!NOTE]
> Device authorization flow is not supported for **private cloud** tenants. Private Cloud users should use Private Key JWT authentication with client credentials.

> [!IMPORTANT]
> Using the MCP Server will consume Management API rate limits according to your subscription plan. Refer to the [Rate Limit Policy](https://developer.okta.com/docs/reference/rate-limits/) for more information.

## 🩺 Troubleshooting

When encountering issues with the Okta MCP Server, several troubleshooting options are available to help diagnose and resolve problems.

### 🐞 Debug Mode

Enable debug mode for more detailed logging:

```bash
export OKTA_LOG_LEVEL=DEBUG
```

> [!TIP]
> Debug mode is particularly useful when troubleshooting connection or authentication issues.

### 🚨 Common Issues

1. **Authentication Failures**
   - Ensure you have the correct permissions in your Okta tenant
   - Verify your `OKTA_ORG_URL`, `OKTA_CLIENT_ID`, and `OKTA_SCOPES` are correct
   - Check that your application has the necessary API scopes granted. Call `get_scope_status`: `configured_not_granted` lists the configured scopes Okta left out of the token

2. **MCP Client Can't Connect to the Server**
   - Restart your MCP client after installation
   - Verify the server path is correct in your configuration
   - Check that `uv` is installed and accessible in your PATH

3. **API Errors or Permission Issues**
   - Enable debug mode with `export OKTA_LOG_LEVEL=DEBUG`
   - Verify your Okta application has the required scopes
   - Ensure your application has appropriate admin roles assigned
   - Check the Okta System Log for detailed error information

4. **Docker: "No recommended backend was available" (Keyring Error)**
   - Docker containers don't have a system keyring. Set the environment variable:
     ```bash
     -e PYTHON_KEYRING_BACKEND=keyrings.alt.file.PlaintextKeyring
     ```
   - Use a volume to persist tokens: `-v okta-keyring:/home/appuser/.local/share/python_keyring`
   - Alternatively, use Private Key JWT authentication which doesn't require keyring storage

5. **Docker: "Invalid code" when using Device Authorization**
   - The MCP client may restart the server, generating a new device code
   - Copy the URL immediately from the logs and complete authentication quickly
   - Consider using Private Key JWT authentication for Docker environments
   - Use a persistent volume to cache tokens and avoid repeated authentication

6. **"Claude's response was interrupted..." Error**
   - This typically happens when Claude hits its context-length limit
   - Try to be more specific and keep queries concise
   - Break large requests into smaller, focused operations

> [!TIP]
> Most connection issues can be resolved by restarting both the server and your MCP client.

## 📋 Debug Logs

Enable debug mode to view detailed logs:

```bash
export OKTA_LOG_LEVEL=DEBUG
```

You can also specify a log file:

```bash
export OKTA_LOG_FILE="/path/to/okta-mcp.log"
```

## 👨‍💻 Development

### Building from Source

```bash
# Clone the repository
git clone https://github.com/okta/okta-mcp-server.git
cd okta-mcp-server

# Install dependencies
uv sync

# Run the server directly
uv run okta-mcp-server
```

### Development Scripts

```bash
# Run with debug logs enabled
OKTA_LOG_LEVEL=DEBUG uv run okta-mcp-server

# Run tests
uv run pytest

# Install in development mode
uv pip install -e .
```

> [!NOTE]
> This server requires [Python 3.8 or higher](https://python.org/downloads) and [uv](https://docs.astral.sh/uv/).

## 🔒 Security

The Okta MCP Server prioritizes security:

- Credentials are managed through secure authentication flows
- No sensitive information is stored in plain text  
- Authentication uses OAuth 2.0 device authorization flow or Private Key JWT
- Supports fine-grained API scope permissions
- Easy credential management through environment variables

> [!IMPORTANT]
> For security best practices, always review the permissions requested during the authentication process to ensure they align with your security requirements.

> [!CAUTION]
> Always use the principle of least privilege when granting API scopes to your Okta application.

## 🧪 Security Scanning

We recommend regularly scanning this server, and any other MCP-compatible servers you deploy, with community tools built to surface protocol-level risks and misconfigurations.

These scanners help identify issues across key vulnerability classes including: server implementation bugs, tool definition and lifecycle risks, interaction and data flow weaknesses, and configuration or environment gaps.

If you discover a vulnerability, please follow our [responsible disclosure process](https://www.okta.com/security/).

## 💬 Feedback and Contributing

We appreciate feedback and contributions to this project! Before you get started, please see:

- [Okta's general contribution guidelines](CONTRIBUTING.md)

### Reporting Issues

To provide feedback or report a bug, please [raise an issue on our issue tracker](https://github.com/okta/okta-mcp-server/issues).

### Vulnerability Reporting

Please do not report security vulnerabilities on the public GitHub issue tracker. Please follow the [responsible disclosure process](https://www.okta.com/security/).

## 📄 License

This project is licensed under the Apache 2.0 license. See the [LICENSE](LICENSE) file for more info.

---

## What is Okta?

<p align="center">
  <picture>
    <img alt="Okta Logo" src="assets/logo.png" width="150">
  </picture>
</p>
<p align="center">
  Okta is the leading independent identity provider. To learn more checkout <a href="https://www.okta.com/why-okta/">Why Okta?</a>
</p>

Copyright © 2025-Present, Okta, Inc.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0. Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.

