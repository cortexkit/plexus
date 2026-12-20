---
name: google-tasks-guide
description: "Read and manage tasks and lists in Google Tasks."
---

# Google Tasks

Your Fonso can read and organize tasks and lists, create tasks, and mark tasks complete or incomplete. Changes ask you first. This plugin does not delete tasks.

Google lists 11 tools at `https://tasksmcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/tasks/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

[Google's Tasks MCP setup guide](https://developers.google.com/workspace/tasks/guides/configure-mcp-server#set_up_the_oauth_consent_screen) lists these scopes for the server without a per-tool breakdown:

- `https://www.googleapis.com/auth/tasks`
- `https://www.googleapis.com/auth/tasks.readonly`
