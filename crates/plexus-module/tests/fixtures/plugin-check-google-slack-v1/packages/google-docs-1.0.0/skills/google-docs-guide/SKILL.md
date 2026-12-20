---
name: google-docs-guide
description: "Read and edit documents in Google Docs."
---

# Google Docs

Your Fonso can read and edit your Google Docs. Changes ask you first.

Google lists 2 tools at `https://docsmcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/docs/api/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

- `https://www.googleapis.com/auth/documents`: Google lists this scope for both [reading](https://developers.google.com/workspace/docs/api/reference/mcp/tools_list/read_doc#authorization-scopes) and [editing](https://developers.google.com/workspace/docs/api/reference/mcp/tools_list/update_doc#authorization-scopes) documents. The plugin does not request access to other Drive files.
