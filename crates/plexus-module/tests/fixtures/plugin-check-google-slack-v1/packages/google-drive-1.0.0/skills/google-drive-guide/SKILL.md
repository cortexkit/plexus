---
name: google-drive-guide
description: "Find, read, and manage files in Google Drive."
---

# Google Drive

Your Fonso can find and read files in Drive, see their permissions, and work with files available to the app. Changes ask you first.

Google lists 12 tools at `https://drivemcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/drive/api/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

- `https://www.googleapis.com/auth/drive.file`: [Google’s `update_file` reference](https://developers.google.com/workspace/drive/api/reference/mcp/tools_list/update_file#authorization-scopes) lists this scope for editing files the app can use.
- `https://www.googleapis.com/auth/drive.readonly`: [Google’s `get_shared_drive_metadata` reference](https://developers.google.com/workspace/drive/api/reference/mcp/tools_list/get_shared_drive_metadata#authorization-scopes) lists this scope for reading shared drive metadata.
