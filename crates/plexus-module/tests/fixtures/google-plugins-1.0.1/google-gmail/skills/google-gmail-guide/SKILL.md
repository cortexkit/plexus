---
name: google-gmail-guide
description: "Read Gmail, work with drafts, and organize messages and threads."
---

# Gmail

Your Fonso can search and read Gmail, create and edit drafts, and organize mail. Creating and editing drafts does not ask first while Gmail marks those tools as ordinary writes. Other changes, including moving mail to Trash, ask first. This plugin does not send, reply to, or forward email.

Google lists 25 tools at `https://gmailmcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/gmail/api/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

- `https://www.googleapis.com/auth/gmail.modify`: [Gmail’s per-tool authorization reference](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/trash_message#authorization-scopes) lists this scope for trashing email; the same scope covers reading mail, editing drafts, and organizing mail.
- `https://www.googleapis.com/auth/gmail.settings.basic`: [Google’s Gmail setup guide](https://developers.google.com/workspace/gmail/api/guides/configure-mcp-server#set_up_the_oauth_consent_screen) requires a settings scope for `create_filter`.
