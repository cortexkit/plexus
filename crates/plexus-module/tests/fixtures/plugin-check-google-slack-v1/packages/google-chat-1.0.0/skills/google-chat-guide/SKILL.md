---
name: google-chat-guide
description: "Find messages and manage reading and notifications in Google Chat."
---

# Google Chat

Your Fonso can find and read Chat messages, see conversation members, mark conversations as read or unread, and manage notifications. This plugin does not send messages. Changes ask you first.

Google lists 8 tools at `https://chatmcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/chat/api/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

- `https://www.googleapis.com/auth/chat.memberships.readonly`: [List conversation members](https://developers.google.com/workspace/chat/api/reference/mcp/tools_list/list_memberships#authorization-scopes).
- `https://www.googleapis.com/auth/chat.messages.readonly`: [List and read messages](https://developers.google.com/workspace/chat/api/reference/mcp/tools_list/list_messages#authorization-scopes).
- `https://www.googleapis.com/auth/chat.spaces.readonly`: [Find conversations](https://developers.google.com/workspace/chat/api/reference/mcp/tools_list/search_conversations#authorization-scopes).
- `https://www.googleapis.com/auth/chat.users.readstate`: [Mark conversations as read](https://developers.google.com/workspace/chat/api/reference/mcp/tools_list/mark_as_read#authorization-scopes).
- `https://www.googleapis.com/auth/chat.users.spacesettings`: [Manage notifications](https://developers.google.com/workspace/chat/api/reference/mcp/tools_list/update_notification_settings#authorization-scopes).
