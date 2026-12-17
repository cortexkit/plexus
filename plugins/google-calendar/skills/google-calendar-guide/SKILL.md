---
name: google-calendar-guide
description: "Find and manage events in Google Calendar."
---

# Google Calendar

Your Fonso can find and read events, suggest meeting times, and create, edit, or respond to events. Changes ask you first. This plugin does not delete events.

Google lists 8 tools at `https://calendarmcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/calendar/api/v3/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

- `https://www.googleapis.com/auth/calendar.calendarlist.readonly`: [See your calendar list](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/list_calendars#authorization-scopes).
- `https://www.googleapis.com/auth/calendar.events`: Google lists this scope for [reading](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/list_events#authorization-scopes) and [editing](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/update_event#authorization-scopes) events and [suggesting times](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/suggest_time#authorization-scopes).
