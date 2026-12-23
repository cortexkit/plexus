---
name: google-calendar-guide
description: "Find and manage events in Google Calendar."
---

# Google Calendar

Your Fonso can find and read events, suggest meeting times, and create, edit, answer or delete events. Changes ask you first; deleting asks every time.

Changes reach other people. By default Google emails all guests when an event is created, changed or deleted, and guests outside the company when you answer an invitation. Set `notificationLevel` to `NONE` only if the person wants no email.

On a company's Google Workspace account, Google can want a confirmation before it shows events from outside the company. The person then gets a card, and the call waits for the answer. A flow has nobody to ask, so there such a read is refused. The company's administrator can change this. Personal accounts aren't affected.

[Google's 9 tools](https://developers.google.com/workspace/calendar/api/v3/reference/mcp) may change.

## Sign-in access

- `https://www.googleapis.com/auth/calendar.calendarlist.readonly`: see your calendar list.
- `https://www.googleapis.com/auth/calendar.events`: read, suggest times for, [edit](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/update_event#authorization-scopes) and [delete](https://developers.google.com/workspace/calendar/api/v3/reference/mcp/tools_list/delete_event#authorization-scopes) events.
