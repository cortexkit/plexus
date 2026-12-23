---
name: google-contacts-guide
description: "Find people in Google Contacts and in your organization's directory."
---

# Google Contacts

Your Fonso can look up the signed-in person's profile, search their contacts, and search their organization's Google Workspace directory. These reads don't ask first. Google's server has no tools that add, change or delete contacts.

Google requires that the person confirms a match before it is used elsewhere, such as in an email or event. Show the name and address found, even for a single result, and wait for their answer.

Google lists 3 tools at `https://people.googleapis.com/mcp/v1` in its [MCP reference](https://developers.google.com/people/api/mcp). The tools come from Google and may change; a new tool that makes changes would ask first.

## Sign-in access

[Google's setup guide](https://developers.google.com/people/v1/configure-mcp-server#set_up_the_oauth_consent_screen) lists one read-only permission per tool:

- `https://www.googleapis.com/auth/contacts.readonly`: `search_contacts`.
- `https://www.googleapis.com/auth/directory.readonly`: `search_directory_people`.
- `https://www.googleapis.com/auth/userinfo.profile`: `get_user_profile`.
