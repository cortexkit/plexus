---
name: google-sheets-guide
description: "Read and edit spreadsheets in Google Sheets."
---

# Google Sheets

Your Fonso can read spreadsheet data, update values and formulas, and organize sheets. Changes ask you first.

Google lists 9 tools at `https://sheetsmcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/sheets/api/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

- `https://www.googleapis.com/auth/spreadsheets`: Google lists this scope for both [reading](https://developers.google.com/workspace/sheets/api/reference/mcp/tools_list/get_spreadsheet#authorization-scopes) and [editing](https://developers.google.com/workspace/sheets/api/reference/mcp/tools_list/update_spreadsheet#authorization-scopes) spreadsheets. The plugin does not request access to other Drive files.
