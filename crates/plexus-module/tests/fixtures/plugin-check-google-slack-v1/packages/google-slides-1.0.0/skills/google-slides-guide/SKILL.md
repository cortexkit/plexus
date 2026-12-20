---
name: google-slides-guide
description: "Read and edit presentations in Google Slides."
---

# Google Slides

Your Fonso can read slides, view thumbnails, and edit presentations. Changes ask you first.

Google lists 4 tools at `https://slidesmcp.googleapis.com/mcp/v1self` in its [MCP reference](https://developers.google.com/workspace/slides/api/reference/mcp). The tools come from Google and may change. Calls use your Google Workspace sign-in.

## Sign-in access

- `https://www.googleapis.com/auth/presentations`: Google lists this scope for both [reading](https://developers.google.com/workspace/slides/api/reference/mcp/tools_list/read_presentation#authorization-scopes) and [editing](https://developers.google.com/workspace/slides/api/reference/mcp/tools_list/update_presentation#authorization-scopes) presentations. The plugin does not request access to other Drive files.
