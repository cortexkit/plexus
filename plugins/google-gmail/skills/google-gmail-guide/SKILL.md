---
name: google-gmail-guide
description: "Read Gmail, send email, work with drafts, and organize messages and threads."
---

# Gmail

Your Fonso can search, read and organize Gmail, write drafts and send new plain-text email.

`send_message` shows the person the whole email (From, To, Cc, Bcc, Subject, body). It goes out once after Send, or without a card if their saved email rule covers every recipient. If you don't know whether a send worked, never repeat it: check Sent mail and ask.

Sending can't yet include attachments, HTML or a signature, or use a saved draft. `reply` and `forward` don't work yet. Create a draft instead, which can carry attachments, HTML or a reply, and ask the person to send it in Gmail.

Creating and editing drafts doesn't ask. Other changes ask first; moving mail to Trash always asks.

On a company's Google Workspace account, Google can want a confirmation before it shows mail from outside the company. The person then gets a card, and the call waits for the answer. A flow has nobody to ask, so there such a read is refused. The company's administrator can change this. Personal accounts aren't affected.

[Google's 30 tools](https://developers.google.com/workspace/gmail/api/reference/mcp) may change.

## Sign-in access

- `https://www.googleapis.com/auth/gmail.modify`: read, organize, draft and [send](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/send_message#authorization-scopes).
- `https://www.googleapis.com/auth/gmail.settings.basic`: `create_filter`.
