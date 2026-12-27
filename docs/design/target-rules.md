# Target rules

Target rules let a person decide where a Fonso can act through a service
connection. For example, an approval card can offer to always allow one
Fonso to send mail to `alex@example.com`. The rule does not grant access to
the connection. Plexus still checks the caller's grants, connection policy,
resource filters and other governance requirements.

## Declaring targets

A reviewed action declares its destinations in `targets`. For example,
an email action can declare all three address fields:

```json
{
  "targets": [
    { "pointer": "/to", "kind": "email" },
    { "pointer": "/cc", "kind": "email" },
    { "pointer": "/bcc", "kind": "email" }
  ]
}
```

- `pointer` follows explicitly typed properties to a string or an array of
  strings in the reviewed argument schema. A final `/*/field` selects the field
  on every object in an array; numeric array positions are not supported.
- `kind` is `email` for a mailbox address or `web.host` for the host of an HTTP
  or HTTPS URL. Web rules match the host, not the port, path or query.
- `optional` defaults to `false` and must agree with the schema's required
  fields. It allows the named field to be absent, not a malformed value to be
  ignored.

REST actions use `http.args_schema`; MCP actions with targets supply a reviewed
`input_schema`. A missing reviewed manifest or action is refused, and a stored
schema that does not support its reviewed declaration is not eligible to run.
Plexus normalizes and deduplicates targets before matching. A missing required
field, a malformed target or an entirely empty set refuses the call before it
can ask for consent. Individual address lists can be empty, so a message
can have only Bcc recipients, for example.

## How rules affect a call

Plexus matches live rules for the connection owner, action and caller. The
daemon supplies the caller identity; tool arguments cannot choose it. Rules
can cover a named local Fonso, any local Fonso, a call without a Fonso,
or a specific paired caller. A rule for any local Fonso does not cover paired
callers. For a call without a Fonso its effect decides: a deny for any local
Fonso stops it, because a script that a Fonso starts makes such calls and
nothing tells the two apart. An allow for any local Fonso does not cover it. The
reads that Plexus makes by itself for a watch go on under such a deny; ending
the watch is what stops them.

1. A `block` policy refuses the call even if it already has an approval.
2. Any applicable deny refuses the call, even if a more specific allow
   matches the same target. For each target, Plexus selects the most specific
   applicable deny, or the most specific allow if no deny applies: exact
   address or host before domain before whole action, then a named action before
   `*`, then a specific holder before any local Fonso. One denied target is
   enough to refuse the entire call without asking for consent.
3. If every target has a winning allow, the rules satisfy consent under either
   `allow` or `ask_first`. An email domain matches only that domain; a web domain
   covers the registered domain and its subdomains.
4. Otherwise, an uncovered target requires approval even under `allow`. Unless
   the exact call already has a valid approval, Plexus requests consent if the
   route supports it. A flow that needs consent is refused rather than parked.

For a local action without declared targets, a matching action rule can satisfy
consent. Paired callers keep their existing action-level approval choices, but
an action-level approval does not cover a target on subsequent calls. Plexus
rechecks the applicable authority before dispatch; an approval cannot override
a new block or an applicable deny. The separate paired `permissions/v1`
standing-permission selector still gives exact-claim and claimless rows
precedence over rows for all claims, with deny breaking ties there.

## What the card offers

Approving once sends only the call shown on the card and saves no standing rule.
Declining once also saves no rule. When a local Fonso's call needs approval,
the card can offer to remember the exact uncovered destinations, or to allow
a targetless action. If all uncovered destinations share one eligible domain
of the same kind, the card can also offer that wider scope. Known public email
domains such as `gmail.com` never get a domain option: an address there can be
allowed individually, not as permission to mail everyone on the service.

Eligible paired cards can offer exact and domain choices for their paired
caller, alongside their existing once and standing choices. A standing target
choice saves only the rules shown in that offer, for the identity on the card.
The system keeps the offered choices with the request and checks them against
the current call before granting new authority. Cards for declared targets show
the complete secret-filtered argument preview rather than truncating recipient
lists or message text. Approvals keeps that preview in memory only, while the card
is pending. The labels of the lasting choices, which can name one address or
domain, are part of the card that it stores.

## Managing and backing up rules

The Service Connections app can add a rule through `rules.add` for a named
Fonso or any local Fonso. The app supplies the connection, action, holder
and `allow` or `deny` effect. With a target, it supplies the kind, `exact` or
`domain` scope, and value; without one, the rule covers the action itself.
A tool that sends email (`email_send`) gets no rule this way. Its card can offer
to always allow this Fonso to email one address.
`policies.list` and `policies.set` read and change connection policy; `audit.list`
pages through invoke decisions without returning message text. If one live deny
covers an allow's entire target, action and holder scope, `policies.list` and
`permissions.list` name that deny's ID as `stopped_by` on the allow. A partially covered allow does not
have that field. `rules.add` refuses a completely covered allow with
`stopped_by_deny` and the deny's ID before asking the person to verify.
Adding another allow or changing a policy to `allow` requires Verify it's you
on the computer. Adding a deny does not require that check.

`permissions.list` shows each live rule as a separate Permissions row, with its
own stable ID, holder, allow or deny effect, and a readable description of its
action or destination scope. Card-created rows also identify the card. Use
`permissions.revoke` with the row ID to remove the rule from active use.
Cingulate also queues the revoke durably so it can reach Plexus while it is
offline. See [Permissions revokes](permissions-v1.md#revoke).

Rules live in `store.db`. Revoking an allow rule first appends a record to
`rule-revocations.jsonl` beside the database. Plexus replays the journal at
startup so restoring an older database with the journal cannot revive a revoked
allow. Nightly backup captures the journal after the database. Added
allow rules are not journaled. Deny rules are: adding and revoking one goes to
`restrictions.jsonl` beside the database, so a restore of an older database
can't drop a rule that is still in force. If the database is lost altogether, a
connection that a person makes again starts without the old deny rules. One that
Plexus makes by itself (for a Fonso's bot, a stored search key or the GitHub key)
takes over what the journal has in force for its id.
