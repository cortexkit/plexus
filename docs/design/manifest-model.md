# Reviewed vendor manifests

`crates/plexus-core/src/manifest.rs` defines the closed JSON model for
`catalog/*.jsonc`. Unknown fields refuse ingest. Deploy the binary before a
catalog that needs its validation or fields; roll back the catalog before the
binary. Parsing is a necessary check, not a substitute for reviewing vendor
semantics.

## Authority and schemas

- By default risk is reviewed, not inferred from vendor discovery. Writes and destructive
  actions default to ask-first; per-action `ask_first` and recipient declarations can
  widen that floor. Re-ingest propagates risk, tier, ask-first and reconciliation
  metadata to existing REST rows, preserving operator quarantine/status and schema
  pins. Changing that metadata increments the catalog row's generation counter,
  invalidating reservations authorized against the previous counter value.
- REST actions declare `http.args_schema`. MCP actions may declare an exact
  `input_schema`; a discovery mismatch quarantines them. Do not invent a partial
  schema merely to make validation pass: it is compared with the whole vendor
  input schema.
- REST actions may declare `facade_only` at read, write or destructive risk.
  Governance refuses ordinary invokes of these actions, even with a matching
  grant. A reviewed read can be facade-only when its result must stay internal,
  such as a node lookup whose repository the facade must verify before writing.
  No other transport supports this flag; existing reads remain ordinary unless
  their reviewed manifest explicitly declares it.
- Resource-filter keys are dot-delimited object-property paths, such as `owner`
  or `scope.repo`, in at least one reviewed input schema. Dynamic map keys and
  array traversal are not supported. Ingest refuses paths with no reviewed
  declaration. Runtime governance must refuse a configured allowlist whose path
  is missing from the call, including reads. The pinned input schema remains the
  authority on arguments; a filter does not invent an argument.
- Schema-backed REST filters remain: `github_rest` and `github_actions` use
  `owner`/`repo`, and `posthog_rest` uses `project_id`. MCP
  catalogs without full reviewed schemas no longer advertise synthetic filters.
  Known vendor names for a future schema review include DeepWiki `repoName`,
  Sentry `organizationSlug`/`projectSlug`, and Google Calendar `calendarId`.
  A Resend sender domain is not a `from_domain` argument: domain projection needs
  its own reviewed implementation and cannot be expressed by renaming a key.
- An action returning credential material is **never declared**, even when the
  vendor classifies it as a read. Neon `get_connection_string` returns a URI
  containing a database password and is excluded. A reviewed denylist rejects
  that known action name. It does not detect arbitrary secrets, aliases, new
  vendor actions or later output-contract changes; human output review remains
  mandatory.

## Server-listed MCP tools

An S1 or S2 `mcp_remote` manifest can opt in with `"tools": "from_server"`.
Only the server's `tools/list` decides which tools exist. An optional
`actions_baseline` entry overrides the server's classification for a named
tool with reviewed risk, `targets`, and `ask_first`; it does not add a tool.
An override that carries no risk leaves classification to the server's annotations.
Use `"actions_baseline": []` if there are no overrides.
These overrides cannot declare `input_schema`; the server supplies the schema.
Without `tools`, discovery continues to hold undeclared tools for review.

An approval card shows everything the call sends, including for calls from
paired computers: every argument in full, with `[withheld]` only in place of a
credential, and characters that nobody could see written as codes. A text over
80 KiB is cut, and the card says so. Whatever the service, the card carries that
text as a temporary preview, which Approvals keeps in memory only and only while
the card is pending. Plexus clears the call's stored arguments when the call
settles and keeps their hash. If Approvals does not advertise the capability for
that (`transient-preview/v1`, for a mail `transient-preview-once/v1`), or doesn't
take the card, the call is refused `consent_unavailable`: no card is filed and
nothing is sent. `"transient_preview"` on a named tool's override
once chose the temporary preview. It is still accepted with
`"tools": "from_server"` and changes nothing.

A server-listed override can also declare these members. They are refused by
field name on manifests without `"tools": "from_server"`. Agent Plugins declare
the same members per tool in `mcp.json` under `extensions["io.cortexkit"].tools`.

- `args_allowed`: 1–64 unique top-level argument names a call may supply. Each
  name is 1–64 ASCII letters, digits, underscores, or hyphens. An
  extra argument refuses `email_argument_unsupported` with the field name,
  before a card or reservation exists.
- `args_fixed`: an object of 1–16 top-level argument names in the same format
  and their required JSON values. Each value may contain up to eight levels of
  arrays or objects and must be writable as RFC 8785 JCS in at most 1,024 UTF-8
  bytes. Plexus inserts omitted values before it binds the approval, builds the preview, or
  dispatches. A supplied value that differs refuses `email_argument_unsupported`
  with the field name. When both members are declared, list the fixed names in
  `args_allowed` as well. Gmail pins `"includeSignature": false` because an
  omitted argument might let Gmail add text the person didn't see.
- `email_send: true`: require a verified sender and either a Send-once approval
  for the complete message or a standing email rule for the current sender and
  every recipient. Generic action and target rules and an allow policy don't
  pre-approve these actions. Their cards never offer the generic Always choices.
  A local card with one recipient also offers to save an email rule for exactly
  that address, if Approvals can ask "Verify it's you" for one option alone. The
  member must be `true` when present and cannot be combined with `ask_first: false`,
  `risk: "read"`, or `targets`; recipients come from the complete message.
- `unavailable`: a refusal code of 1–64 lowercase ASCII letters, digits, or
  underscores for a tool the server lists but Plexus cannot yet safely run.
  A held tool may otherwise declare only `risk` and `words`. The call refuses
  with that code without a card or a send.

An explicit `readOnlyHint: true` labels a tool read. Otherwise an explicit
`destructiveHint: true` labels it destructive; an annotations object without
either hint labels it write, and no annotations object leaves it unclassified.
Destructive, write and unclassified server labels use write risk and require
consent. An `allow` policy that names such a tool lets it run without a card; one
for every tool (`*`) doesn't, because it would cover tools the service adds
later. Only the destructive label rules out lasting allow, with one exception:
an email rule can cover an `email_send` tool with any label. Explicit
`idempotentHint: true` and `openWorldHint: true` add the display tags
`repeatable` and `external`.
Discovering a tool known or declared to return credentials does not make it
callable or approvable. A tool whose reviewed targets do not resolve against the
discovered schema is held rather than served without a target check.
Server-listed writes can ask for consent without a write-enabling
filter; configured resource filters and existing grants still apply.

The first successful discovery accepts the tools found. What later
discoveries do with new and changed tools depends on where the connection
came from:

- **A plugin installed from the catalog.** New tools and tools whose input
  schema or annotations changed are usable at once, under the same rules as on
  the day of installation. The person allowed a changed tool as it was, so its
  standing permissions are withdrawn in the same transaction: allow rules and
  email allow rules naming it, an `allow` policy naming it, a personal label
  looser than the server's new one, and open approval requests. Deny rules,
  `block` policies, rules for all tools (`*`), stricter labels and a
  switched-off tool stay. After an approved update moves the server address,
  every tool is held until the new address lists it, and then counts as
  changed.
- **A server the person added by hand** (`@local/`). New and changed tools are
  held until the person approves the specific revision. A connection whose
  install record is missing or unreadable is treated the same way.

A tool the server stops listing is disabled. If it returns unchanged, it is
active again with the person's choices; if it returns changed, the rules for
changed tools apply. Each change of the list after the first listing is
recorded with the names added, changed and removed, the newest 20 per
connection. When that record shows the service removed a tool, a call to it is
refused with the service's name and the date.

A code program may not be able to make that call because the tool is already
gone from its list. On an unfiltered plugin catalog request, `params.removed:
true` asks for the same explanation. Plexus lists only tools from plugins the
caller could use, even if none of that plugin's tools is available now. In a
flow catalog, including Automations' install check, only read tools qualify.
Tools that came back or were switched off are not listed. Reasons are newest
first and do not change the catalog digest or generation. A digest-only reply
does not carry them.

A title or description on the tool, outside its schema and annotations, does
not change its revision. The person can also turn a tool off or assign their
own label on that connection.

### Signed catalog plugins

Instead of supplying a `catalog/*.jsonc` manifest, a plugin's signed `ck.json` pins an
Agent Plugins 1.1.0 `plugin.json`, zero or one `mcp.json`, and any bundled skill
files. No `mcp.json` means no connection. Hooks and the old `body.connector`
form are refused. Service Connections verifies the bytes it reads; the registry
and Agents and Projects validate bundled skill front matter before installation.

If the package has an MCP server, it must be a single HTTPS Streamable HTTP
endpoint without fixed headers. The server's `extensions["io.cortexkit"]` gives
the sign-in method (`oauth`, `api_key`, or `none`) and optional per-tool exceptions.
OAuth sends `Authorization: Bearer`; the generic `mcp` sign-in uses the exact
server URL as its resource. API-key sign-in requires a named vault provider and
the explicit header and prefix to send. The package does not carry credentials.

Service Connections constructs an `mcp_remote` manifest with the fixed plugin tier S2, tools
listed from the server, write and destructive defaults of ask-first, and no
resource filters. The capability takes its title and summary from `ck.json`
and its guide from the `skills/<folder>/SKILL.md` file named in `body.capability`.
Connection IDs stay `plugin-<scope>__<slug>`. Changing only the packaging does
not revoke existing access; the update check compares against the stored
manifest's address, sign-in, tool policy and resource filters. A plugin installed
in the old format can have such filters. An update that drops or loosens one asks
again who may use the plugin, and its review names the tools with fewer limits
(`also_changed: ["inputs"]`). The values that the person allowed for a filter stay
while the new version has that filter.

## Vendor approval requests during a call

A stateless (2026-07-28) MCP server can pause a `tools/call` and ask for
approval with a form elicitation (`resultType: "input_required"`). Nothing has
run at that point. The person sees one card: Service Connections' own consent
card, never the vendor's form. An `mcp_remote` manifest may
declare the one approval form its server sends, under `transport`:

```json
"transport": {
  "kind": "mcp_remote",
  "url": "https://example.com/mcp/v1",
  "approval_challenge": {"property": "approval_choice", "allow_once": "ALLOW_ONCE"}
}
```

`approval_challenge` is closed: exactly `property` (the form field carrying the
choice) and `allow_once` (the choice that allows this call once), each 1-64
printable ASCII characters without spaces. Ingest refuses it on any other
transport kind. Only a declaring connector advertises the
`elicitation.form` client capability on its tool calls.

For a signed catalog plugin, Service Connections adds this declaration itself
from a short reviewed list of exact server addresses in
`crates/plexus-module/src/catalog_consumer/agent_plugin.rs`, now Google's Gmail
and Calendar servers at `/mcp/v1`; a server the person added by hand never gets
it. There is no package member for it because only Google asks this way so far,
and a new member would first have to go through every reader of the catalog.

Service Connections answers once with the declared `allow_once` value only when
all of these hold: the connector declares `approval_challenge`; the person
consented to this exact dispatch, by approving its card for these arguments or
through a live "Always allow" rule covering it; and the result holds exactly
one input request, a form-mode `elicitation/create` whose `requestedSchema`
asks only for the declared property as a string enum offering `allow_once`. The
answer is a new `tools/call` with a new id, the same name and arguments,
`inputResponses`, and the server's `requestState` echoed when present. It is a
new outgoing leg through the same send gate.

A call allowed by policy alone, usually a read, carries no consent. When the
server answers such a call with exactly the declared request, governance makes
the call once more as one that asks first: the person gets the ordinary card
for it, whose prompt ends by saying that the service asks for a confirmation,
and the approved call carries the consent. An "Always allow" on that card is
the consent for later calls, which then need no card. This second attempt never
loosens a gate, ignores the setting that skips cards for writes, and happens at
most once per call. Flows, polls, paired computers and callers without a
session that can show a card keep the refusal below, as does every call while
Approvals, the module that shows the cards, is not configured.

A paired Gmail send must have an explicit Send answer; older paired standing
grants do not count as consent.

Any other request, or a second request after the answer, ends the call as
not sent with `server_input_required_unsupported`: the service asked for an
approval Service Connections can't give for this call, and nothing was done.
The vendor's message and form are never relayed. The dispatch audit row adds
`vendor_approval:answered` or `vendor_approval:refused` with the consent basis,
or `vendor_approval:needs_consent` when only the person's consent was missing.
The second attempt's authorization row carries the first one's request id
behind a `confirm_` prefix and names the held request, like any held call; the
approved dispatch is found through that held request.

## Supported controls and descriptive metadata

Ordinary REST and remote MCP actions may declare a closed `error_signals` list.
Specialized GitHub REST read-envelope, job-log and artifact-file shapes refuse
declarations at ingest, naming the action and shape, because their custom response
paths do not evaluate these predicates. A rule
contains `status`, `signal` (`quota_exhausted`, `credential_rejected`, or
`no_results`), and `matches`: either `{"kind":"json","pointer":"/error/code",
"value":"REVIEWED_CODE"}` or a response `header` with a `name` and `condition`.
Header conditions are `exact` (`value`) or `comma_separated_element` (zero-based
`index` and exact `value`, ignoring only surrounding space/tab). JSON pointers
address the complete REST error body or MCP JSON-RPC envelope, never parsed text
inside an MCP content block. Different fields can coexist, so ingest
conservatively rejects same-status rules unless different exact values of the
same field or header element prove them disjoint. Header names are case-insensitive;
repeated headers never match. Truncated or invalid JSON cannot match a body rule.

Only vendor-documented stable fields belong here, with a dated official citation
in the catalog. No substring, regex, or prose inference is supported. Transports
evaluate only error replies for the dispatched action, before replacing vendor
diagnostics with fixed messages. Only the fixed signal reaches classification.
An HTTP 401 is always treated as a rejected credential, whatever signal a rule
would give. Otherwise a matched signal decides the outcome ahead of the ordinary
status rules (429 throttling with its retry delay, 400 and 422 as a rejected
request). A `credential_rejected` signal reports the same definite failure to
the credential source that an HTTP 401 does. In web search's provider chain,
`quota_exhausted` skips that provider for one hour, and `no_results` returns an
empty result list instead of stopping the search. Undeclared actions
retain their existing behavior. Older binaries reject `error_signals`: deploy the
binary first and restore the old catalog before binary rollback.

An action may declare `usage`, a closed object with a nonempty `provider` and
`model`, naming the Model Catalog row its calls are billed as. The Spending
Tracker prices usage by `(provider, model)`, so a connector usage report for the
action names that row instead of the app key and action name, which match no
rate. An action without `usage` keeps reporting its app key and action name.
The member is not part of the action's schema hash and grants nothing. An
action whose endpoint has no Model Catalog row yet omits it. Older binaries
reject `usage`: deploy the binary first
and restore the old catalog before binary rollback.

`availability` and `reuse_rationale` are display/review metadata, not connection
or governance gates. In particular, `gated` is not an operator admission switch.
No production decision plane is wired: S3/S4 actions refuse regardless of those
labels. `defaults.rate_limit` is accepted and ignored: plexus has no
per-connection call limit. Vendor 429 replies and their Retry-After are what pace
calls, and the search facades have separate implemented limiters. Shipped
catalogs no longer carry the field. The parser still accepts it so an older
catalog that declares it parses.

`idempotency`, `auth.oauth.profile_digest` and `auth.oauth.requested_scopes` are
deprecated and ignored. Shipped catalogs omit idempotency; the three OAuth
catalogs retain empty digest/scope values solely because older binaries require
those fields to parse. The parser temporarily keeps
accepting them so a binary upgrade can still read a separately deployed older
catalog. They neither enable retries, pin a profile nor request/restrict OAuth
scopes. OAuth authority comes from the registered `profile_id`. Removing the
legacy parser fields requires a later compatibility cutover after old catalogs
are gone.

Credential bindings support required headers using the connection's single
primary credential. `required: false`, unknown roles, invalid header names and
duplicate header names refuse. `primary` is the canonical role; legacy `api_key`
is an alias under API-key auth, `oauth`/`oauth_token`/`access_token` under OAuth,
and `app_install`/`access_token` under App-install auth. These labels never select
an additional credential. Anonymous auth has no bindings; credentialed auth must
have at least one. Header placement is the only supported placement.

## Polling and uncertain writes

Poll shapes require read risk and a nonblank `item_kind`. `snapshot_diff` has no
runtime strategy and refuses ingest. A sorted-head poll must declare a page-size
constant **and a separate ordering constant**; a page size alone does not declare
ordering. Review still has to establish that those constants actually request
the vendor's order.

`defaults.catalog_ttl_s: 0` selects the reconciler's configured TTL fallback;
omitting the field selects the manifest model's 24-hour default. Higher-severity
writes classified S3 cap that age at one hour; the highest severity, S4,
requires fresh discovery for every write.

A reconciliation class requires nonempty correlation fields, a read target and a
timeout of 1–86,400 seconds. When a write schema exists, every correlation field
must be a declared write property. Missing original values settle as ambiguous
without a vendor read. A transient not-sent read remains queued, and completion
store failures back off rather than claiming terminal success. A sweep processes
at most eight queued records, including expired records, so backlogs cannot send
1,000 synchronous read-backs in one pass. Vendor timeouts can still delay that
bounded pass; this is not an asynchronous worker pool.

The existing class uses the same flat field names to construct read arguments
and match response candidates. It cannot synthesize time windows/body hashes or
translate write arguments into vendor-specific read arguments. No shipped
manifest now declares a class. Former fields such as `body_hash` and `time_window`
were not vendor arguments and no code synthesized them, so they could never
establish an outcome. A future declaration needs reviewed read argument and
response semantics, not merely matching property names. Unknown writes are never
automatically re-sent.
