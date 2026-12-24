# Changelog

## Unreleased

- **0.6.0:** Permissions for emails and websites, and refusals.
  - The resource kinds `email` (`exact:`, `domain:`, `anyone`) and `website`
    (`site:`, `domain:`, `public`) in both payload versions. Their `label` has to be
    the text that the new `resource_label` gives for the key; another one is refused at
    `rows[i].resource.label`.
  - [deny-payload/v1](../../docs/contracts/deny-payload-v1.md): `DenyPayload` encodes
    and decodes what a person doesn't allow, and `render_deny` gives its card with one
    sentence for each row. `covers` says whether a refusal stands against a request.
    Treat its `CannotTell` like `Yes`.
  - `permission_lines` gives one sentence for each row of a permission. `render` and
    its cards don't contain them.
  - `picked` and `PickedGrant` build the unsigned `fleet-grant/v1` records for what a
    person ticked in a list, such as which agents may use a service. Whoever has the
    same offer and the same ticks gets the same bytes. New dependency:
    `cortexkit-fleet-records` 0.2.
  - `allowed_on_ordinary_cards` says whether a row may stand behind an option of an
    ordinary card. Saved secrets and bots have a card of their own.
  - The ability `browser` is always named "Browser" on a card, with
    `name_source: "fixed"`.
  - Breaking: `ResourceKind` has two new variants. Every payload that was valid before
    keeps its bytes, digest and row keys, and its card unless it names `browser`.

- **0.5.0:** An API key's rule may name a `port`, and its host may be an IP address,
  in both `agent_api_key` forms. A missing port means 443; a written 443 is refused
  at the exact `port` member. `rule_text` gives the text for people,
  `<host>[:<port>]<path_prefix>` with IPv6 in brackets, and `destination_line` uses
  it. Payloads without a port keep their bytes, digests and text.
  Breaking: `secret_use::StatementRule` has the new member `port`, and
  `secret_use::flat_api_key` takes a `StatementRule` instead of a host and a prefix.
  The rules come from `aft-secret-rules` 0.74.1.

- **0.4.1:** Accept GitHub Enterprise Managed User owners in `github:` repository
  keys and derived row keys: an owner may end with one `_` and 3–8 lowercase
  letters or digits, and the whole owner stays at most 39 characters.

- **0.4.0:** Render `keep_existing` as “Keep these permissions?” unless every
  row names a bot subject. Bot-only cards keep “Keep what your bots can do
  today?”. Signed payload bytes and validation are unchanged by this title rule.
  A `credential` subject on a row held by a `flow` holder now requires a
  signed `destination` of kind `agent_api_key`, validated exactly like a
  secret's (`{host, path_prefix, location}` or `{rules, location}`). It is
  refused at `rows[i].subject.destination` when missing, and any other kind at
  `rows[i].subject.destination.kind`. It is not part of the row key. Cards
  render it as `subject.destination` and `subject.destination_line` beside the
  credential's served name. Credentials held by anything else, and every
  `grant-payload/v1` row, keep their destination-free shape. `short_id` is now
  public: it gives the short form of a machine ID for display and never
  changes signed data.

- **0.3.0:** Bind an automation's computer, install, version, and code in its
  holder and row key. Agent-held secrets require signed `workers` coverage in
  the holder, exposed in cards and grant facts. Head-and-workers grants do not
  expire, use distinct row keys, and cannot overlap head-only rows in the same
  payload. Render secret destinations and carry HTTP methods on automation rows
  for method-bound keys. Sudo targets follow
  the vault's limits, a local program's computer is named in
  `destination_computer`, and every short ID on a card comes from one set, so a
  machine shows the same short ID in the computer list and in row names. These
  additions use `grant-payload/v2`.

- **0.2.0:** Encode and decode [grant-payload/v2](../../docs/contracts/grant-payload-v2.md)
  action groups alongside version 1. `RowInput` takes a `groups` list. The fact
  projection exposes `(id, digest)` group references separately from action IDs;
  a guard must validate and expand them from its own vocabulary before enforcing
  a grant. A group-only row has no explicit action IDs.
