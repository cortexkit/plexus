# CK catalog contract v1: reference test vectors

These vectors freeze the byte-level parts of the CK catalog contract v1: the
package-name to Basal-id mapping and scope claims, the signed `ck-record/v1`,
the strict ustar archive reader, the signed `ck-status/v1` and the status
feed, the signed key and status statements, the resolver, the signed
`ck-starter-bundle/v1` and the signed `ck-catalog-defaults/v1`. The CK registry
(the TypeScript registry producer) and Entorhinal (Rust) MUST both reproduce
these bytes and outcomes exactly, and each pins this directory at a named
prefrontal commit.

> **TEST-ONLY KEYS.** The Ed25519 seeds are public. Each locally generated
> seed is SHA-256 of a fixed sentence printed next to it. Anything signed by
> these keys proves nothing. No client, registry or trust store may ever
> accept them outside these vectors.
>
> Each role has its own keys, so no case passes because two roles share one:
> a TEST-ONLY `@cortexkit` root key, three TEST-ONLY registry status keys,
> two TEST-ONLY `@cortexkit` publish keys and three TEST-ONLY third-party
> publisher keys. `statements.json` → `keys` lists all of them; `record.json`
> and `status.json` list the ones they use. The imported defaults sample uses
> CLOUD's separate test status keys, even though its registry URL is real.

## Files

| File | What it pins |
| --- | --- |
| `names.json` | The pure name-to-Basal-id function: valid names (short form, exactly 46 bytes, hashed form, two names sharing a 29-byte prefix, prefixes ending on a hyphen or on the separator, ASCII case folding, a 39-byte scope and a 64-byte package name at their limits), refused names with the part that failed (including boundary hyphens in `@a-/b` and `@a/-b` and the 40-byte scope and 65-byte name), the registry's binding check (`id_bound`, `name_not_canonical`), scope claims (`scope_reserved` for `cortexkit`, `ck`, `catalog`, `registry`), and first-publish `kind_prefix` checks. |
| `persona-v2.json` | Amendment 1: complete `ck.json` texts pin persona v2 body shape, capability tags, needs and deliveries, uniqueness, and declared dependencies. |
| `role.json` | Amendment 1: complete `ck.json` texts pin the `@cortexkit` publisher restriction, the role's single worker contract, tool tags, listed prompt, and empty package dependencies. |
| `plugin.json` | Amendment 2: complete `ck.json` texts pin the connector and capability pair, the derived tag, the connector publisher rule, auth shapes including the `api_key`-required `key_provider` (1-64 bytes of `a-z 0-9 _ - .`), action counts, listed files, and skill and flow dependencies. Amendment 8 adds server-listed tools in place of action counts. |
| `card-proof.json` | Amendment 2: unsigned method-result samples pin flow `card_facts` pass-through, the 16 KiB limit, and the five `catalog.card_status` answer shapes. |
| `card-picks.json` | The automation pack's install-card pick lists, approval and decline answers, refusals, approved status, and Basal's binding request. |
| `record.json` | JCS (RFC 8785) cases, three real packages (a skill with a script, a script flow and a module flow) as members, `ck.json` text and ustar archive bytes, their `ck-record/v1` records with canonical JCS text, SHA-256, the exact signing input and the Ed25519 signature, then verification cases with expected outcomes. Standalone body cases pin flow script/module exclusivity, memory-profile roles and `default_for`, and persona v2 roots and package references. |
| `archive.json` | The strict ustar reader: one valid skill archive with its SHA-256 and members, then one case per refusal (bad header checksum, wrong magic or version, base-256 size, missing terminator, non-zero bytes after the terminator, pax and GNU headers, links, directory entries, `..` and other bad paths, a path over 255 bytes, duplicates and case collisions, a truncated member, a missing `ck.json`, more than 1,000 members), each with its expected `archive_invalid` rule and offset; valid script-flow and module-flow archive cases; and the pure path rules (`path_invalid`, `path_too_long`, `path_not_ustar`). |
| `status.json` | Signed `ck-status/v1` records for one skill version (published, withdrawn, withdrawal reversed, tombstoned, plus a conflicting second record) and one flow version (published, revoked by key compromise, tombstoned), the client's apply cases (sequence order, `feed_rollback` for a lower sequence or the same sequence with other bytes, terminal states, signature and domain, a publisher-signed record, unknown registry key), the status feed (`feed_seq`, `?after=` replies including `feed_after_unavailable`, and the client's poll outcomes including `feed_rollback` and the full-feed fallback), the compromise-from time rule and the per-kind effect table. |
| `statements.json` | The signed statements: `ck-registry-key/v1` (the registry status key chain), `ck-key-rotation/v1` (both signatures), `ck-key-cert/v1` (signed by the TEST-ONLY root, with key-window cases) and `ck-status-request/v1` (withdraw and unwithdraw with `after_sequence`), each with valid and negative cases. |
| `resolver.json` | The semver dialect (range satisfaction, refused ranges and versions, precedence order), the capability token grammar `cap/<area>.<verb>@<major>`, and closure resolution cases with expected picks, pin moves and refusals, including memory-profile roles and agent slot occupancy. |
| `starter-bundle.json` | A strict bundle ustar containing a persona and skill, with a root-certified `@cortexkit` signer, signed record and status envelopes, expected hashes and signing input. `bundle.json` binds each exact record-member byte sequence with `record_member_sha256`; changed record bytes are refused as `record_mismatch`. The bundle certificate member is `bundle.cert.json`; unlisted members are refused as `archive_invalid` with rule `member_unlisted`. Also includes a standalone invalid persona-manifest case: a body with `memory_scope` is refused as `manifest_invalid`. |
| `defaults/defaults.json` | CLOUD's byte-for-byte signed registry defaults vectors, with the key chain, HTTP replies and client refusals. |
| `defaults/existing-project-keeps-record.json` | Prefrontal's client-only case: a later eligible default does not change a pack the project has already recorded. |
| `defaults/display-text.json` | Generated here, not imported: one accepted list where one kind carries both display fields and another carries neither, plus refusals for each bad display field. |
| `refusals/refusals.json` | CLOUD's byte-for-byte publish-refusal vectors: six 422 `manifest_invalid` replies with the full request and reply. |
| `refusals/refusals.test.ts` | Pins the six refusal field spellings and their 422 `manifest_invalid` replies. |
| `generate.ts` | The generator and reference implementations. |
| `generate.test.ts` | Checks the generated files and the pinned checksums of CLOUD's imports. |
| `defaults/reference.ts` and `defaults/reference.test.ts` | The reference reader and defaults client checks. |

## Automation packs update (2026-11-13)

The contract now permits a flow body with `manifest` and exactly one of
`script` or `module`. `@example/hello-module-flow` sits beside the original
script flow in `record.json`'s packages, signed records and verification
cases. It uses the same TEST-ONLY publisher key. Its archive contains
`flow.json` and `flow.wasm`; the latter is the fixed eight-byte WebAssembly
header/version sequence `00 61 73 6d 01 00 00 00`, never executed. Both flow
archives also appear as valid cases in `archive.json`. The original packages,
records and cases retain their bytes.

Following the existing standalone persona-body case, `flow_body_cases`
checks only the script/module choice: script and module bodies are valid;
`flow_body_both` and `flow_body_neither` refuse `manifest_invalid`, field
`body`. This is not a general manifest-schema validator and does not change
record verification. These additions let Entorhinal's strict catalog-package
parser pin both executable forms and their exclusivity rule.

No vector here carries `pinned_status` or a generation sample (the installed
package graph and its per-pin status from `catalog.agent_generation`, contract
section 10.3). The signed registry status records in `status.json` are a
different wire format, so they do not gain `stale_since_ms`. Entorhinal will
publish generation samples with an available-but-stale pin and a revoked pin
separately.

## Memory-pack roles update (2026-11-30)

Standalone `memory_profile_body_cases` in `record.json` cover the three
roles, the project-only `default_for` list and pass-through of keys owned by
Mnemonic Cortex. New closure cases in `resolver.json` cover a persona's
agent-only memory profile, the refusal of a base pack as a root, and the
refusal of a second pack in an agent's memory slot. Every pre-existing
vector retains its bytes.

## Catalog defaults (`ck-catalog-defaults/v1`)

One registry-wide document names CortexKit's default project memory pack for
each kind of work. `GET /v1/registry/defaults` serves `{schema, statement,
signature}`. The statement has exactly `schema`, `registry`, `registry_key_id`,
`seq`, `issued_at` and `defaults`. Both `schema` fields are
`ck-catalog-defaults/v1`. `seq` is a positive safe integer and `issued_at` is
an RFC 3339 timestamp in whole seconds, in UTC with `Z`. The `defaults` object
maps canonical `@scope/domain` names to canonical `@scope/pack` names. A
missing kind has no default. An empty object clears the list.

The statement may also carry `titles` and `summaries`. Each maps a domain
listed in `defaults` to display text for that kind. A title holds 1 to 40
UTF-8 bytes. A summary holds 1 to 160 UTF-8 bytes. Both are plain text on one
line: no control characters (C0, DEL or C1), no U+2028 or U+2029, no
bidirectional formatting characters (U+061C, U+200E, U+200F, U+202A to
U+202E, U+2066 to U+2069), and no leading or trailing whitespace. Every key
in them must name a domain in `defaults`. Omit an empty map instead of
sending one. Readers show them only and never match a kind with them.

Verify the lowercase 128-digit hex Ed25519 signature over
`ASCII("ck-catalog-defaults/v1") || 0x00 || JCS(statement)`. The same signature
does not verify with the `ck-status/v1` prefix. Verify the
`ck-registry-keys/v1` chain from the pinned registry key. Use the status key
active at `issued_at` and require its ID to match `registry_key_id`. Refuse
unknown fields, a wrong registry, a bad signature or a key not active then.

Keep the last accepted statement. Refuse a lower `seq` or the same `seq`
with different canonical statement bytes as `feed_rollback`. An identical
replay is a no-op. The route returns 404 `defaults_unset` only when no
statement has ever been issued. If the client already holds a statement, a
404 `defaults_unset` does not clear it.

A mapping counts only if the named pack's newest non-blocked version is a
first-party `memory-profile` with `role: "project"` whose own `default_for`
lists that kind. Verify first-party status against the pinned CortexKit root;
the pack's name alone is not proof. If the pack fails any check, that kind
has no default and the rest of the statement stands. A default can fill in a
project with no recorded pack. It never moves a project that already has a
record. Only the person on an approving device can change that record.

`defaults/defaults.json` is copied without changes from
`cortexkit-cloud` commit `4bbb4a2be833986923ff7c51ccc2ae98a8eec9c9`, at
`test-vectors/catalog-defaults-v1/defaults.json`. Its `sequence` applies
`cases.two_domains` (`seq: 1`) and then `cases.clear` (`seq: 2`). `cases.unset`
is the 404 reply. `cases.not_in_pack_default_for` is a signed client-acceptance
case: the supplied pack is root-certified and its newest non-blocked manifest
does not list the mapped kind. The client accepts the document but uses no
default for that kind. `client_refusals` lists the two rollback cases and the
four other refusals above. A refusal either names a case to replay or carries
its own `statement` and `signature`.

`defaults/existing-project-keeps-record.json` is generated here, not imported
from CLOUD. `defaults_case` names the reply received after the project has
recorded a pack. `pack_case` names the supplied pack evidence, used here for
the kind that the pack *does* list. `expect.default` names the eligible
default, and `expect.project_pack` is the unchanged project record.

## Amendment 1 manifest checks

The registry checks the kind prefix only on a name's first publish. The
`plugin-` prefix is reserved, and later versions of the legacy
`@cortexkit/mutation-proof` skill can keep its unprefixed name.

Consumer checks, not in these vectors: `persona_layer_lowers_mandatory`,
`persona_chain_too_deep`, `persona_reference_kind`, and
`persona_delegate_mismatch` require a resolved package graph.

## Amendment 8 connectors with tools from the server

`body.connector` may carry `tools: "from_server"` instead of `actions`.
`plugin_tools_from_server` accepts this form, with `oauth_profile: "mcp"`.
Both members or neither member refuses `manifest_invalid` at
`body.connector.actions`. An unknown or non-string `tools` value refuses at
`body.connector.tools`, even with `actions` present. The accepted case also
pins the browse entry's `plugin` member as `{"tools": "from_server"}`.

The registry does not parse the connector file. Plexus checks that the two
files agree on the mode, and that a server-listed connector uses remote MCP
at tier S1 or S2.

## Persona v1 inheritance

A v1 persona's `extends` may name a canonical `@scope/name` listed in
`requires.packages`, or it may be `builtin:alfonso`. Alfonso is the only
supported built-in role. A built-in is not listed in `requires`, fetched,
or treated as a resolver reference. The v2 body refuses `builtin:alfonso`.

Only `extends` accepts a `builtin:` value. `memory_profile`, `skills`,
`flows`, and `delegates_to` refuse it.

Each standalone `persona_body_cases` entry in `record.json` has a `name`,
the `body` and `requires` under test, and an `expect` result.
Each manifest refusal `field` names the full path from the manifest root, such
as `body.extends` or `requires.packages`. A member's field uses `[]`
(`files[].path`, `body.scripts[].path`), and a failure of the container names
the container (`files`, `body.scripts`).

The resolver case carries the built-in in `body.extends`, not in `refs` or
`requires.packages`. The resolver selects only the root persona.

## Publish refusals

`refusals/refusals.json` is copied without changes from `cortexkit-cloud`
commit `0350cc8d496855a56c4c624adcacdee08b49559a`, at
`test-vectors/catalog-refusals-v1/refusals.json`. CLOUD recorded it from the
real publish handler running under its TEST-ONLY publisher key, so each case
pins the full request (method, path, the `CK-Record` and `CK-Signature`
headers, and the archive bytes as base64) and the full reply (status,
`Content-Type`, body bytes). A refused publish writes nothing, so the vectors
carry no feed or version rows to check.

Each of the six cases is otherwise valid and signed, with exactly one defect,
so every reply is a 422 `manifest_invalid` naming the defective field:

- `bad-files-path`: `files[0].path` is `../x`, which escapes the package, so
  the reply names `files[].path`.
- `bad-files-sha256`: `files[0].sha256` is not 64 lowercase hex, so the reply
  names `files[].sha256`.
- `bad-files-bytes`: `files[0].bytes` is negative, so the reply names
  `files[].bytes`.
- `files-not-array`: `files` is not an array, so the reply names `files`.
- `bad-scripts-path`: `body.scripts[0].path` is not listed in `files`, so the
  reply names `body.scripts[].path`.
- `scripts-not-array`: `body.scripts` is not an array, so the reply names
  `body.scripts`.

`refusals/refusals.test.ts` pins these six spellings against the recorded
replies.

## Publish history and card proof

The `kind_prefix` fixtures in `names.json` check single publishes, not a
sequence that can establish a binding. A first publish with the wrong prefix
refuses `name_kind_mismatch` on `name`. After a skill is first published as
`@cortexkit/skill-work-tool` at `1.0.0`, publishing `1.1.0` of that name with
`kind: "flow"` refuses `name_kind_mismatch` on `kind` instead.

`plugin.json` also checks individual manifests. If
`@cortexkit/plugin-linear-issues` first publishes `1.0.0` with
`plugin:cortexkit.linear_issues/v2`, a subsequent publish of `1.1.0` with
`plugin:cortexkit.linear_issues/v1` refuses `capability_version_lowered` on
`body.capability.tag`. The connector manifest and guide formats, and whether
the action counts match the manifest, are Plexus install checks, not registry
manifest checks.

In `card-proof.json`, the oversized reply shows what the flow consumer sends,
and `expect` shows Entorhinal's refusal. Entorhinal files no card for that
reply. The status examples show stored facts under `facts.prefrontal` when
Entorhinal knows the card; an unknown card returns only `state`.

## Install-card picks

In `card-picks.json`, `expect` shows the outcome for the accompanying `request` or consumer `reply`. The Approve refusals (`pick_invalid` and `card_changed`) answer the call without settling the card. Entorhinal files no card for either size refusal.

- `check_answer_with_picks`: the flow consumer adds calendar and room pickers to the check reply. The notice has nothing to pick, so it is not a section.
- `served_card`: Entorhinal serves the stored picks and the lowercase SHA-256 of their JCS bytes.
- `approve_answer`: the app echoes the digest and answers every section, selecting two calendars and one room.
- `approve_answer_empty_optional_section`: the sibling `served_card` makes the room picker optional (`min: 0`); the app echoes that card's digest and sends `digest: []` for the room selection.
- `decline_answer`: decline is accepted without selections or a digest.
- `card_changed`: a stale approval digest is refused; the sibling `served_card` shows the re-read with one selected calendar removed and a new digest.
- `pick_invalid_unknown_id`: approval names a calendar that was not offered.
- `pick_invalid_duplicate_id`: approval repeats one offered calendar ID.
- `pick_invalid_too_many_picks`: approval selects two rooms where only one is allowed.
- `pick_invalid_missing_required_section`: approval omits the required room selection.
- `card_picks_too_many_sections`: the consumer reply contains 17 sections.
- `card_picks_too_many_options`: the consumer reply contains 501 options across two sections, each within the 500-option limit.
- `card_status_approved`: the approved status returns `selections.prefrontal` beside the existing facts.
- `pack_binding_request`: after setup, Prefrontal sends the granted calendar scope and bound destinations, including the notice with `severity_max: "attention"`; `package` is the Basal ID and `version` is Basal's integer flow version, as in `package.catalog_status`.

## How they were generated

One script writes the local vectors and updates the checksum table with Bun
and `node:crypto`. It checks the imported CLOUD vectors' pinned checksums but
never rewrites their bytes:

```sh
bun test-vectors/ck-catalog-v1/generate.ts          # rewrite the files
bun test-vectors/ck-catalog-v1/generate.ts --check  # exit 1 on drift
```

- **Hashes** are SHA-256 from `node:crypto`, lowercase hex, over UTF-8 bytes.
- **Canonical JSON** comes from the JCS serializer in `generate.ts`, written to
  RFC 8785: property names sorted by UTF-16 code units, strings escaped as
  ECMAScript `JSON.stringify` does (lone surrogates refused), numbers in
  ECMAScript form. Signed documents hold only safe integers, so a conforming
  implementation never has to format a non-integer.
- **Signatures** are Ed25519 (RFC 8032, deterministic) from `node:crypto`, over
  `domain tag || 0x00 || JCS bytes`. The domain tag is the document's schema
  string: `ck-record/v1`, `ck-status/v1`, `ck-registry-key/v1`,
  `ck-key-rotation/v1`, `ck-key-cert/v1` or `ck-status-request/v1`. The
  signing input is printed in hex next to each signed document.
- **Archives** come from the small ustar writer in `generate.ts`: regular files
  only, mode 0644, uid and gid 0, mtime 0, `ck.json` first. `archive.json` →
  `writer` spells out every header byte. Two archive cases (exactly 1,000 and
  1,001 members) are too large to print, so they carry a `build` recipe (the
  valid archive plus empty members `pad/0001`, `pad/0002`, ...) with the SHA-256
  and length of the result; rebuild them with the same writer and compare the
  digest. Archive cases test the reader only: their padding members are not
  listed in `ck.json`, which the later `files_mismatch` check would catch.
- **Expected outcomes** (refusal codes, picks, apply results) are written by
  hand in the case tables of `generate.ts`. The generator then recomputes each
  one with its reference verifier, reader, applier or resolver and stops if
  the two disagree, so a file cannot record a mistake of the reference code
  without someone also writing that mistake down by hand.
- **Status-request time** is registry-assigned, not part of the signed statement.
  Cases use `default_request_time` unless they carry a `request_time` override.
  The finite-certificate status cases use the root-certified key from `bounded_cert`
  in `statements.json`, a certificate with a finite validity period.

The check runs in the repository's TypeScript test gate: `bun test` from the
repository root picks up `generate.test.ts`. To run it alone:

```sh
bun test test-vectors/ck-catalog-v1/generate.test.ts
```

## Checksums

The table below is rewritten by `generate.ts`; the check fails if it is stale.

<!-- sha256:begin (generated by generate.ts) -->
| File | sha256 |
| --- | --- |
| names.json | `28114b9ad491cb17626cefab98d6ded35ec090979493c5aa50cf429e8a8fa48f` |
| persona-v2.json | `6751daee985143c1fdb719587ac3bc2dd3a599485cb72dc30fd36e20a7284e11` |
| role.json | `22c88a18d175f36157aaefe6e46c42649c538936d41d7aa6c9c8a43c6b9c669e` |
| plugin.json | `f494ffd0f2a8165d9436eb869b9233a733eb810769beba8d07d7938d2847be70` |
| card-proof.json | `9bbecce313cdf4e41019061b15d74e066d52386c7660d1a146558aa35cef6ab1` |
| card-picks.json | `5322ba6cd336207675f11b9354c817e1cc53675fc105a44aab341f57c4b4c3cf` |
| record.json | `42ba4cffaec95c070f0bf14f4992571d08378fa0f3f9dfdfaa0a4ba022d1ef9b` |
| archive.json | `c5f094673fb42bd3b2793bd15459a4cc19f624ab154378ef6e17aa927c45be40` |
| status.json | `6e07ced5fe7178ccd76cca415644f8bf36ef44e532f0155a70345de939d6644b` |
| statements.json | `378800f2f608175e8d4d96cf8c1f82d2451ac3887d63e6d211b33f921ce2d4b6` |
| resolver.json | `7249687e29060f7374e91b8ee3e9fc5e8bac2bf4d9091ab4dcf2c051a2a9a3eb` |
| starter-bundle.json | `0a7360f1440f6b0c1d60d971aabc5f7255e1cfa7a4bdc17702d67f61a175a0b2` |
| defaults/existing-project-keeps-record.json | `218a15e9848efb3a720192305f3f1ab0e70de7a80d9b485436a9bafc8a749b63` |
| defaults/display-text.json | `a7b376d9b3eb37b6cdf2ef74736fd9976f79dd2a538d18f360a874eabad514fd` |
| defaults/defaults.json | `21a487dcf6120a12ea01c03ca82ef9b780b159be86a1b1294eed046e8a5f7b96` |
| refusals/refusals.json | `7f761655f34d1f1694e7323d8cfd3aab21debb7baba9b0ec9f99d6e2eddc618a` |
<!-- sha256:end -->
