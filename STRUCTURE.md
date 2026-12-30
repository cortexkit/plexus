# Structure

```
catalog/                 Reviewed vendor manifests (*.jsonc), ingested at startup
crates/
  plexus-core/           Domain, store, governance, transports, poller, scheduler
    src/                 One module per concern (see ARCHITECTURE.md code map)
    examples/            migration_rehearsal.rs
    tests/               Integration tests; fixtures/ holds vendored wire goldens
  plexus-mail/           Gmail scanning, matching, and local delivery state
    tests/fixtures/      Shared matching cases for assigned mail
  plexus-module/         ck-plexus daemon and ck-plexus-admin operator CLI
    src/bin/             ck-plexus-admin
    examples/            facade_call.rs, vault_call.rs (live diagnostic clients)
    tests/fixtures/      Pinned wire samples, including person-action-rules-v1/
  plexus-conformance/    Conformance checklist, stub vendors, live drift checker
docs/design/             Current contracts: wire formats, governance, concurrency
docs/rollout/            Operator rollout guides
docs/explainer/          Project overview page
plugins/                 Plugin package sources published to the CortexKit catalog
scripts/                 Test gate, trains, release, staging, deploy acceptance
```

## Where new code goes

- **A reason for a person:** define its code, group, and typed values in `crates/plexus-core/src/causes.rs`. Add it beside the reply the app already reads; don't change the old code or English message.
- **A vendor:** a new `catalog/<vendor>.jsonc`. Core's `manifest::tests::every_shipped_manifest_is_valid` and `crates/plexus-conformance/tests/it/shipped_catalog_ingests.rs` prove the manifest parses. Review output contracts as well as input schemas; credential-returning actions are never declared. See `docs/design/manifest-model.md`.
- **A wire tool or operation:** a handler in the matching `crates/plexus-module/src/facade*.rs` or `management.rs` file, routed by `tool_dispatch.rs` and declared in `crates/plexus-module/src/manifest.rs`.
- **A GitHub read:** use the separate `github_read` tool and its shared GitHub read implementation; the `github` facade serves only `bot_request`, `bindings.read`, and `bindings.read_for_agent`.
- **An assigned Gmail read:** `crates/plexus-mail/` matches individual messages and checks them again before returning content or a count. It owns `mail-gmail.db` and provides an offline mailbox for tests. `crates/plexus-module/src/mail/` checks the caller and the assignment owner, schedules looks and serves replies. `crates/plexus-core/src/governance/assigned_mail.rs` builds an in-memory read reservation and sends the three permitted Gmail calls; `store/assigned_mail.rs` checks its pins and audits without message data. The source is off in public builds.
- **The operator's Gmail check:** `crates/plexus-module/src/mail_check_admin.rs` confirms the request and reads through the assigned-mail authority. `crates/plexus-mail/src/google/check.rs` turns the Gmail replies into counts before the operator client receives them.
- **Fonso identity:** daemon scope stamps in `crates/plexus-core/src/scope.rs`, carried by route bindings in `crates/plexus-module/src/routes.rs`. Bot writes resolve the stamped Fonso's bound handle in `github/facade/gates.rs`; identity-token arguments are refused centrally before tool dispatch.
- **A governance gate:** `authorize` in `crates/plexus-core/src/governance.rs`, with its gate checks in `governance/gates.rs`.
- **The assigned-mail limit:** `crates/plexus-core/src/mail_limit.rs` identifies Gmail and the Fonso behind a call. `store/mail_limits.rs` keeps the owner's revisions, the startup check, and the restore journal. `store/requests.rs` checks the limit when a call is claimed. `crates/plexus-module/src/tool_provider.rs` leaves Gmail out of the Fonso's catalog; the plugin access list uses the same server check in `store/catalog_plugins/access.rs`.
- **An action target or rule:** target pointers and wording go in the reviewed vendor manifest. In `crates/plexus-core/src/`, `targets/` defines target kinds and normalization, `store/target_rules.rs` stores and matches rules, and `store/allowlist_upgrade.rs` converts the old recipient allowlist. In `crates/plexus-module/src/`, `app_ops.rs` serves rule creation, policy listing and editing, and audit history; `permissions.rs` serves rule listing and revocation.
- **A table or column:** append a `Migration` to `MIGRATIONS` in `crates/plexus-core/src/store/migrations.rs` and rehearse it with `examples/migration_rehearsal.rs`.
- **Something about CortexKit's GitHub app:** reading its list in `crates/plexus-core/src/github_app_list.rs`, its tables and what an event does to them in `store/github_app.rs`, who owns a repository in `app_repository_ownership.rs` (the shared rules are in `repository_ownership.rs`), which event goes to which watch in `store/relay.rs`, and the timing in `crates/plexus-module/src/github_app.rs`. The relay's recorded replies and events are in `crates/plexus-core/tests/fixtures/github-app-relay-v1/`.
- **A cursor strategy:** implement `CursorStrategy` in `poller.rs`, say what its requests look like in `poller/requests.rs`, add the `CursorKind` variant in `manifest.rs`, and widen the `trigger_subscriptions` CHECK constraint with a migration.
- **A GitHub bot request kind:** describe it in `crates/plexus-core/src/github/bot_action.rs`: its writes, its reads, its arguments and whose the thing must be. Say in `facade/request_map.rs` which request on the wire it is, and declare its writes `facade_only` in `catalog/github_rest.jsonc`. The vault's permission vocabulary needs it, too.
- **A transport:** a new `crates/plexus-core/src/<transport>.rs`. Add it to `connection_routes.rs` and teach `catalog.rs` to load it from a validated manifest.
- **Tests:** unit tests under `#[cfg(test)]` beside the code; integration tests in `crates/*/tests/`. Scratch files go through `test_scratch`, never a raw `temp_dir()`. A test that runs `ck-plexus` or `ck-plexus-admin` launches it through `cortexkit_test_support::ckdev_binary`, so the process is named `ckdev-...`. Deployed executables retain the `ck-plexus` and `ck-plexus-admin` names; the distinct `ckdev-...` filenames keep test launches distinguishable from them in process listings.

## Naming

Snake case for files and functions, kebab case for crates, PascalCase for types. Manifests are named after the vendor (`github_rest.jsonc`).
