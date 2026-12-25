# Private security report v1 (`github_security_report_submitted`)

Synthetic samples for Automations of the v1-only `github_security_report_submitted`
notice. All repositories, people, logins and ids are invented.

## Files

- `webhook-shortened.json`: GitHub `repository_advisory` webhook `body` in the
  reduced shape delivered by the relay's `github-apps` source: `action`,
  `repository` (`id`, `full_name`) and `repository_advisory` (`ghsa_id`,
  `html_url`, `severity`, `created_at`). It has no `sender`.
- `webhook-full.json`: GitHub's full `repository_advisory` webhook `body` for the
  same report, including `summary` (title), `description`, `author`, `sender`
  (the reporter), `credits`, `cwes`, `vulnerabilities`, `cvss`, `cve_id` and
  `html_url`. Every value that is null in GitHub's payload is represented as JSON
  null. Both bodies produce the exact same notice.
- `notice-publish.json`: the v1 notice produced by both inputs through the real
  relay commit, hub consumer commit and outbox drain:
  - `subject`: `ck.box_example.event.plexus.github_security_report_submitted.v1`.
  - `headers`: NATS wire headers as string arrays: `Ck-Content-Digest` (SHA-256 hex
    of `body`'s UTF-8 bytes), `Nats-Msg-Id` (the bare `event_key` for v1) and the
    filter headers `kind`, `repo`, `project` and `agent`.
  - `payload`: `[]`.
  - `body`: the exact stored v1 body as a JSON string.

  The NATS wire `payload` is empty and `events_get` (default `version: 1`, with
  `event_key` taken from `Nats-Msg-Id` and `event_name` from the `kind` header)
  serves the exact UTF-8 bytes in `body` to an authorized caller. Hash those
  decoded bytes with SHA-256 to verify `Ck-Content-Digest`.
- `README.md`, `SHA256SUMS`: `SHA256SUMS` pins `README.md` and every `.json` file
  in this directory in filename order; verify with `sha256sum -c SHA256SUMS`.

## What is deliberately absent, and why

The body carries only `event_key`, `kind: "security_report"`, `repo` (lowercase
`owner/name`), `ghsa_id`, `url`, `severity`, `reported_at` and `observed_at`.
`url` is built by Plexus as
`https://github.com/<lowercase repo>/security/advisories/<ghsa_id>` from the
repository and validated GHSA id (`GHSA(-[23456789cfghjmpqrvwx]{4}){3}`), never
copied from `html_url`. `severity` is one of `critical`, `high`, `medium` or `low`,
or null for anything else. `reported_at` is `repository_advisory.created_at` when
readable, otherwise null; `observed_at` is the relay receipt time.

The report's title (`summary`), `description`, reporter (`author` and `sender`,
including `sender.login`), `credits`, `cwes`, `vulnerabilities` and every other
member of the webhook body are omitted and never stored in `trigger_events` or
`event_outbox`, logged, sent over the hub stream or published on the bus. An
unpublished security report's text and reporter identity must not leak through
Plexus; `agent` is only the Fonso whose enabled bot is bound to the repository
(routing metadata, not report content or read authority).

## Pinned synthetic setup

The producing test uses this fixed setup so `body` and `headers` are deterministic:

- Repository `example-org/example` (`repository.id` `2002`), body `repo` lowercase.
- Report id `GHSA-2222-3333-4444`, `severity` `high`, `created_at`
  `2026-12-23T10:00:00Z` (`reported_at`).
- Frame `app_id` `"42"` (organization advisory App with no row in
  `github_app_handle`), `delivery_id` `00000000-0000-0000-0000-000000000031`,
  `installation_id` `7`, `received_at` `2026-12-23T10:00:05.000Z`
  (`observed_at` is `2026-12-23T10:00:05.000Z`).
- Paired `list_issues` and `list_pull_requests` watches on `example-org/example`
  with `project_id` `p1` (so the `project` filter header is `p1`).
- Enabled bot handle `app_id` `77` with `agent_id` `agent-example` bound to
  `example-org/example` (so the `agent` filter header is `agent-example` even
  though the report came from unknown App `42`).

## Regenerating

From the repository root on Linux:

```sh
PLEXUS_REGENERATE_GITHUB_SECURITY_REPORT_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib security_report_tests
```

This rewrites `notice-publish.json` and `SHA256SUMS` from the two checked-in
webhook bodies and this README; without the variable the test compares them and
verifies `SHA256SUMS`.
