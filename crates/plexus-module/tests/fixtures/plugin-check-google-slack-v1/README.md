# Google Workspace and Slack install checks

These are raw `catalog_consumer.check` exchanges recorded from the Service
Connections handler at commit `8636f39c07bd7aeae5a7ac3641f4368067b5cd34`.
Each JSON file contains one named `case` and its UTF-8 `request_bytes` and
`reply_bytes`. The reply includes the outer `result` envelope and has not been
transformed into an Agents and Projects review. No package is published or
connector server contacted by the recording test.

| File | Scenario |
| --- | --- |
| `google-calendar-first-install.json` | Google Calendar 1.0.0 alone |
| `google-chat-first-install.json` | Google Chat 1.0.0 alone |
| `google-docs-first-install.json` | Google Docs 1.0.0 alone |
| `google-drive-first-install.json` | Google Drive 1.0.0 alone |
| `google-gmail-first-install.json` | Gmail 1.0.0 alone |
| `google-sheets-first-install.json` | Google Sheets 1.0.0 alone |
| `google-slides-first-install.json` | Google Slides 1.0.0 alone |
| `google-tasks-first-install.json` | Google Tasks 1.0.0 alone |
| `slack-first-install.json` | Slack 1.0.0 alone |
| `all-first-install.json` | All nine 1.0.0 plugins together in one request |
| `google-gmail-scope-update.json` | Gmail 1.0.0 → 1.0.1 adds `https://www.googleapis.com/auth/gmail.compose` |
| `slack-scope-update.json` | Slack 1.0.0 → 1.0.1 adds `bookmarks:read` as a test-only scope change |

The requests match the shape of the pinned Agents and Projects exports in
`../catalog-consumer-replaces-v1/first-install.json` and `update.json`: full
package pins, the old pin under `replaces` on updates, `accepts: ["picks.note"]`,
and `review: "compact/v2"`. The harness supplies fixture plan IDs and a fixed
connection reference, and uses the exports' fixture publisher metadata. These
are inputs to the check handler, not outputs of a live Agents and Projects
resolver. The test fleet has one agent, Ada (a Fonso). The handler only asks
which agents may use a plugin when there is a single candidate, so the combined
install has no pick section.

The Slack install reply lists the sign-in need as `{"provider":"slack"}`.
The check handler does not distinguish an app the person configures from any
other Slack sign-in, so there is no separate own-app recording.

## Package copies and replay

`packages/<plugin>-<version>/` holds `ck.json`, `plugin.json`, `mcp.json`, and
the skill guide for each pin. The 1.0.0 directories are byte-for-byte copies
from `plugins/` at the commit above. The two test-only 1.0.1 directories bump
the version in both manifests, add one OAuth scope in `mcp.json`, and refresh
the member pins in `ck.json`; their guide bytes are unchanged. Each update
first installs its 1.0.0 fixture into a scratch store.

`manifest_sha256` covers raw `ck.json`. `archive_sha256` covers the deterministic
ustar bytes produced by `crates/plexus-module/tests/support/package_archive.rs`
in the order `ck.json`, `mcp.json`, `plugin.json`, then the skill guide. The
test catalog peer serves the matching package members from the copies above.

Run the test without the environment variable to replay every request and
compare its recording byte for byte. To regenerate from the repository root:

```sh
PLEXUS_REGENERATE_PLUGIN_CHECK_GOOGLE_SLACK_V1=1 cargo test --locked -p plexus-module --lib catalog_consumer::tests::google_slack_recordings::google_slack_recordings_match_the_real_handler -- --exact
(
  cd crates/plexus-module/tests/fixtures/plugin-check-google-slack-v1
  export LC_ALL=C
  shasum -a 256 README.md *.json packages/*/*.json packages/*/skills/*/SKILL.md > SHA256SUMS
  shasum -a 256 -c SHA256SUMS
)
```
