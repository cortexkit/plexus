# GitHub comment timestamp samples

These are decoded v2 event bodies recorded through the Plexus webhook relay,
using synthetic repositories and logins. The files are formatted for reading;
their checksums pin the fixture files, not the exact bytes stored in the outbox.

- `fresh-comment.json`: a new issue comment with equal `comment_created_at` and
  `comment_updated_at`.
- `edited-comment.json`: a PR review comment whose `comment_updated_at` is later
  than its `comment_created_at`.
- `no-comment.json`: a PR change with no identified comment; both times are null.

The comment's timestamps come from GitHub and are distinct from the item
`updated_at` and Plexus's `observed_at`. Bodies stored before these members were
added may omit both.

Regenerate on Linux from the repository root:

```sh
PLEXUS_REGENERATE_GITHUB_COMMENT_TIMES_SAMPLES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib github_comment_times_samples_match_relay_bodies
```

Run the same test without the environment variable to compare the relay's
output with the checked-in fixtures and verify `SHA256SUMS`.
