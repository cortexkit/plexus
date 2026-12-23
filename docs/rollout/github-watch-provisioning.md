# Provision another GitHub watcher

A computer whose vault holds `apikey:github` needs none of this: the CortexKit service sets up the same connections by itself, unless one of them already exists. Use this command to copy a setup that was made by hand.

Run the export on the computer that already watches, after its mirror has caught up:

```sh
ck-plexus-admin github-watch export --subc "$SUBC" > github-watch-plan.json
```

Copy the file to the other computer. Review it against that computer's local store:

```sh
ck-plexus-admin github-watch provision --subc "$SUBC" --plan github-watch-plan.json
```

Each connection is `create`, `already_identical`, or `conflicting`, with a reason for conflicts. The preview does not write anything. Check the grantees, selectors (including any literal `*`), filters, and expiry. If the preview is correct, repeat with `--apply` and verify it's you once on the target. All new connections and grants commit together; a conflict refuses the whole plan. Nothing overwrites, widens, or narrows an existing connection, and rerunning an identical plan has no effect.

The target needs its own vault copy of `apikey:github` and a read grant for `reserved:plexus`, also for any other credential IDs in the plan. No vault values are copied. The watch mirror and the `relay:github` and `relay:github-apps` keys must also be ready on the target before health's `watchGithub.candidate` can turn true.

## Plan format (version 1)

The JSON object has `version: 1` and a `connections` array. The export only uses active mirrored watches, including their actor-source and public repository probe connections where required. An empty mirror exports an empty array, not a built-in list of connection IDs.

Each connection carries `connection_id`, `app_key`, `credential_id` (a vault reference), `ceiling_risk`, `ceiling_selectors`, `resource_filters`, and `grants`. Each grant has `grantee`, `authority_kind`, `risk_ceiling`, `action_selectors`, and `expires_at_ms` (an absolute Unix timestamp in milliseconds, or `null` for no expiry). The export includes live connection grants to `direct` for `poll` and `invoke`, and live module poll grants to `reserved:basal` required by outside-repository watches. It excludes agent grants, unrelated grantees, labels, and policies. Treat the file as operator configuration even though it contains no credential material.
