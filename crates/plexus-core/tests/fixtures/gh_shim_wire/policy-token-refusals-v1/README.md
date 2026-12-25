These `github.read.bulk` exchanges capture refusals before any vault or
GitHub request. The shim sees the same `read_dispatch_failed` envelope and
nested credential code for both cases. An unapplied policy is retryable; a
suffix that no policy kind covers is not.

Regenerate only these samples with:

```sh
PLEXUS_REGENERATE_GH_ROUTE_REPLIES=1 cargo test --locked -p plexus-module --features plexus-module/test-support --lib bot_token_cutover_read_bulk_reply_contract
```
