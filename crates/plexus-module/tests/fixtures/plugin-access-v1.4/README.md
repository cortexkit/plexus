# Plugin access from a paired desktop

`paired-grant.json` and `paired-revoke.json` record the JSON reply bodies from
`plugin_access.grant` and `plugin_access.revoke` after the person confirms each
operation. The handler test binds the recorded `app` case from
[`provider-route-binds-v1`](../provider-route-binds-v1/cases.json) to Plexus,
with no production build proof. Confirmation is needed just as on the owning
computer. Phones still revoke through Cingulate's `permissions.revoke`.

Regenerate these samples and `SHA256SUMS` with:

```sh
PLEXUS_REGENERATE_PAIRED_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module --lib plugin_access::tests::phone_routes::paired_app_can_list_grant_and_revoke -- --exact
```
