# Google Workspace and Slack check requests

Agents and Projects base: `7ffc8f3229774c55730bd0514fc2c68bdd6e50a1`.

These are the request bodies captured at the `plexus` transport from the real
`catalog.review_prepare` handler. No Service Connections reply was replayed.

To regenerate from the worktree root, make the `plugin-check-google-slack-v1`
fixture folder available under `crates/entorhinal-module/tests/fixtures/`,
or set `ENTO_GOOGLE_SLACK_FIXTURE` to its path. Run:

```sh
cargo test --workspace --all-targets --locked -- capture_google_slack_plexus_requests --ignored
```

The test uses a scratch store, the fixture clock and the CortexKit test
publisher. It rebuilds each ustar archive from the raw package members
(`ck.json` first, then the remaining paths in order); the registry serves
the original manifest and the signed record for that archive. The captured
prepare refresh reuses `0123456789abcdef0123456789abcdef` as its connection
reference. Each update starts with the first-install pin in the scratch lock.

| Request file | Plan ID |
| --- | --- |
| `google-calendar-first-install.request.json` | `install-review-v2:4d3880995beef0ae048bcfc2fa87ef3364f77da71dfcffc5c37f6601a32191b1` |
| `google-chat-first-install.request.json` | `install-review-v2:13134eadb215c7463bbc3bd87bc84f7f94a4fabe4ed98a63a313b8322ab2d811` |
| `google-docs-first-install.request.json` | `install-review-v2:6451867ef283d82634caacbc4edf1cbd7cf573511a7cae9416532950e605a10e` |
| `google-drive-first-install.request.json` | `install-review-v2:fff771f5bafda60669465763099cf8ad3fea9e2d4e911b77ee99b208635c62e1` |
| `google-gmail-first-install.request.json` | `install-review-v2:d28ae55c9968f2a741c35c883b9d2d0341bef3f6f30dbbd2145048164f75b6f9` |
| `google-gmail-scope-update.request.json` | `install-review-v2:f2c729b6b3335b5811bad9e6fe3a95bc0534de67fc9ebb9cd1c78f0994f57f95` |
| `google-sheets-first-install.request.json` | `install-review-v2:83828f83e909a520796514c57f97618289645b8bef6388f8588bf80dab0256d0` |
| `google-slides-first-install.request.json` | `install-review-v2:6daec21497322541fcdcccb68811ae1666e3024dcb8a34fb95eade2a0bbe93fa` |
| `google-tasks-first-install.request.json` | `install-review-v2:a6354f1faf308f19a664d3a9f30ef1ae0150f4e4360b054658c97fd8b8573b77` |
| `slack-first-install.request.json` | `install-review-v2:2058fa6b092399da49fbf8ef5bd025437ad0ac89c749553af1cfecafc76ff6fb` |
| `slack-scope-update.request.json` | `install-review-v2:ca8b2f7e6585d8c9e1449b1fbccb09b5581723a1dcb707fd1d8d1e893fc16902` |

| Package | Version | Manifest SHA-256 | Archive SHA-256 | Publisher fingerprint |
| --- | --- | --- | --- | --- |
| `@cortexkit/plugin-google-calendar` | `1.0.0` | `8cd22b8f677c74bd084691d9139d6e6322af1e96d7bd02f985b216b5d5645e96` | `442dc332388f32297f2761cc31b3d5a6c12e8d2efe8de18b60189a40613e6bf6` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-chat` | `1.0.0` | `7935168635212b040297a04bc99de868365bdc3f8a940b90ef5e087f16912eae` | `4dd0060b3451681f6540740dccab2e2c2adf768beb1f9cf8643c3e4c906d95fb` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-docs` | `1.0.0` | `a5b8faa1e77a77891ca32438a6f0442c860d1ca31cd50ae46073028902f22cf6` | `33c0f2ec1e550469c0d7eb026d7b9abd22d43f7b6c685d1e68a5dce5cd1b1ea0` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-drive` | `1.0.0` | `ea0cabd35a0906de67762801c4c42e61673548bd20f77ce151580bba4ddb3608` | `2c3a8b5181ee4da56bc6c5b196cf0c576408e4241eaa1bf8e97e2cc9416ab611` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-gmail` | `1.0.0` | `2f8dcc2f6a919473be6d23b0003288c7f6d78815eff6191aa87cba981c55cee4` | `1c6700bb2bbf52843ed7755b4187586c9c134d85454039e0e51c7194751e8ec2` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-gmail` | `1.0.1` | `23f3321ada6df8bf60dbba9414eb0e1a09d8f47c06e29ae59d91b4decf3384c3` | `23c22db9c96d6ae2c0c54b35e55d004c97c394d5dd1294d53311b5598b737ae7` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-sheets` | `1.0.0` | `5c3e5567b1621757bd643c6b7c0a2752d50ad01a1aa39bde0f33f0a45629b8bc` | `a1f10c61aae10dd2979521f3ad239ff9c1b4253d50f4aa040d540d1ba8a0590f` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-slides` | `1.0.0` | `c7394571b03b7a52b0b8ce89982e3bfcc05fe2367639ecbe592aed70172e65ab` | `c7840bd13e46703ad4f75d5bd1fca7ed6f0922e57877f58308a7f419a44b2850` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-google-tasks` | `1.0.0` | `e5417aff6b38cfdc0e0bb44e1794fbdc87fdc9b2267e4a0138b2891db923c2ef` | `c6a628632474efb3a9755f09f97dceb555e3612fb55a29bc2c0d209a9a9e7a7b` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-slack` | `1.0.0` | `0a6fa6ae538ca9170157daccb3a93d1322f107d3bac6ae9e78475b3f7ceb5d2b` | `a9efebe9329dce05cd49b27c7e4959e0ac10f31c51c197d7b2eabe6a93c5d3ee` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
| `@cortexkit/plugin-slack` | `1.0.1` | `2123870eddb3c7a53c337c72aa4d1b19b7a85d769cf906858b5798bc0a8ce401` | `0ffb31faec53e4b7f337982f2584d73d4bc39b31625cfc01d59c4c29483cd6b0` | `137af88167ddd3e764d8e0772c4c6fe5a9f0ce5ecc0eb891e2cc05b13b9d1b1b` |
