# Agent Plugins 1.1.0 catalog vectors

Amendment 17 replaces the catalog's `body.connector` format with Agent Plugins
manifests. These synthetic packages exercise publisher and installer checks
on the same bytes. None connects to a service or contains credentials.
`valid-linear` and `valid-third-party` share the display name `Linear` but have
different publishers and server endpoints.

## Reading a case

Each case directory holds one complete unpacked package. The package root has
`ck.json` and the archive members at their literal paths, such as `plugin.json`,
`mcp.json` and `skills/<folder>/SKILL.md`. Pack every file except
`expected.json`, which belongs to the test runner. `ck.json` pins the SHA-256
and byte length of every other archive member. Read the files as raw bytes:
even the malformed JSON and invalid UTF-8 members must match their digests.

`expected.json` holds one of these outcomes:

- `{"ok":true,"browse_entry_plugin":{"tools":"from_server"}}`: accepted with
  that `plugin` member in the browse row.
- `{"ok":true}`: accepted with no `plugin` member in the browse row.
- `{"ok":false,"status":422,"error":{"code":"manifest_invalid","detail":{"document":"mcp.json","field":"/$schema","reason":"value_unknown"}}}`:
  an archive document refusal. Compare the status, code, and detail, not the
  human-readable error message. `field` is an RFC 6901 pointer, with `""`
  referring to the document root.
- A `ck.json` refusal uses the same status and code, but `detail` contains
  only `field`, in the catalog's dotted-field notation (for example,
  `body.capability.guide`).

`SHA256SUMS` pins every file in this suite other than itself. To check the
fixture bytes and package member digests from the repository root, run:

```sh
bun test test-vectors/ck-catalog-v1/generate.test.ts --test-name-pattern 'ck-catalog-v1 test vectors'
```

## Cases

Each refusal changes one rule relative to its accepted control. Archive-member
digests and byte lengths are updated so a package never fails merely because
its pinned bytes are stale.

The alias case uses a lone alias so it does not also introduce an anchor. It
does not distinguish an explicit alias refusal from rejection of an unresolved
alias; the separate anchor case covers anchors. The two front-matter size cases
differ by one ASCII byte in a YAML comment.

| Case | Accepted control |
| --- | --- |
| `invalid-ck-capability-title` | `valid-linear` |
| `invalid-ck-capability-without-mcp` | `valid-skills-only` |
| `invalid-ck-guide-not-skill` | `valid-linear` |
| `invalid-ck-guide-too-large` | `valid-linear` |
| `invalid-ck-old-connector` | `valid-linear` |
| `invalid-ck-title-missing` | `valid-api-key` |
| `invalid-ck-title-too-long` | `valid-api-key` |
| `invalid-extension-api-key-header-missing` | `valid-api-key` |
| `invalid-extension-api-key-header-non-tchar` | `valid-api-key` |
| `invalid-extension-api-key-header-too-long` | `valid-api-key` |
| `invalid-extension-api-key-header-transport` | `valid-api-key` |
| `invalid-extension-api-key-prefix-control` | `valid-api-key` |
| `invalid-extension-api-key-prefix-missing` | `valid-api-key` |
| `invalid-extension-api-key-prefix-too-long` | `valid-api-key` |
| `invalid-extension-api-key-provider-pattern` | `valid-api-key` |
| `invalid-extension-api-key-provider-too-long` | `valid-api-key` |
| `invalid-extension-ask-first-false-read` | `valid-linear` |
| `invalid-extension-ask-first-false-targets` | `valid-linear` |
| `invalid-extension-ask-first-number` | `valid-linear` |
| `invalid-extension-auth-method` | `valid-third-party` |
| `invalid-extension-auth-missing` | `valid-linear` |
| `invalid-extension-missing` | `valid-linear` |
| `invalid-extension-scopes-duplicate` | `valid-linear` |
| `invalid-extension-scopes-with-api-key` | `valid-api-key` |
| `invalid-extension-target-kind` | `valid-linear` |
| `invalid-extension-target-pointer-duplicate` | `valid-linear` |
| `invalid-extension-target-pointer-last-wildcard` | `valid-linear` |
| `invalid-extension-target-pointer-middle-wildcard` | `valid-linear` |
| `invalid-extension-target-pointer-no-leading-slash` | `valid-linear` |
| `invalid-extension-target-pointer-too-long` | `valid-linear` |
| `invalid-extension-targets-empty` | `valid-linear` |
| `invalid-extension-targets-too-many` | `valid-linear` |
| `invalid-extension-targets-without-words` | `valid-linear` |
| `invalid-extension-too-many-tools` | `valid-linear` |
| `invalid-extension-tool-key` | `valid-linear` |
| `invalid-extension-tool-risk` | `valid-linear` |
| `invalid-extension-tool-unknown-member` | `valid-linear` |
| `invalid-extension-words-does-missing` | `valid-linear` |
| `invalid-extension-words-to-too-long` | `valid-linear` |
| `invalid-hooks-directory` | `valid-linear` |
| `invalid-hooks-manifest` | `valid-linear` |
| `invalid-mcp-duplicate-key` | `valid-linear` |
| `invalid-mcp-headers` | `valid-linear` |
| `invalid-mcp-no-servers` | `valid-linear` |
| `invalid-mcp-not-json` | `valid-linear` |
| `invalid-mcp-not-utf8` | `valid-linear` |
| `invalid-mcp-schema-missing` | `valid-linear` |
| `invalid-mcp-schema-value` | `valid-linear` |
| `invalid-mcp-sse` | `valid-linear` |
| `invalid-mcp-stdio` | `valid-linear` |
| `invalid-mcp-too-large` | `valid-linear` |
| `invalid-mcp-two-servers` | `valid-linear` |
| `invalid-mcp-unknown-member` | `valid-linear` |
| `invalid-mcp-unknown-type` | `valid-third-party` |
| `invalid-mcp-url-fragment` | `valid-linear` |
| `invalid-mcp-url-http` | `valid-linear` |
| `invalid-mcp-url-relative` | `valid-linear` |
| `invalid-mcp-url-userinfo` | `valid-linear` |
| `invalid-plugin-description-mismatch` | `valid-linear` |
| `invalid-plugin-display-name-mismatch` | `valid-linear` |
| `invalid-plugin-duplicate-key` | `valid-linear` |
| `invalid-plugin-license-mismatch` | `valid-linear` |
| `invalid-plugin-missing` | `valid-linear` |
| `invalid-plugin-name-mismatch` | `valid-linear` |
| `invalid-plugin-not-json` | `valid-linear` |
| `invalid-plugin-not-utf8` | `valid-linear` |
| `invalid-plugin-schema-missing` | `valid-linear` |
| `invalid-plugin-schema-value` | `valid-linear` |
| `invalid-plugin-too-large` | `valid-linear` |
| `invalid-plugin-unknown-member` | `valid-linear` |
| `invalid-plugin-version-mismatch` | `valid-linear` |
| `invalid-skill-folder-mismatch` | `valid-linear` |
| `invalid-skill-front-matter-8193` | `valid-skill-front-matter-8192` |
| `invalid-skill-front-matter-alias` | `valid-linear` |
| `invalid-skill-front-matter-anchor` | `valid-linear` |
| `invalid-skill-front-matter-custom-tag` | `valid-linear` |
| `invalid-skill-front-matter-duplicate-key` | `valid-linear` |
| `invalid-skill-front-matter-list` | `valid-linear` |
| `invalid-skill-name-missing` | `valid-linear` |
| `invalid-skill-name-number` | `valid-linear` |
| `invalid-skill-no-front-matter` | `valid-linear` |
| `invalid-skill-not-utf8` | `valid-linear` |
| `valid-api-key` | — |
| `valid-json-numbers-outside-cortexkit` | — |
| `valid-linear` | — |
| `valid-skill-front-matter-8192` | — |
| `valid-skill-name-yes` | — |
| `valid-skills-only` | — |
| `valid-third-party` | — |
