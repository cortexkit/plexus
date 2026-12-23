# Third-party notices

This source file records plexus's license choices and third-party material
copied for tests. plexus itself is licensed under the [MIT License](LICENSE).

Components not named as crates in the release Cargo graph are listed in
[licenses/components.json](licenses/components.json). Each program download
carries a complete generated `THIRD-PARTY-NOTICES.md` at the root of its ZIP.

## License elections

### `zip` 9.0.3: MIT

The Actions artifact reader uses `zip` under its declared **MIT** license, with
default features disabled and only the flate2/zlib-rs deflate backend enabled.
Source: https://github.com/zip-rs/zip2. Its upstream test archives are not copied
or distributed by plexus; artifact tests generate their own archives in memory.

Two dependencies offer a copyleft license as one alternative among permissive
ones. plexus uses them under the permissive license only.

### `ittapi` and `ittapi-sys` 0.4.0: BSD-3-Clause

Declared `GPL-2.0-only OR BSD-3-Clause`. plexus elects **BSD-3-Clause**. These
crates reach the main graph through Wasmtime's profiling support on x86_64
Linux, macOS and Windows. Source: https://github.com/intel/ittapi.

### `r-efi` 5.3.0 and 6.0.0: MIT or Apache-2.0

Declared `MIT OR Apache-2.0 OR LGPL-2.1-or-later`. plexus elects **MIT or
Apache-2.0**, not LGPL. The crate is reached through `getrandom` only on UEFI
targets, which plexus does not build for. Copyright Red Hat, Inc., Microsoft
Corporation, David Rheinsberg and the other contributors listed in the crate's
`AUTHORS` file. Source: https://github.com/r-efi/r-efi. The Apache-2.0 text is
in [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt).

### Other license choices

- The `once_cell` polyfill in `ring` 0.17.14 is offered under MIT or
  Apache-2.0; plexus uses Apache-2.0.
- For the `(Apache-2.0 OR MIT)` portion of `encoding_rs` 0.8.35, plexus
  uses Apache-2.0. The BSD-3-Clause license for its WHATWG data also applies.
- The probe guest uses the Rust standard library under Apache-2.0 where it is
  offered as an alternative to MIT. Some library files have their own terms.

## Vendored test material

The following test vectors, fixtures and contract texts are copied from other
repositories so that tests and CI run from this repository alone. None of them
is compiled into a shipped binary.

### Copies from Prefrontal, cortexkit-cloud and cortexkit-account

Prefrontal and cortexkit-account are licensed under the MIT License, with the
same notice and text as this repository's [LICENSE](LICENSE). cortexkit-cloud
has no published license. All three are owned by Ufuk Altinok, who permits
publishing the copies listed here under this repository's MIT License.
The copies are:

- From Prefrontal (https://github.com/cortexkit/prefrontal):
  - `crates/plexus-core/tests/fixtures/agent-registry/replies.json`, from
    commit `d3ac85d72a7be955c3b0405908246cbb00c61ac2`.
  - `crates/plexus-module/tests/fixtures/elicitation-requester-v1/`, from
    commit `0862c4977602eab9ba50fd5e84658843c7fb2b69`: the JSON vectors and
    `UPSTREAM-README.md`, the upstream contract description.
  - `crates/plexus-module/tests/fixtures/fetch-plan-v1/`: `pf-call-keys.json`
    and the four `relayed-*.json` vectors, from commit
    `e3674ba137889909be06d5d59c85a59f27661f0e`.
    `relayed-web-search-from-opencode-plugin.json` has been modified: it
    omits a retired token field.
  - `crates/plexus-module/tests/fixtures/core-web-search/` (`schema.json` and
    `description.json`), from commit
    `55bdc54475387f5b4178cc40cb56d0df74b7bc53`, and the inputs and expected
    rendering strings in `crates/plexus-module/src/web_search_rendering_tests.rs`
    taken from the same commit's tests. The description has since been changed
    in this repository.
  - The three `*-body.json` files in
    `crates/plexus-module/tests/fixtures/cingulate-consent-requester/vectors/consent-requester-v1/`
    (`grant_lost-body.json`, `reconcile-body.json`, `reenable-body.json`),
    which Cingulate copied from Prefrontal's
    `test-vectors/flow-decision-card-v2/` request inputs.
- From cortexkit-cloud (https://github.com/cortexkit/cortexkit-cloud):
  - `crates/plexus-module/tests/fixtures/webhook-relay/`, from commit
    `908eba9f442e3cf1a95772bfae81808816074a4c`: the `*.jsonl` test vectors and
    `WIRE-CONTRACT.md`, which reproduces lines 242-422 of
    `docs/designs/webhook-relay-spec.md`.

The README or SOURCE file in each directory, or the entry above, records the
exact source path.

### Copies from commons: MIT

`crates/plexus-core/tests/fixtures/project-resolve-v1/` contains the unmodified
`resolve-remote.json` and `enumerate.json` samples from
`crates/cortexkit-project-identity/test-vectors/project-resolve-v1/` in
[commons](https://github.com/cortexkit/commons), commit
`9834c6652abd47d62d49e91d73e64dd07f67d94f`. The fixture README records their
SHA-256 hashes and the omitted operations. Commons is MIT licensed with
`Copyright (c) 2026 Ufuk Altinok`, the same notice and license text as this
repository's [LICENSE](LICENSE).

### Copies from Cingulate: MIT

Cingulate (https://github.com/cortexkit/cingulate) is licensed under the MIT
License with the notice `Copyright (c) 2026 Ufuk Altinok`. Its license text is
byte-for-byte the same as this repository's [LICENSE](LICENSE). The copies
are:

- `crates/plexus-module/tests/fixtures/cingulate-consent-requester/`, from
  commit `08129bb9166caa2f521258ea65379d83833f4a2a`: the consent requester
  contracts `contracts/consent-requester-v1.md` and
  `contracts/consent-requester-v2.md`, and the vectors under `vectors/`. The
  three Prefrontal-origin bodies listed above are part of this directory.
- `crates/plexus-module/tests/fixtures/permissions-v1/`, from commit
  `a87da8c86f526f2d489adc433517246e1399e604`: the `provider-*` vectors,
  `README.md` and `SHA256SUMS`. `SOURCE.md` is this repository's addition.

### Copy from broca: MIT

`crates/plexus-module/tests/fixtures/fetch-plan-v1/broca-head-plexus-direct.json`
is the fetch plan published in broca (https://github.com/cortexkit/broca) at
`crates/broca-fetch-plan/tests/fixtures/fetch-plan-v1/plans/broca-head-plexus-direct.json`,
licensed under the MIT License with the notice
`Copyright (c) 2026 Ufuk Altinok`, the same text as this repository's
[LICENSE](LICENSE).

### AFT gh shim wire goldens: MIT

`crates/plexus-core/tests/fixtures/gh_shim_wire/` copies AFT's
`docs/investigations/gh-shim-wire-goldens/` at commit `5d879f59f`
(https://github.com/cortexkit/aft). `PROVENANCE.md` is this repository's
addition; every other file is AFT's.

```text
MIT License

Copyright (c) 2025 Ufuk Altinok

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Rust source excerpts in the grep.app capture

`crates/plexus-core/tests/fixtures/grep_app/search.sse` is a recorded grep.app
search response. It quotes code snippets from rust-lang/rust and
rust-lang/rust-clippy, which are copyright The Rust Project Contributors and
licensed under the MIT License or the Apache License 2.0, at the user's option.

### Captured public content

Some fixtures quote public material for parser tests: GitHub issue, pull
request, workflow and release objects from public `cortexkit` repositories
(`crates/plexus-core/tests/fixtures/event-envelope-v2/`,
`crates/plexus-core/tests/fixtures/mc289_get_comments.json` and
`crates/plexus-core/tests/fixtures/github_timeline/`), and a search reply built
from Exa's published API documentation
(`crates/plexus-module/tests/fixtures/web_search/exa_search_reply.json`). Their
text belongs to its authors and is not relicensed by this repository's MIT
License. Each directory's README records where the material came from.

## Algorithms and specifications

- The civil-date conversion in `crates/plexus-core/src/poller.rs`
  (`days_from_civil` and its inverse) follows Howard Hinnant's date algorithms
  (https://howardhinnant.github.io/date_algorithms.html), which their author
  dedicates to the public domain.
- `crates/plexus-core/src/jcs.rs` implements RFC 8785, JSON Canonicalization
  Scheme (https://www.rfc-editor.org/rfc/rfc8785). The golden tests in
  `crates/plexus-core/tests/it/jcs_golden.rs` use the RFC's examples. RFC 8785
  is copyright (c) 2020 IETF Trust and the persons identified as the document
  authors, and is used under the IETF Trust's Legal Provisions Relating to
  IETF Documents (https://trustee.ietf.org/license-info).
