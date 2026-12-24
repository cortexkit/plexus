# Inputs to the release notices

The shared release action discovers the host Cargo dependencies, including
bundled code such as SQLite and the license files for `ring`, `encoding_rs`,
and `webpki-roots`. It also lists the host Rust standard library, Zig's linked
libraries on Linux, and the static C runtime on Windows. `webpki-roots` and
`webpki-root-certs` both hold Mozilla's root data, under the same license.

`about-clarify.toml` pins upstream license texts for published crates that omit
them. Its commit hashes come from the packages' `.cargo_vcs_info.json` files.
When updating those crates, check the text at the new source revision before
updating the clarification.

List anything the action cannot see in `components.json`. Use the exact version
or source revision for each component, and include its license text and
copyright notices here. The embedded WASI probe guest is built separately from
the host programs, so its dependencies remain here even when the host uses a
crate of the same name.

- The `probe guest crate:` entries use license texts from the locked crates.
  The three rquickjs crates share the project's MIT text; QuickJS-NG has its
  own MIT text from the C source included in `rquickjs-sys`. Its Unicode data
  version comes from `unicode_download.sh` in the same source tree.
- The WASI SDK 24.0 dependencies use texts from its pinned wasi-libc and LLVM
  submodules. The SDK's wasi-libc build defaults to dlmalloc, whose notice
  appears at the top of its `dlmalloc/src/malloc.c`.
- The guest's Rust notices come from the Rust 1.99.0 toolchain's
  `share/doc/rust/COPYRIGHT-library.html`, rendered as text with the license
  selections and complete notices. Rust's report covers the whole standard
  library, not only the WASI target. Keep the report for the **guest**
  toolchain, which can differ from the host release toolchain.
- The GitHub bot flow's script and manifest come from Basal, the CortexKit
  Automations module. See the [asset's provenance](../crates/plexus-module/assets/github-bot/v2/PROVENANCE.md)
  for the source revision.
