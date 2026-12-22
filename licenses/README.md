# Inputs to the release notices

The release workflow lists `components.json` in addition to the Cargo and
Rust toolchain notices. Use the exact version or source revision for each
component, and include its license text and copyright notices here.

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
- The Mozilla root data is in `webpki-roots` 1.0.9; version 0.26.11 re-exports
  that list rather than embedding a second copy.
- The GitHub bot flow's script and manifest come from Basal, the CortexKit
  Automations module. See the [asset's provenance](../crates/plexus-module/assets/github-bot/v1/PROVENANCE.md)
  for the source revision.
