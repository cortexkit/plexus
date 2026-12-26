# Inputs to the release notices

The shared release action discovers the host Cargo dependencies, including
bundled code such as SQLite and the license files for `ring`, `encoding_rs`,
and `webpki-roots`. It also lists the host Rust standard library, Zig's linked
libraries on Linux, and the static C runtime on Windows. `webpki-roots` and
`webpki-root-certs` both hold Mozilla's root data, under the same license.

List anything the action cannot see in `components.json`. Use the exact version
or source revision for each component, and include its license text and
copyright notices here.

- The GitHub bot flow's script and manifest come from Basal, the CortexKit
  Automations module. See the [asset's provenance](../crates/plexus-module/assets/github-bot/v2/PROVENANCE.md)
  for the source revision.
