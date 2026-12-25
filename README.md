# plexus

> [!WARNING]
> **Alpha.** Service Connections is part of the CortexKit alpha, which is open to
> everybody. It works, but expect rough edges and changes between versions.

plexus is the connectors plane for CortexKit. It gives Fonsos (the long-lived
AI partners of the Alfonso app) structured, credentialed access to external
services such as GitHub, Linear, Notion, Exa and Google Calendar, without ever
handing them a credential. It runs as `ck-plexus`, a module supervised by the
[subconscious](https://github.com/cortexkit/subconscious) daemon (`ck-subc`).

Each vendor is a reviewed manifest in `catalog/`, reached over REST, a remote
MCP server, or a local MCP server run by a subc adapter. Every vendor call,
including poller reads and reconciliation read-backs, goes through one
governance pipeline: it checks the caller's grant, the action's policy and
severity, and any required approval, writes an audit row, and only then
resolves the credential from the [claustrum](https://github.com/cortexkit/claustrum)
vault and dispatches. plexus also polls subscribed vendors for events, runs
author-supplied probe scripts in a QuickJS/WASI sandbox, and serves the GitHub
writes of Fonsos' GitHub App bots.

Service Connections serves `web_search` for public web pages and
`github_code_search` for code in public GitHub repositories.

Structured interfaces come first. Driving a GUI is the job of a separate
computer and browser plane, for services with no structured interface.

## Repository map

| Path | Role |
|---|---|
| `crates/plexus-core` | Manifests, store and migrations, governance, transports, poller, scheduler and the GitHub bot facade. |
| `crates/plexus-module` | The `ck-plexus` module binary and the `ck-plexus-admin` operator CLI. |
| `crates/plexus-probe` | The probe sandbox: Wasmtime running an embedded QuickJS-NG guest (`guest/`). |
| `crates/plexus-conformance` | Conformance checklist, stub vendors and live drift checker. |
| `catalog/` | Reviewed vendor manifests (`*.jsonc`), ingested at startup. |
| `schemas/` | JSON schema for the GitHub App handle import inventory. |
| `scripts/` | The test gate, guest and release builds, and maintainer tooling. |

[STRUCTURE.md](STRUCTURE.md) says where new code goes, and
[ARCHITECTURE.md](ARCHITECTURE.md) describes the pipeline and its invariants.

## Install

It comes with CortexKit. On macOS and Linux:

```sh
curl -fsSL https://cortexkit.io/install | bash
```

On Windows, in PowerShell:

```powershell
irm https://cortexkit.io/install/win | iex
```

Setup installs the module, the `ck-plexus-admin` operator client and the reviewed
vendor manifests, which go into `catalog/` under the module's data directory.
There are packages for macOS 15 or newer on Apple silicon, and for Linux and
Windows on x64 and Arm.

## Prerequisites

- Rust 1.95 or newer, with `rustfmt` and `clippy`. The repository has no
  `rust-toolchain` file; CI uses the version named as `RUST_TOOLCHAIN` in
  `.github/workflows/ci.yml`. 1.95 is the minimum the locked Wasmtime release
  requires.
- Python 3.11 or newer, for the operator-script tests the gate runs.
- `nats-server` 2.15.0 on `PATH`, the version CI installs. One bus test starts
  a real JetStream server and fails without it. Release archives are at
  https://github.com/nats-io/nats-server/releases/tag/v2.15.0.
- Bash, for the gate script.

Every external dependency comes from crates.io and is pinned by the committed
`Cargo.lock`, so a fresh checkout builds with no sibling repositories.

Rebuilding the embedded probe guest additionally needs the `wasm32-wasip1`
Rust target; `scripts/build-probe-guest.sh` fetches and verifies the pinned
WASI SDK. The checked-in guest module is used otherwise, so ordinary builds do
not need either.

## Build and test from source

```sh
./scripts/rust-test-gate.sh
```

This is the check that CI's Ubuntu job runs: source-convention checks, the check
that the log-line list is current, the operator-script tests,
`cargo fmt --check`, clippy with warnings denied and the workspace tests, one
cargo command at a time. To run only some tests, name the crate and its test
feature:

```sh
cargo test --locked -p plexus-core --features plexus-core/test-support <name>
cargo test --locked -p plexus-module --features plexus-module/test-support <name>
cargo test --locked --workspace --features plexus-module/test-support
```

Without the feature the tests of these two crates don't compile, and the error
names the command. `cargo clippy --all-targets` needs it too.

CI also runs every conformance fixture against stub vendors. For a targeted
investigation:

```sh
cargo build --locked -p plexus-conformance --bin plexus-conformance
target/debug/plexus-conformance list
target/debug/plexus-conformance run --fixture <name>
```

## Land a change (maintainers)

1. Commit everything, and rebase onto `origin/main` if it moved.
2. Run `scripts/train.sh <name>`. It runs the quick local check first,
   `scripts/prepush.sh --fast`, unless that has passed for this exact commit in
   the last 24 hours. The check takes about a minute and compiles nothing.
3. The script pushes the commit to the branch `train/landing`, and CI runs
   there. This is the complete check: Linux, Windows, macOS and the probe guest,
   the WebAssembly program that Plexus carries to run probe scripts in. CI
   builds it anew and compares it with the checked-in file. Every train uses
   this one branch, so that CI finds the dependencies that the train before it
   built. `<name>` only tells people which train it is.
4. When every required CI check is green, the script moves `main` to exactly
   that commit. If `main` moved in the meantime, it rebases, runs the quick
   check for the new commit and lets CI run again.
5. When CI is red, fix, commit and run the same command again.
6. Only one train can run at a time. While another one holds `train/landing`,
   the script refuses, says whose commit it is and how to give up a train that
   nobody runs any more.
7. To release that commit, go on with [Release](#release). Its tag is on `main`,
   so it needs no pass of the quick check.

`scripts/install-hooks.sh` installs a hook that asks for the same things on any
`git push`: green CI for `main`, nothing for a tag on `main`, and a pass of the
quick check for everything else.

To know before a train what CI on Linux will say, run `scripts/prepush.sh`
without `--fast`. It runs the quick check and then, with `ck motor run` on a
Linux build server, what CI's Ubuntu and probe guest jobs run. It needs the `ck`
CLI and takes 20 minutes and more. No push needs it; its pass counts as a pass
of the quick check. `scripts/prepush.sh --full` is the part that runs on the
server. Maintainers compile and test there, never on a Mac.

Delegated workers don't land. They run `scripts/prepush.sh --fast` and the
filtered tests for what they changed (`.cortexkit/WORKER.md`).

## Release

`scripts/release-build.sh` builds both release binaries in `target/release/`
from the committed lockfile and the checked-in probe guest. It refuses a dirty
tree and checks that both binaries report the source commit. This is separate
from the maintainer's local macOS staging and deployment scripts.

A release publishes the very files that somebody installed and tried:

1. Set `PLEXUS_REQUIRES_CORE` in `.github/workflows/release.yml` to the oldest
   public core that accepts plexus's registration, and land the commit on `main`.
2. Start the Release workflow by hand on that commit. It builds, signs and checks
   the packages of every target and publishes nothing. Its summary shows the line
   `packages: <digest>`.
3. Download its `release-assets`, install them and try them.
   `scripts/release/take-tested-packages.py digest <folder>` gives the same digest.
4. Push an annotated tag `v<version>` on the commit, with that line in its
   message. The version is the one of the `plexus-module` crate. The tag's run
   builds nothing. It checks that CI passed every check named in
   `scripts/ci-test-checks.json` on the commit, takes exactly the tested packages
   and publishes them.

To rehearse step 4, start the workflow by hand with the digest in `packages`. It
does all that a tag does, but deletes the draft instead of publishing it. GitHub keeps the packages of a run
for a limited time; after that, start again at step 2.

Each target gets two program ZIPs carrying a generated `THIRD-PARTY-NOTICES.md`.
On macOS, `ck-plexus-darwin-arm64.zip` holds `Service Connections.app` (with the
notices in `Contents/Resources/`), signed, notarized, stapled and checked by the
`macos-module-app` action; `ck-plexus-admin` stays a plain executable signed
with Developer ID and notarized as before. Every other program ZIP holds the
bare executable and its notices at the root. The workflow checks both notices
files against the release dependency graph before checksums or upload,
including in rehearsals. The separate catalog ZIP contains only reviewed
manifests from the same commit and Plexus's license, and is byte-identical
across targets. Each ZIP has its own SHA-256 checksum file. The workflow
verifies files downloaded from a draft release before publishing it.

## Running against a local subconscious daemon

Without a daemon, `ck-plexus` answers three checks and exits:

```sh
target/debug/ck-plexus --version
target/debug/ck-plexus --check-catalog catalog   # validate vendor manifests
target/debug/ck-plexus --smoke-probe             # run one guest through the probe sandbox
```

Otherwise `ck-plexus` runs only as a module launched by `ck-subc`; it is not a
standalone server. At startup it:

- reads the daemon connection file named by `--subc <path>` and connects to
  the daemon's first endpoint;
- proves it was launched by the daemon with a launch nonce the daemon passes on
  a file descriptor, and refuses to start without it;
- opens its SQLite store at the location the daemon assigns in the handshake.

When the daemon supports managed settings, Plexus declares the user layer at
`$XDG_CONFIG_HOME/cortexkit/plexus.jsonc` (normally `~/.config/cortexkit/plexus.jsonc`;
the filename follows the registered module ID). In that mode its settings come
from the daemon-delivered view:

| Setting | Default | When it takes effect |
|---|---|---|
| `catalog_dir` | `catalog` | At module startup. Relative paths are resolved from the data directory assigned by the daemon; absolute paths are used as-is. |
| `audit_retention_days` | `30` | On the next retention pass, without restarting. Must be a whole number greater than the store's 7-day floor. |

Move any nondefault values into the managed user layer before switching. The
managed view wins, even if its values are defaults: Plexus reads
`PLEXUS_CATALOG_DIR` and `PLEXUS_AUDIT_RETENTION_DAYS` only when the daemon does
not advertise managed settings, never after the daemon refuses the managed
settings view. On older daemons the
release build still requires `PLEXUS_CATALOG_DIR`; debug builds fall back to
this repository's `catalog/`.

Plexus still reads the following from its environment:

| Variable | Meaning |
|---|---|
| `SUBC_MODULE_ID` | Module id; defaults to `plexus`. |

The daemon's configuration (`subc.jsonc`) carries these in the module's `env`
block. The module entry itself is subconscious's format and is documented in
that repository; plexus does not yet document a complete entry.

Plexus resolves credentials through the `claustrum` vault. When a workflow with
no Fonso of its own calls plexus, plexus asks `basal`, which approves workflows,
which workspace or projects that workflow serves (its audience) and limits the
workflow to those repositories. If that route is unavailable, the lookup fails
closed.

Approval cards are filed with the module named `cingulate`. If that route
cannot be opened, plexus logs it and starts without approval cards.
Set **Verify it's you for approvals** in Approvals to decide whether everyday
cards need a device check. Saving a standing email rule still requires the check.

With the module running, `ck plexus-admin` is the operator client (from a source
build, run the program itself as shown here). It connects
as a direct client of the same daemon, issues binding tickets, and mints grants
and policies:

```sh
target/debug/ck-plexus-admin --help
target/debug/ck-plexus-admin list-grants
```

An operator intent that takes several steps, each giving Fonsos more access,
asks you to verify it's you only once when it runs as one composite command. Each previews by default
(writing nothing and contacting no vendor beyond what planning reads), refuses
before asking if anything in its plan is wrong, asks once with a summary naming
every change, and is safe to rerun:

| Command | Combines |
|---|---|
| `add-web-search-provider` | `issue-ticket`, `connections op=connect`, one search grant per caller |
| `add-write-connection` | `issue-ticket`, connect, a `connection_admin` grant to `direct`, `configure` with resource filters, invoke grants, optional allow policies |
| `add-poll-connection` | `issue-ticket`, connect, a poll grant to `direct`, `events_consume` grants |
| `widen-and-grant` | `widen-ceiling --apply` and the grants on the added actions, in one transaction |
| `onboard-github-bot` | `github.handle.import`, `github.handle.probe`, `handle-bind`, `handle-grant` (writes, reads, poll) |

Use the composite first. The single-step commands stay available as the manual
fallback; `ck plexus-admin --help` documents both.

`cargo run --locked -p plexus-module --example facade_call -- <connection file> '<json>'`
sends one tool call to the running module and prints the reply, for example
`'{"name":"events","arguments":{"op":"list"}}'`.

Not documented yet: an end-to-end recipe that starts a fresh daemon with
plexus, the claustrum vault and the Cingulate consent module, enrolls a vendor
credential, issues a binding ticket and grant, and makes a first governed call.
The scripts under `scripts/` that stage binaries or run deployment acceptance
target the maintainer's own installation and are not that recipe.

## Documentation

- [docs/module/plexus.md](docs/module/plexus.md): the user-facing module page
  (what it does, security, settings, commands, troubleshooting), published on
  the CortexKit documentation site.
- [ARCHITECTURE.md](ARCHITECTURE.md): the governance pipeline, transports,
  triggers, probes, GitHub bot writes and the rules that bite.
- [STRUCTURE.md](STRUCTURE.md): directory layout and where new code goes.
- [docs/design/](docs/design/): design notes and the contracts plexus serves.
- [CONTRIBUTING.md](CONTRIBUTING.md): the issue-first workflow and the checks to run.
- [SECURITY.md](SECURITY.md): private vulnerability reporting and the threat model.
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md): source-tree license choices
  and vendored test material.
- [licenses/components.json](licenses/components.json): inputs to release
  notices for embedded components outside the main Cargo graph.

## Contributing

Open an issue before writing code. A pull request follows an explicit go on
that issue rather than preceding it. [CONTRIBUTING.md](CONTRIBUTING.md) has the
reasoning and what makes an issue easy to say yes to.

## License

plexus is licensed under the [MIT License](LICENSE). For dependencies and
embedded components, see the generated notices in each program ZIP. For
license choices and copied test material, see the source tree's
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
