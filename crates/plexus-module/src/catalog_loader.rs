//! Startup store initialization and catalog file validation and ingestion.

use super::*;
use cortexkit_store_types::StorageBackend;
use plexus_core::storage::plexus_store_descriptor;

pub(super) fn initialize_store(
    hello_ack: &ModuleHelloAckBody,
) -> Result<(PlexusStore, Option<PathBuf>), ModuleError> {
    let offered = storage_descriptor(hello_ack)?;
    let StorageBackend::Sqlite { path } = offered.backend else {
        return Err(ModuleError::Message(
            "plexus requires SQLite storage".into(),
        ));
    };
    let descriptor = plexus_store_descriptor(path);
    if offered.module_id != descriptor.module_id
        || offered.storage_namespace != descriptor.storage_namespace
    {
        return Err(ModuleError::Message(format!(
            "plexus store owner from HELLO_ACK is ({}, {}); expected ({}, {})",
            offered.module_id,
            offered.storage_namespace,
            descriptor.module_id,
            descriptor.storage_namespace,
        )));
    }
    let data_directory = engram_catalog::data_directory(&descriptor);
    let store = PlexusStore::open(&descriptor)
        .map_err(|error| ModuleError::Message(format!("open plexus store: {error}")))?;
    Ok((store, data_directory))
}

pub(super) fn storage_descriptor(
    hello_ack: &ModuleHelloAckBody,
) -> Result<StorageDescriptor, ModuleError> {
    let value = hello_ack.storage.as_ref().ok_or_else(|| {
        ModuleError::Message("subc HELLO_ACK omitted the storage descriptor".to_string())
    })?;
    serde_json::from_value(value.clone())
        .map_err(|error| ModuleError::Message(format!("invalid storage descriptor: {error}")))
}

/// Resolve the catalog directory from the deployment environment.
///
/// A release build refuses to run without `PLEXUS_CATALOG_DIR` rather than
/// falling back to the compile-time repository path. The fallback exists for
/// `cargo run` during development - but on the machine where the repository
/// tree actually exists, a production daemon that lost its env line would not
/// fail: it would silently ingest the WORKING TREE's catalog, serving
/// uncommitted manifest edits as though they were reviewed and staged. A
/// missing variable must be a named boot refusal, not a plausible guess.
///
/// Both arms take their inputs as parameters (the env value and the build
/// kind) so each is testable from any build without mutating process-global
/// environment state.
pub(super) fn catalog_directory(
    configured: Option<std::ffi::OsString>,
    dev_fallback_allowed: bool,
) -> Result<PathBuf, ModuleError> {
    if let Some(directory) = configured {
        return Ok(PathBuf::from(directory));
    }
    if dev_fallback_allowed {
        return Ok(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog"));
    }
    Err(ModuleError::Message(
        "PLEXUS_CATALOG_DIR is not set: a release build does not guess a catalog \
         location, because the compile-time fallback points at the development \
         tree. Set it in the module's env block in subc.jsonc."
            .to_string(),
    ))
}

pub(super) fn catalog_paths(directory: &Path) -> Result<Vec<PathBuf>, ModuleError> {
    let mut paths = std::fs::read_dir(directory)
        .map_err(|error| {
            ModuleError::Message(format!(
                "read catalog directory {}: {error}. Run `ck setup plexus` to put its files back",
                directory.display()
            ))
        })?
        .map(|entry| entry.map(|item| item.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| ModuleError::Message(format!("read catalog entry: {error}")))?;
    paths.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "jsonc")
    });
    paths.sort();
    Ok(paths)
}

// Both boot and the offline check use this pipeline so a rollback is tested
// against the schema and semantic validation the candidate will actually run.
pub(super) fn parse_catalog_manifest(
    source: &str,
) -> Result<plexus_core::IngestedManifest, ModuleError> {
    let normalized = subc_jsonc::jsonc_to_json(source)
        .map_err(|error| ModuleError::Message(format!("normalize catalog manifest: {error}")))?;
    let value: Value = serde_json::from_str(&normalized)
        .map_err(|error| ModuleError::Message(format!("parse catalog manifest: {error}")))?;
    plexus_core::ingest_value(value)
        .map_err(|error| ModuleError::Message(format!("validate catalog manifest: {error}")))
}

/// A catalog folder that can't be used at all, whatever its files hold.
#[derive(Debug)]
pub(super) enum CatalogFolderError {
    Unreadable(ModuleError),
    /// A start withdraws every stored manifest that the folder doesn't contain.
    /// A folder without any manifest is a wrong or half-copied one far more
    /// often than a decision to withdraw every vendor, so it is refused.
    NoManifests(PathBuf),
}

impl std::fmt::Display for CatalogFolderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(error) => write!(formatter, "{error}"),
            Self::NoManifests(directory) => write!(
                formatter,
                "catalog directory {} holds no .jsonc manifests; refusing to boot rather \
                 than retire every stored manifest (check catalog_dir or, on older daemons, PLEXUS_CATALOG_DIR)",
                directory.display()
            ),
        }
    }
}

pub(super) enum CatalogFileError {
    Read(std::io::Error),
    Refused(ModuleError),
}

/// One catalog file and what reading it gave.
pub(super) struct CatalogFile {
    pub(super) path: PathBuf,
    pub(super) manifest: Result<plexus_core::IngestedManifest, CatalogFileError>,
}

/// Read and parse every manifest of a catalog folder, without a store.
///
/// The offline check, the doctor and the start all use this, so the first two
/// refuse exactly what would stop the third.
pub(super) fn read_catalog(directory: &Path) -> Result<Vec<CatalogFile>, CatalogFolderError> {
    let paths = catalog_paths(directory).map_err(CatalogFolderError::Unreadable)?;
    if paths.is_empty() {
        return Err(CatalogFolderError::NoManifests(directory.to_path_buf()));
    }
    Ok(paths
        .into_iter()
        .map(|path| CatalogFile {
            manifest: read_catalog_file(&path),
            path,
        })
        .collect())
}

fn read_catalog_file(path: &Path) -> Result<plexus_core::IngestedManifest, CatalogFileError> {
    // Reading a named pipe would wait forever for somebody to write to it.
    if !std::fs::metadata(path)
        .map_err(CatalogFileError::Read)?
        .is_file()
    {
        return Err(CatalogFileError::Read(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let source = std::fs::read_to_string(path).map_err(CatalogFileError::Read)?;
    parse_catalog_manifest(&source).map_err(CatalogFileError::Refused)
}

pub(super) fn check_catalog(directory: &Path) -> i32 {
    let files = match read_catalog(directory) {
        Ok(files) => files,
        Err(error) => {
            std::eprintln!("cannot check catalog {}: {error}", directory.display());
            let (io_errors, status) = match error {
                CatalogFolderError::Unreadable(_) => (1, 2),
                CatalogFolderError::NoManifests(_) => (0, 1),
            };
            cortexkit_cli_output::outln!("catalog: 0 ok, 0 refused, {io_errors} I/O errors");
            return status;
        }
    };
    let (ok, refused, io_errors) = tally_catalog(&files);
    cortexkit_cli_output::outln!("catalog: {ok} ok, {refused} refused, {io_errors} I/O errors");
    if io_errors > 0 {
        2
    } else if refused > 0 {
        1
    } else {
        0
    }
}

/// Print one line per manifest and return the counts of files that parsed,
/// were refused, and could not be read. A file that cannot be read counts as
/// an I/O error only, not also as a refusal, so the summary adds up to the
/// number of files.
pub(super) fn tally_catalog(files: &[CatalogFile]) -> (usize, usize, usize) {
    let (mut ok, mut refused, mut io_errors) = (0, 0, 0);
    for CatalogFile { path, manifest } in files {
        match manifest {
            Err(CatalogFileError::Read(error)) => {
                io_errors += 1;
                cortexkit_cli_output::outln!(
                    "unreadable {}: read catalog manifest: {error}",
                    path.display()
                );
            }
            Ok(_) => {
                ok += 1;
                cortexkit_cli_output::outln!("ok {}", path.display());
            }
            Err(CatalogFileError::Refused(error)) => {
                refused += 1;
                cortexkit_cli_output::outln!("refused {}: {error}", path.display());
            }
        }
    }
    (ok, refused, io_errors)
}

/// The catalog ingest itself, with the directory supplied rather than read from
/// the environment.
///
/// Split out so a test can drive the real boot path against a temporary catalog:
/// resolving the directory from a process-wide environment variable would make
/// any such test mutate global state shared with every other test in the binary.
/// The point of testing here rather than against the store directly is that the
/// retirement sweep's CALL SITE is what makes it effective, and a sweep nobody
/// invokes is indistinguishable from an absent one.
pub(super) fn ingest_catalog_from(
    store: &PlexusStore,
    directory: &Path,
) -> Result<(), ModuleError> {
    // Parse the whole folder before the first write. A malformed file must stop
    // the start with the store as it was: a manifest stored before it could
    // already have suspended a watch, and putting the old file back doesn't
    // resume that.
    let mut manifests = Vec::new();
    for CatalogFile { path, manifest } in
        read_catalog(directory).map_err(|error| ModuleError::Message(error.to_string()))?
    {
        match manifest {
            Ok(ingested) => manifests.push((path, ingested)),
            Err(CatalogFileError::Read(error)) => {
                return Err(ModuleError::Message(format!(
                    "read catalog manifest {}: {error}",
                    path.display()
                )))
            }
            Err(CatalogFileError::Refused(error)) => {
                return Err(ModuleError::Message(format!(
                    "refused catalog manifest {}: {error}",
                    path.display()
                )))
            }
        }
    }
    let mut reviewed = Vec::new();
    for (path, ingested) in &manifests {
        // The store records a content change in the upsert's own transaction.
        store.upsert_manifest("system", ingested).map_err(|error| {
            ModuleError::Message(format!(
                "store catalog manifest {}: {error}",
                path.display()
            ))
        })?;
        reviewed.push(ingested.manifest.key.clone());
    }

    // Withdrawals need their own pass, because the loop above can only express
    // what the directory CONTAINS. Upserting the files present leaves a manifest
    // deleted from the catalog untouched in the store, still listed as
    // connectable and still ticketable -- so retiring a vendor for being
    // ungovernable had no effect on a running module.
    //
    // Failing the boot on a retirement error is deliberate: reaching here means
    // the directory parsed cleanly, so a store error is a real fault, and
    // serving a catalog whose withdrawals were silently skipped is the state
    // this pass exists to prevent.
    // Each retirement's audit row is written in the retirement's transaction.
    store
        .retire_absent_manifests("system", &reviewed)
        .map_err(|error| ModuleError::Message(format!("retire absent manifests: {error}")))?;

    // GitHub handle rows seeded before the seeder pinned reviewed argument
    // schemas still hold the open placeholder, which leaves the
    // undeclared-argument check with nothing to refuse on any bot write, and
    // nothing else ever rewrites them. This runs after the loop that stores
    // each catalog file and after absent manifests are retired, so the schemas
    // come from the manifests this boot just stored and never from a retired
    // one. A store error fails the boot, as a retirement error does.
    let pins = store
        .pin_handle_placeholder_schemas()
        .map_err(|error| ModuleError::Message(format!("pin handle schemas: {error}")))?;
    tracing::info!(
        target: "catalog",
        pinned_count = pins.pinned.len(),
        "pinned reviewed argument schemas on GitHub handle catalog rows that held the open placeholder"
    );
    let mut per_connection: std::collections::BTreeMap<(&str, &str), usize> =
        std::collections::BTreeMap::new();
    for pin in &pins.pinned {
        *per_connection
            .entry((pin.principal.as_str(), pin.connection_id.as_str()))
            .or_default() += 1;
    }
    for ((principal, connection_id), count) in per_connection {
        tracing::debug!(
            target: "catalog",
            pinned_count = count,
            %principal,
            %connection_id,
            "pinned reviewed argument schemas on a connection's catalog rows"
        );
    }
    // Every handle on the same manifest has the same gap, because the missing
    // schema is in the shared manifest, so one line per action says it all.
    let mut gaps: std::collections::BTreeMap<(&str, &str), usize> =
        std::collections::BTreeMap::new();
    for gap in &pins.gaps {
        *gaps.entry((gap.action.as_str(), gap.reason)).or_default() += 1;
    }
    for ((action, reason), count) in gaps {
        tracing::warn!(
            target: "catalog",
            %action,
            connection_count = count,
            detail = %reason,
            "GitHub handle action keeps the open placeholder schema"
        );
    }
    Ok(())
}
