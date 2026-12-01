# Plexus settings

Plexus has two settings, both managed by the CortexKit daemon. A setting with no value uses its default. Plexus has no settings file of its own.

## `audit_retention_days`

How many days of audit history Plexus keeps. Default: 30.

Each time an agent asks Plexus to act on an outside service, Plexus writes audit records: what was asked, what was decided, and what was sent. A retention pass deletes records older than this setting. The store always keeps at least the last 7 days whatever the setting says, so the value must be 8 or more. A change applies at the next retention pass, with no restart.

## `catalog_dir`

The folder that holds the service catalog: one reviewed `.jsonc` file per service, which says what Plexus may ask that service to do. Default: `catalog`.

A relative path is resolved from Plexus's data folder, so the default is the `catalog` folder inside it. `ck setup` installs the catalog files there. Change this only when developing Plexus. Release builds never read catalog files from a source checkout.
