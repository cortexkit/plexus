# Source

`github-read-selection-v1.3.json` and `SHA256SUMS` are copied byte for byte from
AFT, whose `gh` shim records them: 67 repository reads, each with the kind that
`github-vocabulary/v1.3` gives it, or `refused` when the path must not be sent.
The shim and Plexus must choose the same kind for a read, because the vault
checks the action the request names against it.
