# Source

`github-vocabulary.json` is copied byte for byte from Claustrum's
`github-vocabulary/v1.4` (SHA-256
`c7d66ee57b8e8a2442488c9ecc4c2025ba543d3e3d8293e6a3f229ca86a2cc32`, rules release
`cortexkit-defaults-2026.12.8`), tag `github-vocabulary-v1.4`.

Compared with v1.3 it adds six kinds with `"class": "denied"`: secrets and
environments, scanning results, who has access, webhooks, runners, and traffic.
They name repository paths that no bot may read, whatever the query is, also not
through `github.repo.read_other`. No action and no group contains one, and
everything else is unchanged.
