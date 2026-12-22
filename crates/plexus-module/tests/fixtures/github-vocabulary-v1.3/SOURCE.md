# Source

`github-vocabulary.json` is copied byte for byte from Claustrum's
`github-vocabulary/v1.3` (SHA-256
`59fdba177984d491abb04f9218ac8c6e9e2f0ee7472b1cc21a189180b467c3c1`, rules release
`cortexkit-defaults-2026.12.7`). It was taken before Claustrum tagged the
version, which happens once every reader is live; the bytes are final unless a
reader finds a fault.

Compared with v1.1 it adds the action groups of a grant card, which Plexus
doesn't read, and `github.repo.read_other`: the one read for repository paths
that no other kind names (`"fallback": true`). All 56 actions of v1.1 keep their
digests.
