# Agent Plugins catalog vector provenance

The upstream corpus, including its `README.md` and `SHA256SUMS`, is copied
byte-for-byte from `test-vectors/ck-catalog-v1/agent-plugins-v1/` in the
CortexKit Agents and Projects (`prefrontal`) repository at tag
`ck-catalog-v1-agent-plugins-r5` (commit `cdbdb7cfd6e2314f339eeaf030827905c7667e31`).
Its `SHA256SUMS` has SHA-256
`f7e0132d4350eba15485421f8e32a5077c9080a3a57653fd8064a565a1423190`.

Plexus (Service Connections) runs the whole corpus through install check. It leaves the
eleven `invalid-skill-*` front matter cases to the registry and Agents and Projects:
folder mismatch, missing or non-string name, missing or non-UTF-8 front matter,
over 8,192 bytes, alias, anchor, custom tag, duplicate key, and a non-mapping document.
Those vectors change an ordinary bundled skill, not the connector guide.
The catalog service (Entorhinal) and the registry also own archive structure,
signatures, and byte checks for members Plexus does not consume. Plexus
verifies hashes and lengths of every member it reads, including the guide,
which must be UTF-8.
