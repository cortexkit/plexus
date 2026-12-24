# Test-only TLS identities for the computer-list fallback

Generated for Plexus's own tests by `generate.py` (Python `cryptography` package);
not copied from any third party and never trusted by a deployed binary.
Certificates are valid 2025-01-01 through 2036-01-01 so build-host clock skew
cannot invalidate them.

- `ca.pem`: public certificate of `Plexus Test Computer Root CA`. Child tests pass
  it through `SSL_CERT_FILE` to stand in for an authority on the computer's own
  certificate list. Its private key is discarded when generated.
- `localhost-cert.der` / `localhost-key.der`: server identity for `localhost`
  (`DNS:localhost`, `IP:127.0.0.1`), signed by `ca.pem`.
- `wrong-name-cert.der` / `wrong-name-key.der`: server identity valid only for
  `wrong.example`, also signed by `ca.pem`.
- `unknown-cert.der` / `unknown-key.der`: server identity for `localhost` signed by
  a second root (`Plexus Test Unknown Root CA`) whose certificate is not in any
  fixture or built-in root list. Only the leaf is sent, so its issuer is unknown.

Regenerate all files with `python3 generate.py` from this directory. Each run
makes fresh keys; keep every file in a single set from the same run.
