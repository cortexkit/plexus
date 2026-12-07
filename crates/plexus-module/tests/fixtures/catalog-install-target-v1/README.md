# Computer install target served vectors

`served.json` captures the real management handler for the computer-wide install
target. The fixture starts with a mixed role/plugin generation. Each consumer
sees only its declared kind. The first acknowledgement leaves the generation
ready, and the second activates it. A skill refused as a root, unavailable and
declined prompts, and a confirmed removal show which requests change the pin
set. Removing the two roots leaves an empty generation that still needs both
consumers' acknowledgements.

Run the `catalog_install_target_served_vectors` test to compare the capture with
the handler. Set `ENTO_WRITE_SERVED_VECTORS=1` for the same test to regenerate
the capture, then update `SHA256SUMS` for `README.md` and `served.json`.
