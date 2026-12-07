# Plugin access v1

`check.json` and `review-refusals.json` pin catalog consumer check replies.
`activation.json` records the card status inputs and resulting access events.
The fleet entries use the checked-in [Entorhinal fleet identity reply][fleet].
Card status inputs are hand-written until Entorhinal publishes versioned samples
for computer-wide reviews.

To regenerate these three files, run
`PLEXUS_REGENERATE_PLUGIN_ACCESS_FIXTURES=1 cargo test --locked -p plexus-module catalog_consumer::activation::tests::access::`.

[fleet]: ../../../../plexus-core/tests/fixtures/agent-identity-reads-v1/fleet-identity.json
