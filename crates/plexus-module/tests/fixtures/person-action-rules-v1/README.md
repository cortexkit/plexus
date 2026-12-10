# Person action rules wire samples

`local-consent-request.json` captures the scoped `consent.request` body actually
sent by Plexus for a test-only connector with an email target. The test
replaces the generated requester ref and remaining lifetime with fixed values
after checking them. The digest, preview, wording, option order and effects
come from the requester.

To regenerate the sample and its checksum:

```sh
PLEXUS_REGENERATE_LOCAL_CARD_FIXTURE=1 cargo test --locked -p plexus-module --test it local_card_email_sample_matches_the_requester
```
