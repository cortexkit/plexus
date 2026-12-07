# Entorhinal install review samples

These are unchanged from Entorhinal tag `catalog-install-review-v1`, commit
`6300d16e`:

| Source fixture | SHA-256 |
| --- | --- |
| `catalog-install-target-v1/reviews.json` | `faf806235996d7e9632ea2cd9fcc836a02273e91c8b8affabbc1d19e620e31a0` |
| `catalog-card-status-v1/install-target-reviews.json` | `f53230968e4d324974344567f8941203552a2e3db9b54d34510aeac6a7fcc16f` |

The operator-facing review supplies the offered option ids used in the test.
Plexus consumes the provider-facing `catalog.card_status` reply, not the
operator-facing `catalog.install_target_set` reply.
