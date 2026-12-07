# Consent card picks (`consent-card-picks/v1`)

These are real handler replies for a generic `consent` card asking which
calendars and chats Garden Planner may use. All names, ids and labels are
invented. See the [requester](../../docs/contracts/consent-requester-v2.md#card-picks-and-the-persons-check-0340)
and [phone](../../docs/contracts/consent-phone-v2.md#card-picks-and-the-persons-check-0340)
contracts for the rules.

`cases.json` records request and reply bodies with the response or error frame
type. The cases show:

- Filing a card with picks and a presence requirement; shape and size refusals.
- Pending list and get on a phone and the trusted Alfonso desktop.
- An in-place refresh followed by a stale answer; each refused answer returns
  the current card, not the version the person previously saw.
- Invalid pick ids, counts, duplicates and extra sections; a production phone
  without the mark; a non-production phone; a cancelled computer check.
- Approvals after a production phone's verified mark or the daemon's confirmed
  computer check. The desktop example includes the daemon request and its fixed
  prompt summary. A decline carries neither selections nor a presence mark.
- Requester and core settlement reads retaining the chosen ids in answer order,
  the card's digest, and the verified presence mark.

Regenerate or compare the corpus from a checkout:

```sh
cargo run -p cingulate-vectors --example generate_consent_card_picks_vectors --locked
cargo run -p cingulate-vectors --example generate_consent_card_picks_vectors --locked -- --check
cargo test -p cingulate-vectors --test consent_card_picks --locked
```
