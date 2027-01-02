# How far a Fonso's own GitHub bot is, version 1

Tag: `github-bot-state-v1`.

While its setup sheet is open, the Alfonso app asks `github.bot` every few seconds.
Plexus answers from its own store, without asking GitHub, the vault or Agents and
Projects. The desktop app may ask, on this computer or paired with it, and from
Service Connections 0.1.29 on a paired phone, for its page "Bot links". Each
file has the `request` and the `reply` with its frame type. The test
`each_state_of_a_bot_is_told_from_the_rows_of_its_setup` recorded them from the
real handler, over what the real setup of a bot wrote. All names are synthetic.

| File | `state` | Meaning |
|---|---|---|
| `none.json` | `none` | no App is known for this Fonso; the only state without `slug`. An unknown `agent_id` gives the same |
| `setting-up.json` | `setting_up` | the App is known, but not installed at GitHub yet, or its installation wasn't looked at yet. Also for the seconds between the person's yes and the permission's arrival |
| `waiting-for-approval-card-not-filed.json` | `waiting_for_approval` | `repositories` wait for the person, but their approval card isn't filed yet, so `card_id` is `null` |
| `waiting-for-approval.json` | `waiting_for_approval` | the same with the card |
| `ready.json` | `ready` | the vault has at least one active permission for the bot in each of `repositories` |
| `ready-and-waiting.json` | `ready` | further repositories wait for the person in `waiting`, and another one can't be had |
| `no-repository.json` | `no_repository` | installed and looked at, but there is nothing to ask for: none of its repositories is in one of the Fonso's projects, or all are archived |
| `declined.json` | `no_repository` | nothing is left to ask for, because the person said no to every repository |
| `disabled.json` | `disabled` | the bot is switched off on this computer, for example because its Fonso was deleted |
| `moving.json` | `moving` | the Fonso is moving to this computer or away from it, and its bot can't be set up meanwhile |
| `elsewhere.json` | `elsewhere` | the Fonso moved from this computer to another one, or into an archive, and took its bot with it |

`repositories` doesn't say what the bot may do there. The person can leave groups out on
the card, such as writing comments, and nothing here says that a write has worked. An app
says that the bot works in a repository, and links to the Permissions page for the rest.

A Fonso who lives on another computer and never moved there from this one gives
`none`, so the app has to ask that Fonso's own computer.

`refused` lists the repositories that can't be had, beside any state with a look
at the installation behind it, and is absent when there are none. Its `code` is
`declined` when the person said no. Otherwise it is the vault's own code, such as
`bound_to_other_agent`, and the vault may add codes. A vault that still works
without permission cards can also leave `expired` (nobody answered the card) and
`terminal` (it won't ask for this repository again).

`SHA256SUMS` covers every other file. To record the samples again, run the test
with `PLEXUS_REGENERATE_GITHUB_BOT_STATE_SAMPLES=1`.
