# Whether a Fonso gets GitHub notices for a repository, version 1

Tag: `github-repository-coverage-v1`.

Automations asks `github_read` for `github.repository.coverage` when a Fonso
starts an automation for a repository, and tells it at once when no notice would
come. Each file has the `route` the call came on, the `request` and the complete
`reply`. The test `samples_match_the_handlers_replies` recorded them from the
real handler. All names are synthetic.

| File | What it shows |
|---|---|
| `covered.json` | an active watch exists, and `events_get` shows this Fonso its events |
| `renamed.json` | covered, but the repository has another name on GitHub now: `current_name` |
| `not-your-project.json` | the repository is in none of the Fonso's projects and not bound to its bot. The name in this sample was typed with a full stop at the end |
| `several-projects.json` | covered: the Fonso's project has a folder of it, and so does another project. The Fonsos of both get notices |
| `no-github-sign-in.json` | it is the Fonso's, but neither a GitHub key nor CortexKit's GitHub app can be used; watching starts by itself once the person connects the app or stores a key |
| `repository-not-chosen.json` | it is the Fonso's, but only CortexKit's GitHub app is connected and the person didn't choose the repository for it on GitHub; watching starts by itself once they do |
| `account-disconnected.json` | `github_account_disconnected` replaces `repository_not_chosen` when the relay reports that the app's connection to `account` ended; `disconnected` gives the reason when known |
| `account-held-elsewhere.json` | `github_account_held_elsewhere`, since 0.1.18: another CortexKit account had connected `account` already when the person connected GitHub. Choosing the repository on GitHub doesn't help; once the account is free there, the person connects GitHub again |
| `repository-not-readable.json` | GitHub refuses the repository to the sign-in |
| `not-watched-yet.json` | it is the Fonso's, but no active watch exists at the moment |
| `refused-projects-unavailable.json` | Agents and Projects didn't answer; the only refusal here that the caller should retry |
| `refused-needs-fonso.json` | the flow names no Fonso |

A folder's address keeps the old name after the repository was renamed or moved to
another owner. If CortexKit's GitHub app is connected and its list on this computer
had the old name before, both names get the same answer. For the old one, the
result also has `current_name`, the name that the repository has now, in lower
case. The events that the app brings carry that name, so a filter has to use it.
`current_name` can also stand beside a `reason`, but not beside `not_your_project`,
`github_account_disconnected` or `github_account_held_elsewhere`.
Without it, no other name is known.

Older versions gave the reason `several_projects` when more than one project had a
folder of the repository. Nobody got notices then.

The reasons are checked in the order of this table, without the covered ones. What comes
through the app counts as covered whatever the key can read. On a computer that
doesn't watch GitHub itself, `no_github_sign_in` and `repository_not_readable`
can't be told apart from `not_watched_yet`, which is the answer then. The same
goes for `repository_not_chosen` while another computer has a key.

`SHA256SUMS` covers the samples and this README. To record the samples again, run the test
with `PLEXUS_REGENERATE_GITHUB_REPOSITORY_COVERAGE_SAMPLES=1`.
