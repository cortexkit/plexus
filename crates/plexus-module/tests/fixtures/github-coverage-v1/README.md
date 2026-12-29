# Whether a project's Fonsos get GitHub notices, version 1

Tag: `github-coverage-v1`.

On a project's page the Alfonso app asks `github.coverage` for the repositories
of that project, to say why its Fonsos hear nothing. Only the desktop app may ask,
on this computer or paired with it. Each file has the `request` and the `reply`
with its frame type. The test `app_samples_match_the_handlers_replies` recorded
them from the real handler. All names are synthetic.

| File | What it shows |
|---|---|
| `several-repositories.json` | one call with a covered repository, one that isn't watched yet, one that two projects have and hear about, one that no project has, a badly formed name, and the first one again |
| `no-github-sign-in.json` | neither a GitHub key nor CortexKit's GitHub app can be used; watching starts by itself once the app is connected, or a key is stored or works again |
| `account-disconnected.json` | CortexKit's GitHub app is no longer connected to the first repository's account; the other account's repository was not chosen |
| `account-held-elsewhere.json` | another CortexKit account had connected the repository's organization already when the person connected GitHub |
| `repository-not-chosen.json` | only CortexKit's GitHub app is connected; it brings the notices of the first repository, and the second one wasn't chosen for it on GitHub |
| `renamed.json` | the repository has another name on GitHub now. It is asked for by the old one, which a project's folder still has, and by the new one |
| `repository-not-readable.json` | GitHub refuses the repository to the sign-in |
| `unknown.json` | Agents and Projects didn't answer: a repository with an active watch still counts as covered, the other one is unknown |
| `refused-empty-list.json` | a call without a repository; more than 100 are refused in the same way |

The reply has one row for each name, in the order asked, also for a name that is
asked twice. `repository` is the name exactly as it was asked. `projects` is there
only in a covered row, and only if more than one project has a folder of the
repository: the ids of the projects whose Fonsos get its notices, sorted. One that
has just got a folder can still be missing for a moment. `current_name` is
there only if CortexKit's GitHub app knows that the repository has another name on
GitHub now; it is that name, in lower case. `reason` is there whenever `covered`
isn't `true`:

| `reason` | `covered` | Meaning |
|---|---|---|
| `invalid_name` | `false` | not of the form `owner/name` |
| `no_project` | `false` | no project has a folder of it |
| `no_github_sign_in` | `false` | see above |
| `repository_not_chosen` | `false` | see above; the person can choose it on GitHub, and it starts within seconds |
| `github_account_disconnected` | `false` | replaces `repository_not_chosen` when the relay reports that the GitHub app's connection to the `account` ended; `disconnected` gives the reason when known |
| `github_account_held_elsewhere` | `false` | since 0.1.18, replaces `repository_not_chosen` and `github_account_disconnected`: choosing the repository on GitHub doesn't help. `account` was connected to another CortexKit account; once it is free there, the person connects GitHub again |
| `repository_not_readable` | `false` | see above |
| `not_watched_yet` | `false` | a project has it, but no active watch exists for that project now; Plexus looks for new ones every hour |
| `unknown` | `null` | Agents and Projects didn't answer, or couldn't read a folder the repository may be in; ask again later |

Older versions also give `several_projects` with `false`: more than one project has
a folder of it, and there it belongs to none. `projects` then has the ids of all of
them, sorted.

The first reason that applies is given. There will be more reasons, so show an
unfamiliar one as "not covered" without an explanation. What comes through the
app counts as covered whatever the key can read. On a computer that doesn't watch
GitHub itself, `no_github_sign_in` and `repository_not_readable` can't be told
apart from `not_watched_yet`, which is the answer then. The same goes for
`repository_not_chosen` while another computer has a key.

`covered` is about the Fonsos of the projects that have the repository. A Fonso
whose own GitHub bot may write in it gets notices of an active watch in any case.

`SHA256SUMS` covers every other file. To record the samples again, run the test
with `PLEXUS_REGENERATE_GITHUB_COVERAGE_SAMPLES=1`.
