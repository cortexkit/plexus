# Whether a project's Fonsos get GitHub notices, version 1

Tag: `github-coverage-v1`.

On a project's page the Alfonso app asks `github.coverage` for the repositories
of that project, to say why its Fonsos hear nothing. Only the desktop app may ask,
on this computer or paired with it. Each file has the `request` and the `reply`
with its frame type. The test `app_samples_match_the_handlers_replies` recorded
them from the real handler. All names are synthetic.

| File | What it shows |
|---|---|
| `several-repositories.json` | one call with a covered repository, one that isn't watched yet, one that two projects have, one that no project has, a badly formed name, and the first one again |
| `no-github-sign-in.json` | no GitHub connection can be used; watching starts by itself once a key is stored or works again |
| `repository-not-readable.json` | GitHub refuses the repository to the sign-in |
| `unknown.json` | Agents and Projects didn't answer: a repository with an active watch still counts as covered, the other one is unknown |
| `refused-empty-list.json` | a call without a repository; more than 100 are refused in the same way |

The reply has one row for each name, in the order asked, also for a name that is
asked twice. `repository` is the name exactly as it was asked. `reason` is there
whenever `covered` isn't `true`:

| `reason` | `covered` | Meaning |
|---|---|---|
| `invalid_name` | `false` | not of the form `owner/name` |
| `several_projects` | `false` | more than one project has a folder of it, so it belongs to none; `projects` has the ids of all of them, sorted |
| `no_project` | `false` | no project has a folder of it |
| `no_github_sign_in` | `false` | see above |
| `repository_not_readable` | `false` | see above |
| `not_watched_yet` | `false` | a project has it, but no active watch exists for that project now; Plexus looks for new ones every hour |
| `unknown` | `null` | Agents and Projects didn't answer, or couldn't read a folder the repository may be in; ask again later |

The first reason that applies is given. There will be more reasons, so show an
unfamiliar one as "not covered" without an explanation. On a computer that
doesn't watch GitHub itself, `no_github_sign_in` and `repository_not_readable`
can't be told apart from `not_watched_yet`, which is the answer then.

`covered` is about the Fonsos of the project that has the repository. A Fonso
whose own GitHub bot may write in it gets notices of an active watch in any case.

`SHA256SUMS` covers every other file. To record the samples again, run the test
with `PLEXUS_REGENERATE_GITHUB_COVERAGE_SAMPLES=1`.
