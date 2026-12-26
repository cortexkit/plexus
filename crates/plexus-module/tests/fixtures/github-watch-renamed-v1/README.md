# `github_watch ensure` for a former name of a repository

`refused.json` is the reply when an automation asks to follow an item under a name
that the repository had before it was renamed or moved on GitHub, and CortexKit's
GitHub app sees the repository. The refusal is final. The automation has to be made
again with `current_name`, because the events carry that name. It is in lower case,
and it's missing if the repository doesn't belong to the Fonso or nobody can say
whose it is. The request also has `expires_at_ms`, which the sample leaves out.

The test `a_former_name_is_refused_instead_of_promised` compares the reply of the
real handler with the sample.
