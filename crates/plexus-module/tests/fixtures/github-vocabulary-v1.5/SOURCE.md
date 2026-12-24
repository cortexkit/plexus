# Source

`github-vocabulary.json` is copied byte for byte from Claustrum's
`github-vocabulary/v1.5` (SHA-256
`0c28061ded9c6217d032a0fcb8356bfa7b3852ae1807258ca4fa82c3cda5eab9`, rules release
`cortexkit-defaults-2026.12.9`), tag `github-vocabulary-v1.5`.

Compared with v1.4 it adds six actions for workflow runs: cancel and
force-cancel, repeat a run, its failed jobs or one job, and start a workflow. The
three repeats name the reads of the run (and of the job) that come before them.
They form two groups of their own, so a bot that was allowed Read, Change or Send
gets none of them. Everything else is unchanged.
