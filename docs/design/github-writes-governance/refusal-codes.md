# GitHub bot write refusal codes

Every code the `github` tool's `bot_request` operation can return, read from
the facade source. Callers such as a `gh` shim, which routes
Fonsos' `gh` commands through plexus, use it to tell a Fonso whether anything
reached GitHub, whether retrying the same request nonce is safe, and who has
to act.

Where codes appear: the facade's own refusals are in `result.refusal_code`
(some also carry `result.code` and a `detail` object). Refusals from the
module's earlier gates are a top-level `error.code`. When a reply carries
`transmission: "not_sent"`, no write was sent for that request. The
`review_thread_not_own` refusal sets `result.transmission` after its pre-dispatch
reads. A non-empty `legs_sent` lists write steps that did reach GitHub before
the refusal.

## Glossary

- Request nonce: the caller-supplied `request_nonce` string that names one bot request attempt; the receipt is keyed by Fonso plus nonce.
- Receipt: the stored `github_bot_receipt` row for one Fonso plus nonce, holding the request fingerprint, write steps, claim, outcome and refusal.
- Claim and "no claim": the lease (`claim_owner` plus expiry) giving one worker exclusive dispatch of the receipt's unsent write steps; "no claim" means no worker holds or finished that receipt, so the same nonce can simply be sent again.
- Write step: one planned GitHub write the facade dispatches in order; `legs_sent` names the write steps already sent.
- Gates G1 to G10: G1 checks the route scope delegates to a Fonso; G2 checks the Fonso handle and repository binding; G3 checks the request shape; G4 checks the existing receipt; G5 checks the handle is enabled and proven; G6 checks grants and policy; G7 takes the claim; G8 runs pre-dispatch reads and ownership checks; G9 rechecks the receipt baseline; G10 dispatches each write.
- Call modes: Classic is a direct module call; Flow is a Basal-carried call with a flow stamp; Codemode is a model run that never acts as a Fonso and cannot use `bot_request`.
- Route scope, delegating scope and run scope: the route scope is the daemon-stamped session the route was bound under; a delegating scope delegates, names a Fonso and is owner-authorized so it may act as that Fonso; a run scope is an extra liveness check that must stay a live child of the route scope, so a revoked session stops further writes.
- Flow carrier and "admitted": the module principal carrying a flow call; "admitted" means it is Basal, the only principal allowed to carry flows.
- Flow audience: the approved repository set a flow may use (Global, Workspace or Agent), checked before dispatch.
- Route epoch: the daemon's generation counter for a route channel; the binding is keyed on channel plus epoch.
- Binding ticket: the operator-issued single-use ticket consumed to bind a connection; credential material only enters this way.
- Receipt baseline: the authority snapshot pinned on the receipt at claim and rechecked before each write; drift refuses as `stale_authority`.

## `retry_same_nonce`

Every `bot_request` refusal now carries `retry_same_nonce` beside its code: in `result` for facade refusals, in `error` for module refusals. It is additive and never changes the code or other bytes. `true` means resending the identical request with the same nonce is safe: either the refusal never claimed the receipt (all admission refusals except `nonce_payload_mismatch`, including `invalid_request`, `request_field_forbidden` and `stale_authority` from `expect`), or the facade released the claim so the retry skips already-sent write steps and resumes at the first unsent one. `true` for `nonce_in_flight` means wait, then retry the same nonce, since another owner still holds the receipt. `false` means resending the identical request with the same nonce cannot succeed, so make a new attempt with a new nonce: the receipt was finished as refused and the same nonce replays the refusal (including stored replays of a terminal refusal), or the nonce already belongs to a different payload (`nonce_payload_mismatch`).

"GitHub transmission" covers any GitHub request, reads included. "Maybe"
means the answer depends on how far the request got: a refusal at a later
step can follow earlier reads or writes. "No claim" means the refusal did not
take or finish the nonce's receipt, so the same nonce can simply be sent
again. "Who must act" is guidance from what each check enforces.

## Pre-read failures and write transmission

Before any write effect has been attempted, a failed pre-read is always a
retryable refusal with `retry_same_nonce: true` and `transmission: "not_sent"`.
The claim is released, not finished as a terminal refusal, so an identical
same-nonce retry performs the reads again and can dispatch the write normally.
`TransportOutcome::OutcomeUnknown` on a read becomes
`pre_dispatch_read_incomplete{reason: transport_unknown}`; it can mean a read
timed out, not that a write may have executed. Other read failures retain their
diagnostic code but receive the same safe-retry treatment. These rules override
the table's ordinary terminal classification for failures originating in a
pre-read (for example, a read's HTTP 401 or 404). A successful read that proves
the target is not owned remains a terminal ownership refusal.
`bot_permission_not_given` also releases the claim, but says `retryable: false`.

Reads run again when an unfinished multi-leg receipt resumes. If a write was
already attempted, read failures retain their existing classification and
`legs_sent` reports completed write effects; the reply does not claim
`transmission: "not_sent"`.

Pre-dispatch calls to `read()` in `facade/vendor_band.rs` are:

| Call site | Reads | Can an earlier write of the same request already be complete? |
|---|---|---|
| `comment_edit_last` pagination callback | `github.issue_comments.list` | No: the only write is `update_issue_comment`; completed effects recover without rerunning reads. |
| `stack_create` / `stack_add` PR loop | `github.pull_request.get` for each member | No: each kind has only one write effect. |
| Generic `mapped.reads` loop | `github.issue_comment.get` for comment edits; `github.issue.get` for issue edits; PR, queue-state, thread and stack reads for the other ownership checks; `github.actions.run.get`, for one job after `github.actions.job.get`, before a workflow run is repeated | **Yes for multi-leg `issue_edit` retries**: an earlier edit/label/assignee effect can be complete while a later one is unfinished. All other mapped kinds using this loop have one write effect. |
| Repository label walk | `github.label.list` for an `issue edit` with only label additions or removals on somebody else's issue | **Yes** on a same-nonce retry of a partial label change. |

The generic loop covers `comment_edit_last`, `comment_edit`, `issue_edit`,
`pr_edit`, `pr_ready`, `pr_draft`, `pr_enqueue`, `pr_dequeue`, `resolve_thread`,
`unresolve_thread`, `stack_unstack` and the three kinds that repeat a workflow
run or job. Close/reopen requests may have several write effects but have no
pre-reads. Cancelling and starting a workflow run have none either.

All pre-reads check the receipt's claim deadline before authorization, again
before dispatch, and after the response. The comment-list walk and `read()`
share `pagination::check_lease`, including expiry at the exact deadline. A slow
read may finish after expiry, but no further read starts; the refusal is
`pre_dispatch_read_incomplete{reason: lease_expired}`. With the production
120-second lease and 30-second transport timeout, serial pre-reads consume at
most roughly 120 + 30 seconds of vendor wait, rather than 30 seconds per member
of an arbitrarily large stack. Local authorization and scheduling time are not
a hard end-to-end response deadline.

## Read-back after an uncertain state change

When a write can be checked against the issue or pull request itself, the
facade can make one governed GET after an uncertain outcome. It uses the same
bot, requires the existing read grants, and charges that bot's read budget.
The facade does not resend the write. A GET that shows the requested state
completes the effect normally and marks the facade audit `confirmed_by_read_back`.
If the state is plainly different, the facade releases the claim and returns
`write_state_not_observed`. The original write may still land; a same-nonce
retry can repeat only the unfinished state change and skips completed steps.
The refusal does not claim `transmission: "not_sent"`. Its `detail.message` is
the sentence for the Fonso, shown if the caller's retries don't settle it.

A failed, denied or ambiguous read leaves `status: "outcome_unknown"`, and
the receipt prevents retransmission. The same applies to uncertain writes that
cannot be checked by the target GET, such as comment creation. A close or
reopen with a comment still posts the comment first; only the state change
can be checked by reading back the target.

## `bot_permission_not_given`

Two vault answers share this code, with the same `retryable`, `retry_same_nonce`,
`transmission` and `legs_sent` behaviour. `grant_not_in_effect` means the person
hasn't given the bot the permission, or took it back; its sentence points to an
approval card. `policy_token_scope_unavailable` (`class: permanent`,
`mode: grants`) means the bot's GitHub App is not set up for this at GitHub; its
sentence points to GitHub, never to an approval card or an operator on this
computer.

For `policy_token_scope_unavailable` the sentence has three forms:

- `reason: "repository_not_accessible"`: the App can't use the repository yet.
  The person adds it at `https://github.com/apps/<slug>/installations/new`
  under "Repository access". If the repository was moved to another account or an
  organization, that page doesn't offer it: GitHub installs a private App only on
  the account that owns it. The App has to be transferred there (in its settings,
  under "Advanced") and then installed there; in an organization an owner may have
  to install it.
- `reason: "permission_not_granted"` with `missing` naming 1 to 8 permissions:
  lists them (for example `actions (write) and issues (read)`). Each entry must
  have the form `<lowercase letters and underscores>:(read|write|admin)`. The
  person adds them in the App's settings on GitHub and accepts them at
  `https://github.com/apps/<slug>/installations/new` if the App asks for them.
- No `reason`, a `reason` this version doesn't know, or a `missing` list outside
  that shape: says the App can't do this at GitHub yet, names the install link
  under "Repository access" as the likely fix, and says it may otherwise lack a
  permission or have a new one waiting to be accepted. It ends with the same case
  of a moved repository.

`<slug>` comes from Plexus's own `github_app:<slug>` reference, never from the
vault reply. From the reply only `reason` and a checked `missing` list are used.
`action_required` and every other vault refusal keep their codes.

## Refusal table

| Exact code string | Produced at | GitHub transmission | Same-nonce retry | Who must act |
|---|---|---|---|---|
| `action_digest_unsupported` | The relay's action or digest is unknown, or the definition omits a kind the request needs. The vault can also refuse the pair and kind at a mint. | The refusal reports `transmission: not_sent`; any earlier completed write steps are listed separately in `legs_sent`. | `retryable: false`. A local vocabulary refusal takes no claim; a vault refusal finishes the receipt. | Update the caller or the reader that does not carry the action definition. |
| `pull_request_head_moved` | G8 merge-queue pre-read in `vendor_band.rs`; typed detail names `expected_head_sha` and `actual_head_sha`. | **Read only**, never a mutation. | Terminal refusal; same nonce replays it. | Caller reviews the new head and submits its SHA with a new nonce. |
| `run_from_a_fork` | G8, before `run rerun` in every form (`vendor_band.rs`): GitHub's answer doesn't name the asked run and the bound repository as both the run's repository and its `head_repository`. A deleted fork, `head_repository: null`, counts as a fork. `detail.message` is the sentence for the Fonso. A read that fails isn't this code; see "Pre-read failures and write transmission". | **Read only**, never a mutation; `transmission: not_sent`. | Terminal refusal, `retryable: false`; same nonce replays it. | A person repeats the run on GitHub. |
| `bot_permission_not_given` | G8 pre-read or G10 write, when the vault refuses the key with `grant_not_in_effect` (the person hasn't given the bot this permission, or took it back) or with `policy_token_scope_unavailable` (`class: permanent`, `mode: grants`: the App can't use the repository or lacks a GitHub permission at GitHub). `detail.message` is the sentence for the Fonso, with the action that was asked for and the repository (see [`bot_permission_not_given`](#bot_permission_not_given)). Bot reads carry the code and the sentence in `error.outcome`. `action_required` and every other refusal of the vault keep their codes. | The current leg is not sent. `transmission: not_sent` unless an earlier write of the request went out; then `legs_sent` names it. | `retryable: false`, because a retry alone doesn't help. The claim is released and the refusal isn't kept, so the same nonce does the work once the permission is given or the App is fixed at GitHub. | The person gives the permission on an approval card (`grant_not_in_effect`), or adds the repository to the App or adds/accepts its permission on GitHub (`policy_token_scope_unavailable`). |
| `pull_request_not_open` | G8 merge-queue pre-read in `vendor_band.rs`; closed and merged PRs are ineligible, including no-ops. | **Read only**, never a mutation. | Terminal refusal; same nonce replays it. | Caller targets an open bot-owned PR with a new nonce. |
| `agent_grant_absent` | G6, also governance authorization on G8/G10. [gates.rs:550-564](../../../crates/plexus-core/src/github/facade/gates.rs) [taxonomy.rs:59-64](../../../crates/plexus-core/src/github/facade/taxonomy.rs) | G6: **never**. G8/G10: **maybe**; earlier reads or write steps may have been sent. | G6: no claim; retry after repair. G8/G10: terminal refusal; use a new nonce after repair. | Grant owner/operator must grant the Fonso capability. |
| `agent_grant_excludes_request{request_kind: K, repository: R}` | G6. [gates.rs:620-645](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry after the grant or request is corrected. | Grant owner/operator adjusts the grant, or caller changes the request. |
| `agent_handle_unknown` | G2. [gates.rs:397-409](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry after the handle/binding is repaired. | Operator repairs the Fonso’s GitHub App handle. |
| `agent_repository_conflict{claimed_agent: A, bound_agent: B}` | G2. [gates.rs:435-452](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry after the repository binding is corrected. | Operator repairs the repository-to-handle binding. |
| `agent_repository_conflict` | G8 ownership/read checks. [vendor_band.rs:701-722](../../../crates/plexus-core/src/github/facade/vendor_band.rs) [vendor_band.rs:381-396](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Yes**: a GitHub read response was checked. | Terminal refusal; same nonce replays it. | Caller/operator resolves the repository or target mismatch. |
| `argument_undeclared` (top-level `error.code`; field is `assertion` or `agent_assertion`) | Module rejects retired identity fields before the handler. [lib.rs:2690-2695](../../../crates/plexus-module/src/lib.rs) [lib.rs:4736-4744](../../../crates/plexus-module/src/lib.rs) | **Never**. | No receipt; retry after removing the field. | Caller removes the undeclared identity field. |
| `approval_agent_mismatch` | Receipt claim/replay handling. [store/github/mod.rs:1578-1592](../../../crates/plexus-core/src/store/github/mod.rs) | **Never** for this refusal. | Terminal refusal stored on the receipt; use a matching approval/Fonso and a new nonce. | Caller supplies the approval for the acting Fonso. |
| `approval_denied` | Receipt claim/replay handling. [store/github/mod.rs:1520-1533](../../../crates/plexus-core/src/store/github/mod.rs) [store/github/mod.rs:1582-1602](../../../crates/plexus-core/src/store/github/mod.rs) | **Never** for this refusal. | Terminal refusal; same nonce replays it. | Approver/operator or caller obtains a valid approval; use a new nonce. |
| `approval_expired` | Receipt claim/replay handling. [store/github/mod.rs:1520-1533](../../../crates/plexus-core/src/store/github/mod.rs) | **Never** for this refusal. | Terminal refusal; same nonce replays it. | Caller obtains a fresh approval and uses a new nonce. |
| `call_mode_unsupported` | Module tool-mode gate; `github` is served in Classic/Flow, not Codemode. [lib.rs:2797-2800](../../../crates/plexus-module/src/lib.rs) [tool_provider.rs:57-79](../../../crates/plexus-module/src/tool_provider.rs) | **Never**. | No receipt; retry in a served mode. | Caller uses an admitted mode. |
| `comment_author_mismatch{expected_login: X, actual_login: Y}` | G8 ownership check. [vendor_band.rs:762-779](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Yes**: the GitHub read response was checked. | Terminal refusal; same nonce replays it. | Caller targets a comment authored by the expected bot, or resolves the ownership issue. |
| `consent_unavailable` | G6 ask_first on flows. [gates.rs:656-657](../../../crates/plexus-core/src/github/facade/gates.rs) [mod.rs:187-190](../../../crates/plexus-core/src/github/facade/mod.rs) | **Never**. | No claim (`retry_same_nonce: true`); retry after policy change or outside a flow. | Policy owner or operator changes the policy; ask_first cannot be answered from a flow. |
| `delegating_scope_required` | G1. [gates.rs:376-378](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never**. | No claim; retry with a scope that can act as a Fonso. | Caller supplies an authorized delegating route scope. |
| `flow_audience_conflict`, `flow_not_approved`, `flow_unknown` | Forwarded flow-audience lookup refusal. [flow_audience.rs:37-53](../../../crates/plexus-module/src/flow_audience.rs) | **Never** for a GitHub request. | No facade claim; retry after the flow/audience is corrected. | Flow owner/operator resolves the flow approval or audience. |
| `flow_audience_excludes_repository` | Module’s workspace-audience repository check; reply sets `transmission:"not_sent"`. [flow_audience.rs:235-238](../../../crates/plexus-module/src/flow_audience.rs) [flow_audience.rs:269-281](../../../crates/plexus-module/src/flow_audience.rs) | **Never**. | No claim; retry with an included repository or corrected audience. | Caller uses an included repository; flow owner adjusts audience if needed. |
| `flow_audience_mismatch` | Flow audience requires a Fonso stamp; reply sets `transmission:"not_sent"`. [flow_audience.rs:212-218](../../../crates/plexus-module/src/flow_audience.rs) | **Never**. | No claim; retry with the required Fonso stamp. | Caller supplies a matching Fonso-scoped route. |
| `flow_audience_unavailable` | Flow-audience lookup/parse failures. [flow_audience.rs:32-53](../../../crates/plexus-module/src/flow_audience.rs) | **Never** for a GitHub request. | No facade claim; retry once the lookup/service problem clears. | Flow-audience service/operator fixes the lookup failure. |
| `flow_carrier_not_admitted` | Module route gate; reply sets `transmission:"not_sent"`. [lib.rs:2811-2823](../../../crates/plexus-module/src/lib.rs) | **Never**. | No claim; retry from an admitted carrier. | Caller/route owner uses an admitted flow carrier. |
| `flow_scope_required` | Module route gate; reply sets `transmission:"not_sent"`. [lib.rs:2829-2841](../../../crates/plexus-module/src/lib.rs) | **Never**. | No claim; retry with the required flow scope. | Caller supplies a flow-scoped route. |
| `handle_credential_rejected` | Vendor 401/token-rejection mapping. [taxonomy.rs:66-73](../../../crates/plexus-core/src/github/facade/taxonomy.rs) | **Yes**: a vendor response was received. | Terminal refusal; same nonce replays it. | Operator/App owner fixes the GitHub App credential or installation. |
| `handle_credential_unresolvable{class: transient}` | Credential dispatch refusal. [taxonomy.rs:89-93](../../../crates/plexus-core/src/github/facade/taxonomy.rs) [credential.rs:13-23](../../../crates/plexus-core/src/github/credential.rs) | **Maybe**: current leg is not sent, but earlier reads/writes may have been. | Retryable; claim is released when no write outcome is uncertain. | Caller retries after the transient credential-resolution problem clears. |
| `handle_credential_unresolvable{class: auth_required}`; `handle_credential_unresolvable{class: permanent}` | Credential dispatch refusal. [taxonomy.rs:89-105](../../../crates/plexus-core/src/github/facade/taxonomy.rs) [credential.rs:13-23](../../../crates/plexus-core/src/github/credential.rs) | **Maybe**: current leg is not sent, but earlier reads/writes may have been. | Terminal refusal; same nonce replays it. | App owner/operator restores authorization or fixes permanent credential configuration. |
| `handle_disabled` | G5. [gates.rs:542-547](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry after handle repair. | Operator enables the handle. |
| `invalid_request` (top-level or facade refusal) | Generic tool-envelope validation, `bot_request` unknown top-level members (`reason: unknown_field` names the member through the safe refusal echo, with `transmission: not_sent`), and facade `expect`/`run_scope` parsing. [facade.rs](../../../crates/plexus-module/src/facade.rs) [gates.rs:380-395](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry after correcting the malformed envelope or field. | Caller fixes the request; facade parsing identifies the bad field separately. `bot_request` accepts exactly `op`, `request`, `request_nonce`, `expect`, `run_scope` and `action_digest`. |
| `module_grant_absent` | G6; also receipt-authority recheck / governed authorization. [gates.rs:550-564](../../../crates/plexus-core/src/github/facade/gates.rs) [vendor_band.rs:27-58](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | G6: **never**. Later recheck: **maybe**; prior reads may have been sent. | G6: no claim. Later recheck: terminal refusal. | Calling module’s grant owner/operator supplies or restores the grant. |
| `nonce_in_flight` | Existing-receipt check, claim, or dispatch mapping. [gates.rs:501-517](../../../crates/plexus-core/src/github/facade/gates.rs) [taxonomy.rs:94-108](../../../crates/plexus-core/src/github/facade/taxonomy.rs) | **Maybe**: another owner may still be dispatching. | Receipt remains pending; wait, then retry the same nonce. | Caller waits for the current owner to resolve the request. |
| `nonce_payload_mismatch` | Existing-receipt check or claim. [gates.rs:487-490](../../../crates/plexus-core/src/github/facade/gates.rs) [gates.rs:672-687](../../../crates/plexus-core/src/github/facade/gates.rs) | **Maybe**: the existing receipt may represent earlier GitHub activity. | Mismatched attempt cannot succeed with the same nonce (`retry_same_nonce: false`); retry with its original payload under the same nonce, or use a new nonce for the changed payload. | Caller makes the payload/nonce consistent. |
| `not_present` | G8 target/read checks. [vendor_band.rs:651-656](../../../crates/plexus-core/src/github/facade/vendor_band.rs) [vendor_band.rs:701-722](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Yes**: a GitHub read response was checked. | Terminal refusal; same nonce replays it. | Caller corrects the target or restores the missing resource. |
| `outcome_unknown` | G8 read failure only when resuming after an earlier write attempt; on G10 write paths it is a status, not a refusal code. [taxonomy.rs](../../../crates/plexus-core/src/github/facade/taxonomy.rs) [vendor_band.rs](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Earlier writes** are possible; inspect `legs_sent`. A read before any write uses `pre_dispatch_read_incomplete{reason: transport_unknown}` instead. | Partial G8 refusal is terminal; same nonce replays it. A G10 `status:"outcome_unknown"` prevents retransmitting the uncertain write. | Operator/caller resolves the uncertain outcome; do not blindly repeat a potentially executed write. |
| `pipeline_denied{gate: G, denial: D}` where `G` is `G8` or `G10`; `D` is `Connection(Unhealthy)`, `Credential(StoreUnavailable)`, `Credential(Transient)`, `Severity(DecisionPlaneFailure)`, or `StoreFailure` | Governance authorization mapped by the facade. [taxonomy.rs:30-35](../../../crates/plexus-core/src/github/facade/taxonomy.rs) [governance.rs:1215-1285](../../../crates/plexus-core/src/governance.rs) | **Maybe**: earlier G8 reads or G10 write steps may have been sent. | Retryable; claim is released when no write outcome is uncertain. Earlier completed effects are retained and skipped. [vendor_band.rs:537-558](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | Relevant service/operator restores connection health, credential store, decision plane, or storage; caller retries. |
| `pipeline_denied{gate: G, denial: D}` where `G` is `G8` or `G10`; `D` is `ConsentUnavailable`, `RecipientArgumentInvalid`, `Connection(NotFound)`, `Connection(Disabled)`, `Connection(Revoked)`, `Connection(Pending)`, `Catalog(NotFound)`, `Catalog(Quarantined)`, `Catalog(Disabled)`, `Catalog(SchemaMismatch)`, `Policy(Blocked)`, `Policy(AskFirst)`, `Policy(ApprovalMissing)`, `Policy(ApprovalExpired)`, `Policy(ApprovalShapeMismatch)`, `Policy(ApprovalAlreadyDecided)`, `Severity(DecisionDenied)`, `Severity(GrantHashMismatch)`, `NeedsDecisionPlane`, `ResourceFilter(MissingRequiredFilter)`, `ResourceFilter(ValueNotAllowed)`, `ResourceFilter(WriteFiltersAbsent)`, `Credential(Missing)`, `Credential(Permanent)`, `Credential(AuthRequired)`, `OwnershipProofMissing`, `ActionRequestCreated`, `ArgumentUndeclared`, or `ArgumentUndeclared, field: X` | Governance authorization mapped by the facade. [taxonomy.rs:30-35,59-64](../../../crates/plexus-core/src/github/facade/taxonomy.rs) [governance.rs:1215-1294](../../../crates/plexus-core/src/governance.rs) | **Maybe**: a read or earlier write may have been sent; authorization stops the current leg. | Terminal refusal; same nonce replays it. | Caller fixes request, approval, target or resource filters as applicable; otherwise the relevant connection, catalog, policy, grant/decision-plane, credential or operator owner repairs authority. |
| `policy_blocked{source: module}`; `policy_blocked{source: agent}` | G6. [gates.rs:647-655](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry after policy changes. | Corresponding module/Fonso policy owner or operator changes the blocking policy. |
| `pre_dispatch_read_incomplete{reason: page_bound}` | G8 pagination. [vendor_band.rs](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Read only**: pagination reached its bound; `transmission: "not_sent"` refers to writes. | Retryable; claim is released for the same nonce. | Caller/operator resolves the oversized or incomplete read path. |
| `pre_dispatch_read_incomplete{reason: invalid_response}` | G8 read validation or G9 response validation. [vendor_band.rs:112-116](../../../crates/plexus-core/src/github/facade/vendor_band.rs) [vendor_band.rs:792-809](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Yes** when caused by a returned GitHub response; the G8 precheck branch can occur before a request. | Retryable; claim is released when no write outcome is uncertain. [taxonomy.rs:19-27](../../../crates/plexus-core/src/github/facade/taxonomy.rs) | Caller retries; operator fixes malformed upstream response behavior if persistent. |
| `pre_dispatch_read_incomplete{reason: lease_expired}` | Every G8 pre-read and the pagination walk, through shared `pagination::check_lease`. [pagination.rs](../../../crates/plexus-core/src/github/pagination.rs) [vendor_band.rs](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Reads only** on an unattempted receipt (`transmission: "not_sent"`); a resumed partial issue edit retains `legs_sent` instead. | Retryable; claim releases when no write is uncertain. | Caller retries after the lease/read delay clears. |
| `pre_dispatch_read_incomplete{reason: transport_unknown}` | A pre-read's unknown transport outcome before any write attempt. [vendor_band.rs](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **No writes** (`transmission: "not_sent"`); only the read's outcome is unknown. | Retryable (`retry_same_nonce: true`); releases the claim so the same nonce runs normally. | Caller retries the same request and nonce after the read failure clears. |
| `pr_edit_not_own`; `issue_edit_not_own` | G8 ownership checks. For an issue the bot didn't open, only `--add-label` and `--remove-label` may be used, on an issue rather than a pull request, and only when Plexus and the vault both know `issue_label`. A retry of that label plan can't switch back to ordinary `issue_edit`. | **Read only** on the first attempt. On a partial retry, `legs_sent` names completed writes. | Terminal refusal; same nonce replays it. | Send a labels-only request on an issue, or ask the person to edit it on GitHub. |
| `label_not_found` | The repository label walk ended on a short page without a requested name. `detail.label` names the missing label and `detail.message` explains how to check the names. | **Read only** on the first attempt (`transmission: not_sent`). A partial retry follows the usual `legs_sent` rules. | Terminal refusal; same nonce replays it. | Check with `gh label list` or ask the person to create the label. |
| `labels_not_readable` | Ten full repository label pages did not establish all the requested names. `detail.message` explains how to check the names. | **Read only** on the first attempt (`transmission: not_sent`). A partial retry follows the usual `legs_sent` rules. | Terminal refusal; same nonce replays it. | Check with `gh label list` or ask the person to change the labels on GitHub. |
| `pr_head_cross_repository` | Request mapper rejects a cross-repository PR head before claim. [request_map.rs:29-32](../../../crates/plexus-core/src/github/facade/request_map.rs) [request_map.rs:49-58](../../../crates/plexus-core/src/github/facade/request_map.rs) | **Never**. | No claim; retry after correcting the head branch. | Caller supplies a branch in the bound repository. |
| `probe_unproven` | G5. [gates.rs:542-547](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry after proof/probe. | Operator completes or restores the handle proof. |
| `repository_unbound` | G2/G3 resolution or later receipt-authority checks. [gates.rs:411-433](../../../crates/plexus-core/src/github/facade/gates.rs) [gates.rs:470-485](../../../crates/plexus-core/src/github/facade/gates.rs) [vendor_band.rs:27-32](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | G2/G3: **never**. Later recheck: **maybe**; prior reads may have been sent. | Before claim: no claim. Later check: terminal refusal. | Operator binds or restores the repository. |
| `request_deadline_exceeded` | Generic request-body handler exits when the request budget has expired; reply says `transmission:"not_sent"`. [lib.rs:2394-2403](../../../crates/plexus-module/src/lib.rs) [lib.rs:4732-4734](../../../crates/plexus-module/src/lib.rs) | **Never**. | No receipt; caller retries the approved call. | Caller retries after the deadline issue clears. |
| `request_field_forbidden{field: X}` | G3 mapper/resolver validation; `X` is request-dependent (including `request_nonce` and `body`). [gates.rs:458-485](../../../crates/plexus-core/src/github/facade/gates.rs) [gates.rs:661-662](../../../crates/plexus-core/src/github/facade/gates.rs) [request_map.rs:151-166](../../../crates/plexus-core/src/github/facade/request_map.rs) | **Never**. | No claim; retry after correcting/removing the field. | Caller fixes the request field. |
| `request_kind_unmapped` | Request mapper cannot map the supplied request into a supported kind. [request_map.rs:151-156](../../../crates/plexus-core/src/github/facade/request_map.rs) [request_map.rs:195-236](../../../crates/plexus-core/src/github/facade/request_map.rs) | **Never**. | No claim; retry with a supported request shape. | Caller changes the request action/shape. |
| `review_thread_not_own` | G8 resolve-thread ownership check; `detail` carries `number`, `author_login` and `message`. [vendor_band.rs](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Yes**: thread and PR reads were checked; no write was sent (`transmission: "not_sent"`). | Terminal refusal (`retry_same_nonce: false`); same nonce replays it. | Reply to the finding as the bot, then resolve the thread as the operator. Only resolve is ownership-checked; unresolve is left to GitHub. |
| `route_not_bound` | Module route-binding gate. [lib.rs:2775-2795](../../../crates/plexus-module/src/lib.rs) | **Never**. | No receipt; retry after binding this channel/epoch. | Caller/route owner binds the route. |
| `run_scope_not_child` | Run-scope validation before a write. [run_scope.rs:43-76](../../../crates/plexus-core/src/github/facade/run_scope.rs) | **Maybe**: earlier reads/writes may have been sent; current write is stopped. [vendor_band.rs:876-892](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | Terminal refusal; same nonce replays it. | Caller supplies a live run scope that is a child of the route scope. |
| `scope_ended`; `delegation_withdrawn` | Per-write route-scope recheck. [scope.rs:22-29](../../../crates/plexus-core/src/scope.rs) [vendor_band.rs:852-875](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Maybe**: earlier reads/writes may have been sent; current write is stopped. `legs_sent` records completed write steps. [vendor_band.rs:302-309](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | Terminal refusal; same nonce replays it. | Scope owner/carrier obtains or restores a live, authorized scope. |
| `scope_not_synced`; `scope_unverifiable` | Per-write scope recheck. [scope.rs:30-38](../../../crates/plexus-core/src/scope.rs) [vendor_band.rs:311-340](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Maybe**: earlier reads/writes may have been sent; current write is stopped. | Claim released; same nonce can resume at the first unsent write, retaining completed effects. | Scope owner syncs or makes the scope verifiable; caller retries. |
| `secret_input_rejected` | Module rejects secret material before facade dispatch. [lib.rs:2963-2968](../../../crates/plexus-module/src/lib.rs) | **Never**. | No receipt; retry after removing secret material. | Caller removes credential material; use the binding-ticket flow for credentials. |
| `stale_authority{dimension: expected_handle}`; `stale_authority{dimension: expected_binding}` | G6 pinned-expectation checks. [gates.rs:571-582](../../../crates/plexus-core/src/github/facade/gates.rs) | **Never** on the fresh attempt. | No claim; retry with refreshed expectations. | Caller refreshes the expected handle/binding. |
| `stale_authority{dimension: handle_disabled}`; `stale_authority{dimension: repository_rebound}`; `stale_authority{dimension: agent_grant_revoked}`; `stale_authority{dimension: module_grant_revoked}`; `stale_authority{dimension: policy_changed}`; `stale_authority{dimension: credential_rotated}`; `stale_authority{dimension: handle_row_changed}` | G9 receipt-baseline comparison. [vendor_band.rs:27-65](../../../crates/plexus-core/src/github/facade/vendor_band.rs) [governance.rs:1120-1132](../../../crates/plexus-core/src/governance.rs) | **Maybe**: ownership reads may have been sent; inspect `legs_sent` for completed writes. | Terminal refusal; same nonce replays it. | Operator/authority owner reconciles the changed handle, binding, grant, policy or credential. |
| `stale_authority{dimension: authorization_snapshot_stale}`; `stale_authority{dimension: grant_hash_mismatch}`; `stale_authority{dimension: reservation_expired}` | Governance `NotSent` mapping. [taxonomy.rs:94-100](../../../crates/plexus-core/src/github/facade/taxonomy.rs) | **Maybe**: current leg was not sent, but earlier reads/writes may have been. | Terminal refusal; same nonce replays it. | Caller/operator refreshes authorization or obtains a fresh reservation. |
| `stack_pr_not_own` | G8 stack ownership check; reply carries structured detail. [vendor_band.rs:354-360](../../../crates/plexus-core/src/github/facade/vendor_band.rs) [vendor_band.rs:724-735](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Yes**: a GitHub read response was checked. | Terminal refusal; same nonce replays it. | Caller targets a PR opened by the bot, or resolves ownership with the author/operator. |
| `store_failure` | Preflight, admission/claim, read, authority, and dispatch paths. [mod.rs:101-130](../../../crates/plexus-core/src/github/facade/mod.rs) [gates.rs:672-688](../../../crates/plexus-core/src/github/facade/gates.rs) [vendor_band.rs:540-558](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Maybe**: phase-dependent; retryable failures release the claim, but an uncertain write prevents release. | Before claim: no claim. After claim: retryable store failures release it, subject to the uncertain-write guard. | Storage operator fixes persistent failure; caller retries when safe. |
| `transport_not_sent` | Fallback mapping for governance/transport `NotSent` outcomes. [taxonomy.rs:94-110](../../../crates/plexus-core/src/github/facade/taxonomy.rs) | **Maybe**: current write step was not sent; prior reads/writes may have been. | Depends on the underlying dispatch retryability; retry only when the refusal releases the claim. | Caller/operator addresses the underlying transport or governance failure. |
| `vendor_rejected{status: N}`; `vendor_rejected{status: 422, errors: E}` | Vendor response mapping; GraphQL read errors can also produce the 422 form. Requests on workflow runs also give `errors` with status 403 and 409. Their one entry has `code: custom`, `resource: WorkflowRun` or `Workflow`, and a `reason`: `run_already_completed`, `run_not_queued_yet`, `run_already_running`, `run_too_old_to_rerun`, `workflow_dispatch_trigger_missing`, `unexpected_inputs`, `required_input_missing` or `ref_not_found`. [taxonomy.rs:74-86](../../../crates/plexus-core/src/github/facade/taxonomy.rs) [vendor_band.rs:362-373](../../../crates/plexus-core/src/github/facade/vendor_band.rs) | **Yes**: a vendor response was received. | HTTP 429/503 may release the claim for safe retry; otherwise terminal. [taxonomy.rs:37-56](../../../crates/plexus-core/src/github/facade/taxonomy.rs) | Caller fixes the rejected request, or operator resolves vendor/API configuration; retry 429/503 after backoff. |
| `write_state_not_observed` | G10: a governed read did not see the requested state after an uncertain write. | **Yes** for the read; the write may still land. `legs_sent` lists only earlier completed write steps. | `retry_same_nonce: true`; the claim is released and a retry skips earlier completed steps. | Caller may retry the same request and nonce. |

The parameterized `pipeline_denied` grammar is emitted by `pipeline_denial`; the facade special-cases grant refusals into bare `module_grant_absent`/`agent_grant_absent` codes. The listed denial variants are only the variants this GitHub path can return, not every variant governance can produce. [taxonomy.rs:30-35,59-64](../../../crates/plexus-core/src/github/facade/taxonomy.rs) [vendor_band.rs:100-127,897-914](../../../crates/plexus-core/src/github/facade/vendor_band.rs) [governance.rs:1215-1294](../../../crates/plexus-core/src/governance.rs)

**Codes the `bot_request` path does not return:** `invalid_operation` is emitted only when the GitHub `op` is unsupported; the module explicitly accepts `bot_request`, so it is not returned for that op. `agent_identity_conflict` belongs to `grants.would_ask`, not the GitHub handler. [lib.rs:2801-2809](../../../crates/plexus-module/src/lib.rs) [grants_would_ask.rs:102-115](../../../crates/plexus-module/src/grants_would_ask.rs)

**Transmission not determinable from the code string alone:** `nonce_in_flight` (another owner may still be working); G8/G9/G10 `pipeline_denied{...}`, the later-phase `store_failure`/`repository_unbound`/`module_grant_absent` and `stale_authority{...}` forms, `scope_*`, and `transport_not_sent` (earlier reads or writes are path-dependent); and G8 `outcome_unknown` on a resumed partial request. Check `transmission` and `legs_sent`: the latter reports completed write steps, not pre-dispatch reads. `outcome_unknown` on a write is a status rather than a refusal code. [vendor_band.rs](../../../crates/plexus-core/src/github/facade/vendor_band.rs) [taxonomy.rs](../../../crates/plexus-core/src/github/facade/taxonomy.rs)
