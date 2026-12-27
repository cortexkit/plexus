//! The facade's supported GitHub requests and the calls each request can make.

/// Whose number `target.number` is. GitHub calls it differently on each route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Number {
    Issue,
    PullRequest,
}

/// How the request looks on the wire, and so which fields it may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestShape {
    Speech,
    Close,
    Reopen,
    Reaction,
    IssueEdit,
    PrReview,
    PrCreate,
    PrReady,
    Nested(Nested),
    Run(RunShape),
}

/// Requests that keep everything in `target` and `body`, with a closed list of
/// fields in each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nested {
    PrEdit,
    PrEnqueue,
    PrDequeue,
    ReviewReply,
    ReviewThread,
    CommentDelete,
    StackCreate,
    StackAdd,
    StackUnstack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunShape {
    Cancel,
    Rerun,
    JobRerun,
    Dispatch,
}

/// Whose the thing must be before the bot may change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Also for a workflow run: it belongs to the repository, not to the bot
    /// that started it. A repeat reads the run first for another reason,
    /// because the run's code may come from a fork. Cancelling runs nothing,
    /// and a start takes its code from the repository itself.
    Anybody,
    OwnComment,
    OwnLastComment,
    Stranger,
    OwnIssue,
    IssueInRepository,
    OwnPullRequest,
    OwnPullRequests,
    OwnStackPullRequests,
    OwnThreadPullRequest,
    ThreadInRepository,
}

/// How the write goes to GitHub, and what its reply must look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Rest,
    IssueLabels,
    MergeQueue {
        mutation: &'static str,
        queued: bool,
    },
    PullRequestState {
        mutation: &'static str,
        draft: bool,
    },
    ReviewThread {
        mutation: &'static str,
        resolved: bool,
    },
    Run,
}

/// What the caller learns after the write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    UrlAndId,
    Reaction,
    IssueState,
    IssueEdit,
    PullRequestCreated,
    PullRequestEdited,
    MergeQueue,
    ReviewThread,
    Stack,
    Unstack,
    PullRequestState,
    RunAccepted,
    WorkflowDispatched,
    CommentDeleted,
}

/// What one read can show about a write whose reply was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookUp {
    IssueState,
    Edit(Number),
    LabelsAdded,
    LabelRemoved,
    AssigneesAdded,
    AssigneesRemoved,
    Draft(bool),
    CommentDeleted(Number),
}

/// How a write gets its arguments from the request's.
#[derive(Clone, Copy)]
pub(super) enum LegArgs {
    Mapped,
    StateComment,
    IssueState,
    IssueEdit,
    AddLabels,
    RemoveLabels,
    RemoveLabelsTogether,
    AddAssignees,
    RemoveAssignees,
}

/// One write that an action can send.
pub struct Leg {
    /// The catalog's name of the write.
    pub action: &'static str,
    /// The request may not need it, or GitHub may already be in that state.
    pub may_be_left_out: bool,
    pub looked_up: Option<LookUp>,
    pub(super) args: LegArgs,
}

pub struct Description {
    /// The request name on the wire and in the vault's permissions vocabulary.
    pub name: &'static str,
    /// The catalog action the caller needs to request this action at all.
    pub write: &'static str,
    /// Every possible write leg, in dispatch order.
    pub writes: &'static [Leg],
    /// Reads required before writing, in dispatch order.
    pub reads: &'static [&'static str],
    /// Fields mapping may carry on to the reads and writes. Individual calls
    /// lower and filter these fields to the catalog action's own arguments.
    pub arguments: &'static [&'static str],
    /// None if the request names no issue and no pull request by number.
    pub number: Option<Number>,
    pub shape: RequestShape,
    pub owner: Owner,
    pub sent: Sent,
    pub answer: Answer,
    /// What the person calls it, for sentences.
    pub command: &'static str,
}

const fn leg(
    action: &'static str,
    may_be_left_out: bool,
    looked_up: Option<LookUp>,
    args: LegArgs,
) -> Leg {
    Leg {
        action,
        may_be_left_out,
        looked_up,
        args,
    }
}

const COMMENT: Leg = leg("add_issue_comment", false, None, LegArgs::Mapped);
// Post the comment first so the issue explains its change of state. The agent
// still needs its own grant for that comment.
const STATE_COMMENT: Leg = Leg {
    args: LegArgs::StateComment,
    may_be_left_out: true,
    ..COMMENT
};
const COMMENT_EDIT: Leg = leg("update_issue_comment", false, None, LegArgs::Mapped);
const COMMENT_DELETE: Leg = leg(
    "delete_issue_comment",
    false,
    Some(LookUp::CommentDeleted(Number::Issue)),
    LegArgs::Mapped,
);
const REVIEW_COMMENT_DELETE: Leg = leg(
    "delete_review_comment",
    false,
    Some(LookUp::CommentDeleted(Number::PullRequest)),
    LegArgs::Mapped,
);

pub(super) const ISSUE_COMMENT_READ: &str = "github.issue_comment.get";
pub(super) const REVIEW_COMMENT_READ: &str = "github.review_comment.get";
pub(super) const COLLABORATOR_PERMISSION: &str = "github.collaborator_permission.get";
pub(super) const LABEL_LIST: &str = "github.label.list";

pub(crate) fn label_facade_leg(action: &str) -> bool {
    action == LABEL_LIST
        || BotAction::IssueLabel
            .description()
            .writes
            .iter()
            .any(|leg| leg.action == action)
}

/// These reads have no standalone vault permission or repo.get route.
pub(super) fn facade_read_only(kind: &str) -> bool {
    matches!(
        kind,
        REVIEW_COMMENT_READ | COLLABORATOR_PERMISSION | LABEL_LIST
    )
}
const ISSUE_EDIT: Leg = leg(
    "edit_issue",
    true,
    Some(LookUp::Edit(Number::Issue)),
    LegArgs::IssueEdit,
);
const LABEL_ADD: Leg = leg(
    "add_issue_labels",
    true,
    Some(LookUp::LabelsAdded),
    LegArgs::AddLabels,
);
const LABEL_REMOVE: Leg = leg(
    "remove_issue_label",
    true,
    Some(LookUp::LabelRemoved),
    LegArgs::RemoveLabels,
);
const ASSIGNEE_ADD: Leg = leg(
    "add_issue_assignees",
    true,
    Some(LookUp::AssigneesAdded),
    LegArgs::AddAssignees,
);
const ASSIGNEE_REMOVE: Leg = leg(
    "remove_issue_assignees",
    true,
    Some(LookUp::AssigneesRemoved),
    LegArgs::RemoveAssignees,
);
const CLOSE: Leg = leg(
    "close_issue",
    false,
    Some(LookUp::IssueState),
    LegArgs::IssueState,
);
const REOPEN: Leg = leg(
    "reopen_issue",
    false,
    Some(LookUp::IssueState),
    LegArgs::IssueState,
);
const PR_READY: Leg = leg(
    "mark_pull_request_ready",
    true,
    Some(LookUp::Draft(false)),
    LegArgs::Mapped,
);
const PR_DRAFT: Leg = leg(
    "convert_pull_request_to_draft",
    true,
    Some(LookUp::Draft(true)),
    LegArgs::Mapped,
);
const PR_EDIT: Leg = leg(
    "edit_pull_request",
    false,
    Some(LookUp::Edit(Number::PullRequest)),
    LegArgs::Mapped,
);

macro_rules! describe_actions {
    ($($variant:ident => $description:expr),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum BotAction { $($variant),+ }

        impl BotAction {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn named(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|action| action.description().name == name)
            }

            pub const fn description(self) -> &'static Description {
                match self {
                    $(Self::$variant => {
                        const DESCRIPTION: Description = $description;
                        &DESCRIPTION
                    }),+
                }
            }
        }
    };
}

describe_actions! {
    Comment => Description {
        name: "comment",
        write: COMMENT.action,
        writes: &[COMMENT],
        reads: &[],
        arguments: &["issue_number", "body"],
        number: Some(Number::Issue),
        shape: RequestShape::Speech,
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::UrlAndId,
        command: "issue comment",
    },
    CommentEditLast => Description {
        name: "comment_edit_last",
        write: COMMENT_EDIT.action,
        writes: &[COMMENT_EDIT],
        reads: &["github.issue_comments.list", "github.issue_comment.get"],
        arguments: &["issue_number", "comment_id", "body"],
        number: Some(Number::Issue),
        shape: RequestShape::Speech,
        owner: Owner::OwnLastComment,
        sent: Sent::Rest,
        answer: Answer::UrlAndId,
        command: "issue comment --edit-last",
    },
    CommentEdit => Description {
        name: "comment_edit",
        write: COMMENT_EDIT.action,
        writes: &[COMMENT_EDIT],
        reads: &["github.issue_comment.get"],
        arguments: &["issue_number", "comment_id", "body"],
        number: Some(Number::Issue),
        shape: RequestShape::Speech,
        owner: Owner::OwnComment,
        sent: Sent::Rest,
        answer: Answer::UrlAndId,
        command: "edit comment",
    },
    CommentDelete => Description {
        name: "comment_delete",
        write: COMMENT_DELETE.action,
        writes: &[COMMENT_DELETE],
        reads: &[ISSUE_COMMENT_READ, COLLABORATOR_PERMISSION],
        arguments: &["comment_id"],
        number: None,
        shape: RequestShape::Nested(Nested::CommentDelete),
        owner: Owner::Stranger,
        sent: Sent::Rest,
        answer: Answer::CommentDeleted,
        command: "delete comment",
    },
    ReviewCommentDelete => Description {
        name: "review_comment_delete",
        write: REVIEW_COMMENT_DELETE.action,
        writes: &[REVIEW_COMMENT_DELETE],
        reads: &[REVIEW_COMMENT_READ, COLLABORATOR_PERMISSION],
        arguments: &["comment_id"],
        number: None,
        shape: RequestShape::Nested(Nested::CommentDelete),
        owner: Owner::Stranger,
        sent: Sent::Rest,
        answer: Answer::CommentDeleted,
        command: "delete review comment",
    },
    PrReview => Description {
        name: "pr_review",
        write: "add_pr_review",
        writes: &[leg("add_pr_review", false, None, LegArgs::Mapped)],
        reads: &[],
        arguments: &["pull_number", "body", "event"],
        number: Some(Number::PullRequest),
        shape: RequestShape::PrReview,
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::UrlAndId,
        command: "pr review",
    },
    Reaction => Description {
        name: "reaction",
        write: "add_reaction",
        writes: &[leg("add_reaction", false, None, LegArgs::Mapped)],
        reads: &[],
        arguments: &["issue_number", "content"],
        number: Some(Number::Issue),
        shape: RequestShape::Reaction,
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::Reaction,
        command: "issue reaction",
    },
    IssueCreate => Description {
        name: "issue_create",
        write: "create_issue",
        writes: &[leg("create_issue", false, None, LegArgs::Mapped)],
        reads: &[],
        arguments: &["title", "body", "labels"],
        number: None,
        shape: RequestShape::Speech,
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::UrlAndId,
        command: "issue create",
    },
    IssueEdit => Description {
        name: "issue_edit",
        write: ISSUE_EDIT.action,
        writes: &[ISSUE_EDIT, LABEL_ADD, LABEL_REMOVE, ASSIGNEE_ADD, ASSIGNEE_REMOVE],
        reads: &["github.issue.get"],
        arguments: &["issue_number", "title", "body", "labels", "assignees", "add_labels", "remove_labels", "add_assignees", "remove_assignees"],
        number: Some(Number::Issue),
        shape: RequestShape::IssueEdit,
        owner: Owner::OwnIssue,
        sent: Sent::Rest,
        answer: Answer::IssueEdit,
        command: "issue edit",
    },
    IssueLabel => Description {
        name: "issue_label",
        write: "add_labels_to_issue",
        writes: &[
            leg("add_labels_to_issue", true, Some(LookUp::LabelsAdded), LegArgs::AddLabels),
            leg("remove_labels_from_issue", true, Some(LookUp::LabelRemoved), LegArgs::RemoveLabelsTogether),
        ],
        reads: &["github.issue.get", LABEL_LIST],
        arguments: &["issue_number", "add_labels", "remove_labels"],
        number: Some(Number::Issue),
        shape: RequestShape::IssueEdit,
        owner: Owner::IssueInRepository,
        sent: Sent::IssueLabels,
        answer: Answer::IssueEdit,
        command: "issue edit",
    },
    PrCreate => Description {
        name: "pr_create",
        write: "create_pull_request",
        writes: &[leg("create_pull_request", false, None, LegArgs::Mapped)],
        reads: &[],
        // The repository comes from the binding, not GitHub's head_repo option.
        // The shim cannot set maintainer_can_modify or file from an issue either.
        arguments: &["title", "body", "base", "head", "draft"],
        number: None,
        shape: RequestShape::PrCreate,
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::PullRequestCreated,
        command: "pr create",
    },
    Close => Description {
        name: "close",
        write: CLOSE.action,
        writes: &[STATE_COMMENT, CLOSE],
        reads: &[],
        arguments: &["issue_number", "state", "state_reason", "comment"],
        number: Some(Number::Issue),
        shape: RequestShape::Close,
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::IssueState,
        command: "issue close",
    },
    Reopen => Description {
        name: "reopen",
        write: REOPEN.action,
        writes: &[STATE_COMMENT, REOPEN],
        reads: &[],
        arguments: &["issue_number", "state", "comment"],
        number: Some(Number::Issue),
        shape: RequestShape::Reopen,
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::IssueState,
        command: "issue reopen",
    },
    PrReady => Description {
        name: "pr_ready",
        write: PR_READY.action,
        writes: &[PR_READY],
        reads: &["github.pull_request.get"],
        arguments: &["pull_number"],
        number: Some(Number::PullRequest),
        shape: RequestShape::PrReady,
        owner: Owner::OwnPullRequest,
        sent: Sent::PullRequestState { mutation: "markPullRequestReadyForReview", draft: false },
        answer: Answer::PullRequestState,
        command: "pr ready",
    },
    PrDraft => Description {
        name: "pr_draft",
        write: PR_DRAFT.action,
        writes: &[PR_DRAFT],
        reads: &["github.pull_request.get"],
        arguments: &["pull_number"],
        number: Some(Number::PullRequest),
        shape: RequestShape::PrReady,
        owner: Owner::OwnPullRequest,
        sent: Sent::PullRequestState { mutation: "convertPullRequestToDraft", draft: true },
        answer: Answer::PullRequestState,
        command: "pr ready --undo",
    },
    PrEnqueue => Description {
        name: "pr_enqueue",
        write: "enqueue_pull_request",
        writes: &[leg("enqueue_pull_request", true, None, LegArgs::Mapped)],
        reads: &["github.pull_request.queue_state.get"],
        arguments: &["pull_number", "expected_head_sha"],
        number: Some(Number::PullRequest),
        shape: RequestShape::Nested(Nested::PrEnqueue),
        owner: Owner::OwnPullRequest,
        sent: Sent::MergeQueue { mutation: "enqueuePullRequest", queued: true },
        answer: Answer::MergeQueue,
        command: "pr enqueue",
    },
    PrDequeue => Description {
        name: "pr_dequeue",
        write: "dequeue_pull_request",
        writes: &[leg("dequeue_pull_request", true, None, LegArgs::Mapped)],
        reads: &["github.pull_request.queue_state.get"],
        arguments: &["pull_number"],
        number: Some(Number::PullRequest),
        shape: RequestShape::Nested(Nested::PrDequeue),
        owner: Owner::OwnPullRequest,
        sent: Sent::MergeQueue { mutation: "dequeuePullRequest", queued: false },
        answer: Answer::MergeQueue,
        command: "pr dequeue",
    },
    PrEdit => Description {
        name: "pr_edit",
        write: PR_EDIT.action,
        writes: &[PR_EDIT],
        reads: &["github.pull_request.get"],
        arguments: &["pull_number", "title", "body", "base"],
        number: Some(Number::PullRequest),
        shape: RequestShape::Nested(Nested::PrEdit),
        owner: Owner::OwnPullRequest,
        sent: Sent::Rest,
        answer: Answer::PullRequestEdited,
        command: "pr edit",
    },
    ReviewReply => Description {
        name: "review_reply",
        write: "reply_to_review_comment",
        writes: &[leg("reply_to_review_comment", false, None, LegArgs::Mapped)],
        reads: &[],
        arguments: &["pull_number", "comment_id", "body"],
        number: Some(Number::PullRequest),
        shape: RequestShape::Nested(Nested::ReviewReply),
        owner: Owner::Anybody,
        sent: Sent::Rest,
        answer: Answer::UrlAndId,
        command: "reply to review comment",
    },
    ResolveThread => Description {
        name: "resolve_thread",
        write: "resolve_review_thread",
        writes: &[leg("resolve_review_thread", false, None, LegArgs::Mapped)],
        reads: &["github.review_thread.get", "github.pull_request.get"],
        arguments: &["thread_id"],
        number: None,
        shape: RequestShape::Nested(Nested::ReviewThread),
        owner: Owner::OwnThreadPullRequest,
        sent: Sent::ReviewThread { mutation: "resolveReviewThread", resolved: true },
        answer: Answer::ReviewThread,
        command: "resolveReviewThread",
    },
    UnresolveThread => Description {
        name: "unresolve_thread",
        write: "unresolve_review_thread",
        writes: &[leg("unresolve_review_thread", false, None, LegArgs::Mapped)],
        reads: &["github.review_thread.get"],
        arguments: &["thread_id"],
        number: None,
        shape: RequestShape::Nested(Nested::ReviewThread),
        owner: Owner::ThreadInRepository,
        sent: Sent::ReviewThread { mutation: "unresolveReviewThread", resolved: false },
        answer: Answer::ReviewThread,
        command: "unresolveReviewThread",
    },
    StackCreate => Description {
        name: "stack_create",
        write: "create_pull_request_stack",
        writes: &[leg("create_pull_request_stack", false, None, LegArgs::Mapped)],
        reads: &["github.pull_request.get"],
        arguments: &["pull_requests"],
        number: None,
        shape: RequestShape::Nested(Nested::StackCreate),
        owner: Owner::OwnPullRequests,
        sent: Sent::Rest,
        answer: Answer::Stack,
        command: "create pull request stack",
    },
    StackAdd => Description {
        name: "stack_add",
        write: "add_to_pull_request_stack",
        writes: &[leg("add_to_pull_request_stack", false, None, LegArgs::Mapped)],
        reads: &["github.pull_request.get"],
        arguments: &["stack_number", "pull_requests"],
        number: None,
        shape: RequestShape::Nested(Nested::StackAdd),
        owner: Owner::OwnPullRequests,
        sent: Sent::Rest,
        answer: Answer::Stack,
        command: "add to pull request stack",
    },
    StackUnstack => Description {
        name: "stack_unstack",
        write: "unstack_pull_requests",
        writes: &[leg("unstack_pull_requests", false, None, LegArgs::Mapped)],
        reads: &["github.stack.get"],
        arguments: &["stack_number"],
        number: None,
        shape: RequestShape::Nested(Nested::StackUnstack),
        owner: Owner::OwnStackPullRequests,
        sent: Sent::Rest,
        answer: Answer::Unstack,
        command: "unstack pull requests",
    },
    RunCancel => Description {
        name: "github.actions.run.cancel",
        write: "cancel_workflow_run",
        writes: &[leg("cancel_workflow_run", false, None, LegArgs::Mapped)],
        reads: &[],
        arguments: &["run_id"],
        number: None,
        shape: RequestShape::Run(RunShape::Cancel),
        owner: Owner::Anybody,
        sent: Sent::Run,
        answer: Answer::RunAccepted,
        command: "run cancel",
    },
    RunForceCancel => Description {
        name: "github.actions.run.force_cancel",
        write: "force_cancel_workflow_run",
        writes: &[leg("force_cancel_workflow_run", false, None, LegArgs::Mapped)],
        reads: &[],
        arguments: &["run_id"],
        number: None,
        shape: RequestShape::Run(RunShape::Cancel),
        owner: Owner::Anybody,
        sent: Sent::Run,
        answer: Answer::RunAccepted,
        command: "run cancel --force",
    },
    RunRerun => Description {
        name: "github.actions.run.rerun",
        write: "rerun_workflow_run",
        writes: &[leg("rerun_workflow_run", false, None, LegArgs::Mapped)],
        reads: &["github.actions.run.get"],
        arguments: &["run_id", "enable_debug_logging"],
        number: None,
        shape: RequestShape::Run(RunShape::Rerun),
        owner: Owner::Anybody,
        sent: Sent::Run,
        answer: Answer::RunAccepted,
        command: "run rerun",
    },
    RunRerunFailed => Description {
        name: "github.actions.run.rerun_failed",
        write: "rerun_failed_workflow_jobs",
        writes: &[leg("rerun_failed_workflow_jobs", false, None, LegArgs::Mapped)],
        reads: &["github.actions.run.get"],
        arguments: &["run_id", "enable_debug_logging"],
        number: None,
        shape: RequestShape::Run(RunShape::Rerun),
        owner: Owner::Anybody,
        sent: Sent::Run,
        answer: Answer::RunAccepted,
        command: "run rerun --failed",
    },
    JobRerun => Description {
        name: "github.actions.job.rerun",
        write: "rerun_workflow_job",
        writes: &[leg("rerun_workflow_job", false, None, LegArgs::Mapped)],
        // Only the job says which run it belongs to.
        reads: &["github.actions.job.get", "github.actions.run.get"],
        arguments: &["job_id", "enable_debug_logging"],
        number: None,
        shape: RequestShape::Run(RunShape::JobRerun),
        owner: Owner::Anybody,
        sent: Sent::Run,
        answer: Answer::RunAccepted,
        command: "run rerun --job",
    },
    WorkflowDispatch => Description {
        name: "github.actions.workflow.dispatch",
        write: "dispatch_workflow",
        writes: &[leg("dispatch_workflow", false, None, LegArgs::Mapped)],
        reads: &[],
        arguments: &["workflow_id", "ref", "inputs"],
        number: None,
        shape: RequestShape::Run(RunShape::Dispatch),
        owner: Owner::Anybody,
        sent: Sent::Run,
        answer: Answer::WorkflowDispatched,
        command: "workflow run",
    },
}
