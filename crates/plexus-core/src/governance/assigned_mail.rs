use super::GovernanceEngine;
use crate::{credentials::CredentialSource, transport::Transport};

pub enum MailAction {
    SearchThreads,
    GetThread,
    GetMessage,
}

pub struct AssignedMailCall<'a> {
    pub assignment_id: &'a str,
    pub account_id: &'a str,
    pub action: MailAction,
    pub arguments: serde_json::Value,
}

pub struct AssignedMailReply {
    pub body: serde_json::Value,
    pub http_date: Option<String>,
}

pub enum AssignedMailRefusal {
    Quota,
    Temporary,
    PermissionMissing,
    SignInNeeded,
    AccountGone,
    NotFound,
    Unreadable,
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    pub fn call_assigned_mail(
        &self,
        _call: AssignedMailCall<'_>,
    ) -> Result<AssignedMailReply, AssignedMailRefusal> {
        Err(AssignedMailRefusal::Temporary)
    }
}
