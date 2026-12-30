use std::sync::{Arc, Condvar, Mutex};

use plexus_core::governance::assigned_mail::{AssignedMailCall, AssignedMailRefusal, MailAction};
use plexus_mail::look::{self, CallError, Gmail, MessageFormat, Reply, SearchRequest};
use serde_json::Value;

use crate::composition::FacadeEngine;

pub(super) type Factory = Arc<dyn Fn(&str) -> Box<dyn Gmail> + Send + Sync>;

pub(super) fn governed(engine: FacadeEngine) -> Factory {
    Arc::new(move |assignment_id| {
        Box::new(Governed {
            engine: engine.clone(),
            assignment_id: assignment_id.into(),
        })
    })
}

struct Governed {
    engine: FacadeEngine,
    assignment_id: String,
}

impl Governed {
    fn call(
        &self,
        account_id: &str,
        action: MailAction,
        arguments: Value,
    ) -> Result<Reply, CallError> {
        let reply = self
            .engine
            .call_assigned_mail(AssignedMailCall {
                assignment_id: &self.assignment_id,
                account_id,
                action,
                arguments,
            })
            .map_err(|refusal| match refusal {
                AssignedMailRefusal::Quota => CallError::Quota,
                AssignedMailRefusal::Temporary => CallError::Temporary,
                AssignedMailRefusal::PermissionMissing => CallError::PermissionMissing,
                AssignedMailRefusal::SignInNeeded => CallError::SignInNeeded,
                AssignedMailRefusal::AccountGone => CallError::AccountGone,
                AssignedMailRefusal::NotFound => CallError::NotFound,
                AssignedMailRefusal::Unreadable => CallError::Unreadable,
            })?;
        Ok(Reply::new(reply.body, reply.http_date))
    }
}

impl Gmail for Governed {
    fn search_threads(
        &mut self,
        account: &str,
        request: SearchRequest<'_>,
    ) -> Result<Reply, CallError> {
        self.call(account, MailAction::SearchThreads, request.arguments())
    }

    fn get_thread(&mut self, account: &str, thread: &str) -> Result<Reply, CallError> {
        self.call(
            account,
            MailAction::GetThread,
            look::thread_arguments(thread),
        )
    }

    fn get_message(
        &mut self,
        account: &str,
        message: &str,
        format: MessageFormat,
    ) -> Result<Reply, CallError> {
        self.call(account, MailAction::GetMessage, format.arguments(message))
    }
}

#[derive(Default)]
pub(super) struct Lane {
    state: Mutex<LaneState>,
    wake: Condvar,
}

#[derive(Default)]
struct LaneState {
    active: bool,
    foreground_waiting: usize,
}

struct Turn<'a>(&'a Lane);

impl Lane {
    fn enter(&self, foreground: bool) -> Result<Turn<'_>, CallError> {
        let mut state = self.state.lock().map_err(|_| CallError::Temporary)?;
        if foreground {
            state.foreground_waiting += 1;
            #[cfg(test)]
            self.wake.notify_all();
        }
        state = self
            .wake
            .wait_while(state, |state| {
                state.active || !foreground && state.foreground_waiting != 0
            })
            .map_err(|_| CallError::Temporary)?;
        if foreground {
            state.foreground_waiting -= 1;
        }
        state.active = true;
        Ok(Turn(self))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.active = false;
            self.0.wake.notify_all();
        }
    }
}

pub(super) struct Client<'a> {
    pub gmail: Box<dyn Gmail>,
    pub lane: &'a Lane,
    pub foreground: bool,
    pub contacted: bool,
    pub allowed: Option<&'a dyn Fn() -> bool>,
}

impl Gmail for Client<'_> {
    fn search_threads(
        &mut self,
        account: &str,
        request: SearchRequest<'_>,
    ) -> Result<Reply, CallError> {
        let _turn = self.lane.enter(self.foreground)?;
        if self.allowed.is_some_and(|allowed| !allowed()) {
            return Err(CallError::Temporary);
        }
        self.contacted = true;
        self.gmail.search_threads(account, request)
    }

    fn get_thread(&mut self, account: &str, thread: &str) -> Result<Reply, CallError> {
        let _turn = self.lane.enter(self.foreground)?;
        if self.allowed.is_some_and(|allowed| !allowed()) {
            return Err(CallError::Temporary);
        }
        self.contacted = true;
        self.gmail.get_thread(account, thread)
    }

    fn get_message(
        &mut self,
        account: &str,
        message: &str,
        format: MessageFormat,
    ) -> Result<Reply, CallError> {
        let _turn = self.lane.enter(self.foreground)?;
        if self.allowed.is_some_and(|allowed| !allowed()) {
            return Err(CallError::Temporary);
        }
        self.contacted = true;
        self.gmail.get_message(account, message, format)
    }
}

#[cfg(test)]
mod tests;
