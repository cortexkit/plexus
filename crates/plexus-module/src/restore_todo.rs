//! Ticks off what a restore left for the person to do, once it's done.
//!
//! After a restore onto another computer, the person's own local programs are
//! connected, but their commands aren't in this computer's settings (see
//! `restore.rs`). The service keeps the list of what is left to do. When every
//! program is in the settings again, plexus marks its row there.

use std::sync::Arc;
use std::time::Duration;

use subc_control::restore::{RestoreOwnTodoRequest, RestoreStatusReply, RestoreStatusRequest};
use tokio::sync::mpsc;

use crate::daemon_calls::{CallError, DaemonCalls};
use crate::ModuleState;

/// The code of the row, as `Why::AddLocalServers` sends it.
const ADD_LOCAL_SERVERS: &str = "add_local_servers";
const LOOK_EVERY: Duration = Duration::from_secs(60);
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Look once after the start. Only a restore that still runs, or an open row of
/// ours, needs another look: the next restore starts plexus again.
pub(crate) fn spawn(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(calls) = &state.runtime.restores else {
            return;
        };
        while crate::blocking_section(|| look_again(calls, || programs_in_settings(&state))) {
            tokio::select! {
                _ = stop.recv() => return,
                () = tokio::time::sleep(LOOK_EVERY) => {}
            }
        }
    })
}

/// Mark our row if what it asks for is done. Returns whether something can
/// still change.
fn look_again(calls: &DaemonCalls, done: impl FnOnce() -> bool) -> bool {
    let status = match calls.call(&RestoreStatusRequest::default(), CALL_TIMEOUT) {
        Ok(reply) => match serde_json::from_slice::<RestoreStatusReply>(&reply) {
            Ok(reply) => reply.status,
            Err(_) => return false,
        },
        Err(CallError::Refused(_)) => return false,
        Err(CallError::Unanswered(_)) => return true,
    };
    let open = status.todo.filter(|todo| {
        todo.rows.iter().any(|row| {
            row.module == crate::DEFAULT_MODULE_ID && row.code == ADD_LOCAL_SERVERS && !row.done
        })
    });
    let Some(todo) = open else {
        return status.run.is_some();
    };
    if !done() {
        return true;
    }
    let request = RestoreOwnTodoRequest::new(todo.run, ADD_LOCAL_SERVERS.into(), true);
    match calls.call(&request, CALL_TIMEOUT) {
        Ok(_) => tracing::info!(
            target: "wire",
            "ticked off that the local programs are in the settings"
        ),
        // The person has put the list away meanwhile.
        Err(CallError::Refused(_)) => {}
        Err(CallError::Unanswered(_)) => return true,
    }
    false
}

/// Whether the MCP adapter's settings have every local program that is
/// connected here. A switched-off one is there, too. Nobody knows while the
/// adapter doesn't answer.
pub(crate) fn programs_in_settings(state: &ModuleState) -> bool {
    let Ok(needed) = state.store().local_servers_in_use() else {
        return false;
    };
    needed.is_empty()
        || state.runtime.local_mcp.server_list().is_ok_and(|listed| {
            needed
                .iter()
                .all(|name| listed.iter().any(|server| server.server == *name))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope_reader::PendingControlReplies;
    use serde_json::{json, Value};
    use subc_protocol::{ErrorBody, Frame, FrameType};

    /// Ask with `answers` for each request in turn. Returns what was sent and
    /// whether to look again.
    fn look(answers: Vec<Result<Value, &str>>, done: bool) -> (Vec<Value>, bool) {
        let (writer, mut outbound) = mpsc::channel::<Frame>(4);
        let pending = Arc::new(PendingControlReplies::default());
        let calls = DaemonCalls::new(
            writer,
            subc_protocol::PROTOCOL_VERSION,
            Arc::clone(&pending),
        );
        let answers: Vec<_> = answers
            .into_iter()
            .map(|answer| match answer {
                Ok(body) => (FrameType::Response, body.to_string().into_bytes()),
                Err(code) => (
                    FrameType::Error,
                    serde_json::to_vec(&ErrorBody::new(code, "No.")).unwrap(),
                ),
            })
            .collect();
        let service = std::thread::spawn(move || {
            let mut sent = Vec::new();
            for (kind, body) in answers {
                let request = outbound.blocking_recv().unwrap();
                sent.push(serde_json::from_slice(&request.body).unwrap());
                let flags = crate::wire::control_flags();
                let reply = Frame::build_with_version(
                    subc_protocol::PROTOCOL_VERSION,
                    kind,
                    flags,
                    0,
                    0,
                    request.header.corr,
                    body,
                );
                assert!(pending.complete(reply.unwrap()));
            }
            sent
        });
        let again = look_again(&calls, || done);
        drop(calls);
        (service.join().unwrap(), again)
    }

    fn status(module: &str, code: &str, done: bool) -> Value {
        json!({"op":"restore.status", "recent":[], "todo":{"run":"rr_1", "rows":[
            {"id":"todo_1", "module":"example", "code":"switch_on", "group":"settings", "values":{}, "done":false},
            {"id":"todo_2", "module":module, "code":code, "group":"settings",
             "values":{"servers":{"names":["notes"], "total":1}}, "done":done},
        ]}})
    }

    #[test]
    fn the_row_is_the_one_that_a_restore_leaves() {
        let servers = plexus_core::causes::Names::from_names(["notes"]);
        let cause = plexus_core::causes::Why::AddLocalServers { servers }.cause();
        assert_eq!(cause.unwrap().code, ADD_LOCAL_SERVERS);
    }

    #[test]
    fn an_open_row_is_marked_once_the_programs_are_in_the_settings() {
        let asked = json!({"op":"restore.status"});
        let open = status("plexus", "add_local_servers", false);
        let marked =
            json!({"op":"restore.todo", "run":"rr_1", "code":"add_local_servers", "done":true});
        for (answers, done, sent, again) in [
            (vec![Ok(open.clone())], false, vec![asked.clone()], true),
            (
                vec![Ok(open.clone()), Ok(json!({"op":"restore.todo"}))],
                true,
                vec![asked.clone(), marked.clone()],
                false,
            ),
            // The person put the list away in between.
            (
                vec![Ok(open), Err("run_unknown")],
                true,
                vec![asked.clone(), marked],
                false,
            ),
            // Nothing of ours is open.
            (
                vec![Ok(status("plexus", "add_local_servers", true))],
                true,
                vec![asked.clone()],
                false,
            ),
            (
                vec![Ok(status("other", "add_local_servers", false))],
                true,
                vec![asked.clone()],
                false,
            ),
            (vec![Err("unknown_control_op")], true, vec![asked], false),
        ] {
            assert_eq!(look(answers, done), (sent, again));
        }
    }
}
