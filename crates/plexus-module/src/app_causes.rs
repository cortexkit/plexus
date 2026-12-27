//! Adding a reason for an app must not replace the error it already reads.

use cortexkit_causes::{Causes, Started};
use plexus_core::causes::Why;
use serde_json::Value;
use subc_protocol::ErrorBody;

#[derive(Clone, Debug)]
pub(crate) struct RefusalCause {
    why: Why,
    not_started: bool,
}

impl RefusalCause {
    pub(crate) fn new(why: Why) -> Self {
        Self {
            why,
            not_started: false,
        }
    }

    pub(crate) fn before_change(why: Why) -> Self {
        Self::new(why).not_started(true)
    }

    pub(crate) fn not_started(mut self, proved: bool) -> Self {
        self.not_started = self.not_started || proved;
        self
    }

    pub(crate) fn causes(self, upstream: Option<(&Causes, &str)>) -> Option<Causes> {
        let mut own = self.why.cause()?;
        if self.not_started {
            own = own.with_started(Started::NO);
        }
        Some(match upstream {
            Some((causes, module)) => causes.passed_on(own, module),
            None => Causes::from(own),
        })
    }

    pub(crate) fn error(self, error: ErrorBody) -> ErrorBody {
        self.error_from(error, None)
    }

    pub(crate) fn error_from(
        self,
        mut error: ErrorBody,
        upstream: Option<(&Causes, &str)>,
    ) -> ErrorBody {
        error.detail = self.detail(error.detail, upstream);
        error
    }

    pub(crate) fn reply(self, mut reply: Value, upstream: Option<(&Causes, &str)>) -> Value {
        if let Some(error) = reply.get_mut("error").and_then(Value::as_object_mut) {
            let old = error.remove("detail");
            if let Some(detail) = self.detail(old, upstream) {
                error.insert("detail".to_owned(), detail);
            }
        }
        reply
    }

    fn detail(self, old: Option<Value>, upstream: Option<(&Causes, &str)>) -> Option<Value> {
        match self.causes(upstream) {
            Some(causes) => Some(causes.add_to_detail(old)),
            None => old,
        }
    }
}
