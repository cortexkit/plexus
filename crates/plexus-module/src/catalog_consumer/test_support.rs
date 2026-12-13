//! Runs the install check with an in-process catalog peer instead of Entorhinal.

use super::{blobs::CatalogPeer, dispatch, picks::Fleet, Refusal, CHECK};
use plexus_core::PlexusStore;
use serde_json::{json, Value};

struct TestPeer<F>(F);

impl<F: Fn(&'static str, Value) -> Value + Sync> CatalogPeer for TestPeer<F> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        Ok((self.0)(method, params))
    }
}

struct EmptyFleet;

impl Fleet for EmptyFleet {
    async fn identity(&self) -> Result<Value, Refusal> {
        Ok(json!({"agents": []}))
    }
}

pub async fn check(
    params: &Value,
    store: &PlexusStore,
    peer: impl Fn(&'static str, Value) -> Value + Sync,
) -> Value {
    dispatch(CHECK, params, &TestPeer(peer), store, &EmptyFleet).await
}
