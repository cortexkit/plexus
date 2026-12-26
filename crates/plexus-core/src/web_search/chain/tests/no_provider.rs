//! What a caller who may search reads when this computer has no provider that
//! web search can use.

use super::*;

/// A module that every start gives permission to search.
const PERMITTED: &str = "reserved:prefrontal";
const NAMES: &str = "Exa, Tavily, Brave, DeepSeek, Kimi, Ollama, Kagi, Perplexity, Parallel, \
                     TinyFish, Firecrawl, Jina, Synthetic or Z.AI";

/// An engine whose only provider connection is revoked, as after its key was
/// removed, with the permissions every start seeds. Keep the folder: removing
/// a permission writes beside the database.
fn engine_without_provider(name: &str) -> (Engine, crate::test_scratch::Scratch) {
    let (engine, _, path) = super::super::super::tests::granted_exa_engine_with_path(name);
    engine.store().ensure_default_search_grants().unwrap();
    assert!(engine.store().revoke_connection("direct", "exa").unwrap());
    (engine, path)
}

fn message(refusal: &WebSearchRefusal) -> String {
    refusal.to_wire()["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn flow_scope() -> CallScope {
    CallScope {
        flow_id: Some("flow".into()),
        owner: "direct".into(),
        scope_ref: "head".into(),
        scope_epoch: 1,
        kind: None,
        parent: None,
        parent_state: None,
        agent_id: None,
        delegates: false,
        owner_authorized: true,
    }
}

#[test]
fn a_permitted_caller_reads_that_no_provider_is_connected() {
    let (engine, _path) = engine_without_provider("no-provider");
    let refusal = search(&service(ALL), &engine, PERMITTED).unwrap_err();
    assert_eq!(refusal.code(), "web_search_not_granted");
    assert_eq!(
        message(&refusal),
        format!(
            "No web search provider is connected on this computer. The person can add one in \
             Alfonso under 'Sign-ins & keys' with an API key for {NAMES}. Searching again fails \
             the same way until then."
        )
    );
}

#[test]
fn a_permitted_flow_reads_the_same_and_still_names_its_grant() {
    let (engine, _path) = engine_without_provider("no-provider-flow");
    let refusal = service(ALL)
        .search_scoped(
            &engine,
            PERMITTED,
            json!({"query":"weather report"}).as_object().unwrap(),
            Some(&flow_scope()),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(refusal.code(), "module_grant_absent");
    assert!(message(&refusal).starts_with("No web search provider is connected"));
    let wire = refusal.to_wire();
    assert_eq!(wire["error"]["detail"]["cause"], "missing");
    assert!(crate::grant_refusal::GrantTarget::decode(
        wire["error"]["detail"]["grant"].as_str().unwrap()
    )
    .is_some());
}

#[test]
fn a_caller_without_permission_keeps_its_refusal() {
    let (engine, _path) = engine_without_provider("no-provider-stranger");
    assert_eq!(
        search(&service(ALL), &engine, "reserved:stranger"),
        Err(WebSearchRefusal::NotGranted)
    );
    // Its permission was taken away, which connecting a provider can't repair.
    assert!(engine
        .store()
        .revoke_label_grant(
            "direct",
            "lg_default-search:prefrontal",
            &crate::storage::AuditRecord::ceremony("direct", None, None, "revoke", "read", None),
        )
        .unwrap());
    assert_eq!(
        search(&service(ALL), &engine, PERMITTED),
        Err(WebSearchRefusal::NotGranted)
    );
}

#[test]
fn a_usable_provider_of_which_the_caller_holds_no_grant_stays_a_missing_grant() {
    let (engine, _) = super::super::super::tests::granted_exa_engine("provider-but-no-grant");
    assert_eq!(
        search(&service(ALL), &engine, "reserved:stranger"),
        Err(WebSearchRefusal::NotGranted)
    );
}

/// This service knows no way to search with Kagi. "No provider is connected"
/// would contradict what the person sees.
#[test]
fn a_connected_provider_that_search_cannot_use_is_named() {
    let (engine, _path) = engine_without_provider("unusable-provider");
    add_connection(&engine, "kagi", "kagi", None);
    let refusal = search(&service(ALL), &engine, PERMITTED).unwrap_err();
    assert_eq!(refusal.code(), "web_search_not_granted");
    let text = message(&refusal);
    assert!(
        text.starts_with(
            "Web search can't use the connected provider yet (Kagi). The person can add one in \
             Alfonso under 'Sign-ins & keys'"
        ),
        "{text}"
    );
    assert!(text.contains(NAMES), "{text}");

    add_connection(&engine, "jina", "jina", None);
    let text = message(&search(&service(ALL), &engine, PERMITTED).unwrap_err());
    assert!(
        text.starts_with("Web search can't use the connected providers yet (Jina, Kagi)."),
        "{text}"
    );
}
