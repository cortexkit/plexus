//! Provider identities shared by order, allowance, limits and health consumers.
//! Existing Tavily and Firecrawl MCP connections are not REST search candidates.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultCredential {
    Required(&'static str),
    /// SearXNG instances may allow unauthenticated searches.
    Optional(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderName {
    /// The order name, which must equal `WebSearchBackend::name()`.
    pub name: &'static str,
    /// The name a person knows the service by.
    pub title: &'static str,
    pub app_key: &'static str,
    pub manifest: &'static str,
    pub action: &'static str,
    pub credential: VaultCredential,
    /// The connection id `add-web-search-provider` uses when it creates this
    /// provider's connection. Fixed here so every run names the same
    /// connection; a connection for the provider that already exists under
    /// another id is reused instead.
    pub connection_id: &'static str,
}

macro_rules! rest_provider {
    ($name:literal, $title:literal) => {
        ProviderName {
            name: $name,
            title: $title,
            app_key: concat!($name, "_rest"),
            manifest: concat!("catalog/", $name, "_rest.jsonc"),
            action: "search",
            credential: VaultCredential::Required(concat!("apikey:", $name)),
            connection_id: concat!("conn-web-search-", $name),
        }
    };
}

/// Recognized names do not imply an installed manifest or backend. REST search
/// uses `*_rest` app keys, distinct from the existing `tavily` and `firecrawl`
/// MCP app keys, so those MCP connections cannot be selected for REST search.
/// Exa keeps its existing credential reference, `apikey:exa`, and its existing
/// deployed connection, `conn-exa-rest`.
pub const PROVIDER_NAMES: &[ProviderName] = &[
    ProviderName {
        connection_id: "conn-exa-rest",
        ..rest_provider!("exa", "Exa")
    },
    rest_provider!("tavily", "Tavily"),
    rest_provider!("brave", "Brave"),
    rest_provider!("deepseek", "DeepSeek"),
    rest_provider!("firecrawl", "Firecrawl"),
    rest_provider!("jina", "Jina"),
    rest_provider!("kagi", "Kagi"),
    ProviderName {
        // Search uses the Kimi Code Console key, not a Moonshot platform key.
        credential: VaultCredential::Required("apikey:kimi-for-coding"),
        ..rest_provider!("kimi", "Kimi")
    },
    ProviderName {
        credential: VaultCredential::Required("apikey:ollama-cloud"),
        ..rest_provider!("ollama", "Ollama")
    },
    rest_provider!("parallel", "Parallel"),
    rest_provider!("perplexity", "Perplexity"),
    rest_provider!("synthetic", "Synthetic"),
    rest_provider!("tinyfish", "TinyFish"),
    ProviderName {
        name: "searxng",
        credential: VaultCredential::Optional("apikey:searxng"),
        ..rest_provider!("searxng", "SearXNG")
    },
    ProviderName {
        name: "zai",
        title: "Z.AI",
        app_key: "zai",
        manifest: "catalog/zai.jsonc",
        // Runtime MCP action; the vendor overview calls it webSearchPrime.
        // https://docs.z.ai/devpack/mcp/search-mcp-server#supported-tools
        action: "web_search_prime",
        credential: VaultCredential::Required("apikey:zai"),
        connection_id: "conn-web-search-zai",
    },
];

pub fn provider_named(name: &str) -> Option<&'static ProviderName> {
    PROVIDER_NAMES.iter().find(|provider| provider.name == name)
}

/// The Fusiform catalog row routing knows each provider's search by, as
/// `(plexus provider name, Fusiform provider, Fusiform model)`. This is the
/// only place a provider is tied to a routing route. A provider missing here
/// has no catalog row yet: plexus never declares it to routing and never
/// offers it for selection, so it is not searched until a row exists.
pub const SEARCH_ROUTES: &[(&str, &str, &str)] = &[
    ("exa", "exa", "search"),
    ("tavily", "tavily", "search"),
    ("brave", "brave", "web-search"),
    ("deepseek", "deepseek", "search"),
    ("kimi", "kimi-for-coding", "search"),
    ("ollama", "ollama-cloud", "web-search"),
    ("kagi", "kagi", "search"),
    ("perplexity", "perplexity", "search"),
    ("parallel", "parallel", "search"),
    ("tinyfish", "tinyfish", "search"),
    ("firecrawl", "firecrawl", "search"),
    ("jina", "jina", "search"),
    ("synthetic", "synthetic", "search"),
    ("zai", "zai-coding-plan", "search"),
    ("searxng", "searxng", "search"),
];

/// The names of the providers that web search uses once their API key is
/// stored, as a person reads them: "Exa, Tavily or Brave". SearXNG isn't one
/// of them, because it needs the address of the person's own server.
pub fn searchable_titles() -> String {
    let titles: Vec<_> = SEARCH_ROUTES
        .iter()
        .filter(|(name, _, _)| {
            VAULT_SEARCH_PROVIDERS
                .iter()
                .any(|(_, provider)| provider == name)
        })
        .filter_map(|(name, _, _)| provider_named(name))
        .map(|provider| provider.title)
        .collect();
    match titles.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => titles.concat(),
    }
}

/// The routing route `(provider, model)` for one plexus provider name.
pub fn search_route(name: &str) -> Option<(&'static str, &'static str)> {
    SEARCH_ROUTES
        .iter()
        .find(|(provider, _, _)| *provider == name)
        .map(|(_, route_provider, model)| (*route_provider, *model))
}

/// The plexus provider a routing route names, if it is one of ours.
pub fn provider_for_route(route_provider: &str, model: &str) -> Option<&'static ProviderName> {
    SEARCH_ROUTES
        .iter()
        .find(|(_, provider, row)| *provider == route_provider && *row == model)
        .and_then(|(name, _, _)| provider_named(name))
}

/// Vault service identities, not model-routing aliases or credential names.
/// SearXNG needs an operator-selected instance and is deliberately absent.
pub const VAULT_SEARCH_PROVIDERS: &[(&str, &str)] = &[
    ("exa", "exa"),
    ("tavily", "tavily"),
    ("brave", "brave"),
    ("deepseek", "deepseek"),
    ("firecrawl", "firecrawl"),
    ("jina", "jina"),
    ("kagi", "kagi"),
    ("kimi-for-coding", "kimi"),
    ("ollama-cloud", "ollama"),
    ("parallel", "parallel"),
    ("perplexity", "perplexity"),
    ("synthetic", "synthetic"),
    ("tinyfish", "tinyfish"),
    ("zai", "zai"),
];

pub fn provider_for_vault_service(service: &str) -> Option<&'static ProviderName> {
    VAULT_SEARCH_PROVIDERS
        .iter()
        .find(|(vault, _)| *vault == service)
        .and_then(|(_, provider)| provider_named(provider))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_search::{ExaRestBackend, WebSearchBackend};

    #[test]
    fn vault_services_are_explicit_and_exclude_searxng() {
        assert_eq!(VAULT_SEARCH_PROVIDERS.len(), PROVIDER_NAMES.len() - 1);
        for (service, provider) in VAULT_SEARCH_PROVIDERS {
            assert_eq!(provider_for_vault_service(service).unwrap().name, *provider);
        }
        assert_eq!(
            provider_for_vault_service("kimi-for-coding").unwrap().name,
            "kimi"
        );
        assert_eq!(
            provider_for_vault_service("ollama-cloud").unwrap().name,
            "ollama"
        );
        for excluded in ["searxng", "kimi", "ollama", "moonshot", "EXA", "unknown"] {
            assert!(provider_for_vault_service(excluded).is_none(), "{excluded}");
        }
    }

    #[test]
    fn search_routes_name_known_providers_and_their_catalog_rows() {
        assert_eq!(
            SEARCH_ROUTES,
            &[
                ("exa", "exa", "search"),
                ("tavily", "tavily", "search"),
                ("brave", "brave", "web-search"),
                ("deepseek", "deepseek", "search"),
                ("kimi", "kimi-for-coding", "search"),
                ("ollama", "ollama-cloud", "web-search"),
                ("kagi", "kagi", "search"),
                ("perplexity", "perplexity", "search"),
                ("parallel", "parallel", "search"),
                ("tinyfish", "tinyfish", "search"),
                ("firecrawl", "firecrawl", "search"),
                ("jina", "jina", "search"),
                ("synthetic", "synthetic", "search"),
                ("zai", "zai-coding-plan", "search"),
                ("searxng", "searxng", "search"),
            ]
        );
        for (name, provider, model) in SEARCH_ROUTES {
            assert_eq!(search_route(name), Some((*provider, *model)));
            assert_eq!(provider_for_route(provider, model).unwrap().name, *name);
        }
        assert!(provider_for_route("kimi", "search").is_none());
        assert!(provider_for_route("exa", "web-search").is_none());
    }

    #[test]
    fn every_provider_in_the_table_is_served_by_its_own_backend() {
        for provider in PROVIDER_NAMES {
            let backend = crate::web_search::registered_backend(provider).unwrap();
            assert_eq!(
                (backend.name(), backend.app_key(), backend.action()),
                (provider.name, provider.app_key, provider.action)
            );
        }
    }

    #[test]
    fn provider_table_pins_names_and_bindings() {
        assert_eq!(
            PROVIDER_NAMES
                .iter()
                .map(|provider| provider.name)
                .collect::<Vec<_>>(),
            [
                "exa",
                "tavily",
                "brave",
                "deepseek",
                "firecrawl",
                "jina",
                "kagi",
                "kimi",
                "ollama",
                "parallel",
                "perplexity",
                "synthetic",
                "tinyfish",
                "searxng",
                "zai"
            ]
        );
        for provider in &PROVIDER_NAMES[..14] {
            assert_eq!(provider.app_key, format!("{}_rest", provider.name));
            assert_eq!(
                provider.manifest,
                format!("catalog/{}_rest.jsonc", provider.name)
            );
            assert_eq!(provider.action, "search");
            match provider.name {
                "kimi" => assert_eq!(
                    provider.credential,
                    VaultCredential::Required("apikey:kimi-for-coding")
                ),
                "ollama" => assert_eq!(
                    provider.credential,
                    VaultCredential::Required("apikey:ollama-cloud")
                ),
                "searxng" => assert_eq!(
                    provider.credential,
                    VaultCredential::Optional("apikey:searxng")
                ),
                _ => {
                    let VaultCredential::Required(name) = provider.credential else {
                        panic!("only SearXNG permits no credential")
                    };
                    assert_eq!(name, format!("apikey:{}", provider.name));
                }
            }
            assert_eq!(provider_named(provider.name), Some(provider));
            let connection = if provider.name == "exa" {
                "conn-exa-rest".to_string()
            } else {
                format!("conn-web-search-{}", provider.name)
            };
            assert_eq!(provider.connection_id, connection);
        }
        let exa = provider_named(ExaRestBackend.name()).unwrap();
        assert_eq!(exa.app_key, ExaRestBackend.app_key());
        assert_eq!(exa.action, ExaRestBackend.action());
        assert_eq!(exa.credential, VaultCredential::Required("apikey:exa"));
        assert_eq!(
            provider_named("zai"),
            Some(&ProviderName {
                name: "zai",
                title: "Z.AI",
                app_key: "zai",
                manifest: "catalog/zai.jsonc",
                action: "web_search_prime",
                credential: VaultCredential::Required("apikey:zai"),
                connection_id: "conn-web-search-zai",
            })
        );
        for unknown in ["", "EXA", "exa_rest", "tavily_rest", "google", "public"] {
            assert!(
                provider_named(unknown).is_none(),
                "{unknown} is not an order name"
            );
        }
    }
}
