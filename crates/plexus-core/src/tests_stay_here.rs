//! Keeps test builds away from the internet.
//!
//! A test that starts the whole module also starts its background tasks, and
//! those go to the real addresses: CortexKit's relay, a search service, a
//! vendor's MCP server. Such a run troubles a live service with invented
//! credentials, and turns red when that service has a bad minute. So in a test
//! build every outgoing connection may only go to this computer. A test that
//! needs a service starts its own on a local port.

use std::net::{IpAddr, SocketAddr};

use reqwest::dns::{Name, Resolve, Resolving};

fn is_this_computer(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether a test may try to connect to this host. Names under `.example`,
/// `.invalid` and `.test` belong to nobody. A test uses one to show that a
/// connection goes through its own proxy, which alone knows where it leads.
pub fn allows(host: &str) -> bool {
    is_this_computer(host)
        || [".example", ".invalid", ".test"]
            .iter()
            .any(|reserved| host.to_ascii_lowercase().ends_with(reserved))
}

/// Knows `localhost` and no other name. An address given as a number never
/// comes here.
pub(crate) struct OnlyThisComputer;

impl Resolve for OnlyThisComputer {
    fn resolve(&self, name: Name) -> Resolving {
        let answer: Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> =
            if is_this_computer(name.as_str()) {
                Ok(Box::new(
                    [SocketAddr::from(([127, 0, 0, 1], 0))].into_iter(),
                ))
            } else {
                Err(format!("a test build doesn't connect to {}", name.as_str()).into())
            };
        Box::pin(std::future::ready(answer))
    }
}

#[cfg(test)]
mod tests {
    use super::allows;

    #[test]
    fn only_this_computer_and_names_of_nobody_are_allowed() {
        for host in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.8.9.1",
            "[::1]",
            "::1",
            "wrong.example",
        ] {
            assert!(allows(host), "{host}");
        }
        for host in [
            "hooks.cortexkit.io",
            "localhost.example.com",
            "example",
            "10.0.0.1",
            "192.168.1.1",
            "",
        ] {
            assert!(!allows(host), "{host}");
        }
    }

    #[test]
    fn a_client_of_a_test_build_does_not_reach_the_internet() {
        let error = crate::http_support::client_builder()
            .build()
            .unwrap()
            .get("https://hooks.cortexkit.io/v1/relay/github/repositories")
            .send()
            .unwrap_err();
        assert!(error.is_connect());
        let mut cause: Option<&dyn std::error::Error> = Some(&error);
        let mut told = String::new();
        while let Some(error) = cause {
            told = error.to_string();
            cause = error.source();
        }
        assert_eq!(told, "a test build doesn't connect to hooks.cortexkit.io");
    }
}
