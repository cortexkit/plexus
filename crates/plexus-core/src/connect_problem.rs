//! Why a service can't be reached, where the person can do something about it:
//! the computer's proxy, the certificate, or a sign-in that is kept on another
//! of their computers.
//!
//! Every place that tells the person about such a failure takes its words from
//! here. In all of these cases the failure came before the first byte for the
//! service left, so the request wasn't sent and may be tried again.

use std::error::Error;

use cortexkit_tls::proxy::{ProxyError, ProxyErrorCode};
use cortexkit_tls::{fault, Fault};

use crate::causes::{Names, Why};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectProblem {
    ProxyUnreachable,
    ProxySignIn,
    ProxyRefused,
    CertificateUntrusted,
    CertificateExpired,
    CertificateWrongHost,
    /// Not a failure of the connection itself: the vault can't get the
    /// credential, so nobody asked the service. [`Self::of`] never finds it.
    SignInElsewhere,
}

impl ConnectProblem {
    pub const ALL: [Self; 7] = [
        Self::ProxyUnreachable,
        Self::ProxySignIn,
        Self::ProxyRefused,
        Self::CertificateUntrusted,
        Self::CertificateExpired,
        Self::CertificateWrongHost,
        Self::SignInElsewhere,
    ];

    pub fn why(self, services: Option<Names>) -> Why {
        match self {
            Self::ProxyUnreachable => Why::ProxyUnreachable { services },
            Self::ProxySignIn => Why::ProxySignIn { services },
            Self::ProxyRefused => Why::ProxyRefused { services },
            Self::CertificateUntrusted => Why::CertificateUntrusted { services },
            Self::CertificateExpired => Why::CertificateExpired { services },
            Self::CertificateWrongHost => Why::CertificateWrongHost { services },
            Self::SignInElsewhere => Why::SignInElsewhere { services },
        }
    }

    /// What an error and its sources say, or `None` when it's something else.
    ///
    /// Only for errors from opening a connection. It reads the error but never
    /// passes on any of its text, which can hold what the other side sent.
    pub fn of(error: &(dyn Error + 'static)) -> Option<Self> {
        match fault(error) {
            Fault::ProxyUnreachable => Some(Self::ProxyUnreachable),
            Fault::ProxyWantsSignIn => Some(Self::ProxySignIn),
            Fault::ProxyRefused => Some(Self::ProxyRefused),
            Fault::Untrusted => Some(Self::CertificateUntrusted),
            Fault::Expired => Some(Self::CertificateExpired),
            Fault::WrongHost => Some(Self::CertificateWrongHost),
            _ => Self::of_proxy_error(error),
        }
    }

    /// The two answers of the proxy library that `fault` leaves open. They are
    /// given the names that the same proxy gets through `reqwest`: an address
    /// that can't be used leads nowhere there, and an answer that makes no
    /// sense counts as a refusal.
    fn of_proxy_error(error: &(dyn Error + 'static)) -> Option<Self> {
        match error.downcast_ref::<ProxyError>()?.code() {
            ProxyErrorCode::Unsupported => Some(Self::ProxyUnreachable),
            ProxyErrorCode::MalformedAnswer => Some(Self::ProxyRefused),
            _ => None,
        }
    }

    /// The name that the stored health, the connections overview and the log use.
    pub fn code(self) -> &'static str {
        match self {
            Self::ProxyUnreachable => "proxy_unreachable",
            Self::ProxySignIn => "proxy_sign_in",
            Self::ProxyRefused => "proxy_refused",
            Self::CertificateUntrusted => "certificate_untrusted",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateWrongHost => "certificate_wrong_host",
            Self::SignInElsewhere => "sign_in_elsewhere",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|problem| problem.code() == code)
    }

    /// The end of a sentence that already says what doesn't work.
    pub fn cause(self) -> &'static str {
        match self {
            Self::ProxyUnreachable => "this computer's proxy doesn't answer",
            Self::ProxySignIn => "this computer's proxy wants a sign-in",
            Self::ProxyRefused => "this computer's proxy refused the connection",
            Self::CertificateUntrusted => "the connection's certificate isn't trusted",
            Self::CertificateExpired => {
                "the connection's certificate has expired or isn't valid yet"
            }
            Self::CertificateWrongHost => "the connection's certificate is for another server",
            Self::SignInElsewhere => {
                "the sign-in is kept on another of your computers, which can't be reached now"
            }
        }
    }

    /// A finished text for a person or a Fonso, with what to do about it.
    pub fn text(self) -> &'static str {
        match self {
            Self::ProxyUnreachable => {
                "The proxy that this computer is set to use doesn't answer. Check its address in \
                 the network settings, or ask whoever runs your network."
            }
            Self::ProxySignIn => {
                "The proxy that this computer is set to use wants a sign-in. Ask whoever runs \
                 your network to let CortexKit through without one."
            }
            Self::ProxyRefused => {
                "The proxy that this computer is set to use refused the connection. Ask whoever \
                 runs your network to allow it."
            }
            Self::CertificateUntrusted => {
                "The certificate of this connection isn't trusted. If your network or an \
                 antivirus program inspects connections, its certificate has to be on this \
                 computer's list."
            }
            Self::CertificateExpired => {
                "The certificate of this connection has expired or isn't valid yet. Check that \
                 this computer's date and time are right."
            }
            Self::CertificateWrongHost => {
                "The certificate of this connection is for another server. Check the address, or \
                 ask whoever runs your network."
            }
            Self::SignInElsewhere => {
                "This sign-in is kept on another of your computers, which can't be reached now. \
                 It works again when that computer is on."
            }
        }
    }

    /// The problem that a transport reported with [`Self::text`] as its message.
    pub fn from_text(message: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|problem| problem.text() == message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_texts_lead_back_to_their_problem() {
        for problem in ConnectProblem::ALL {
            assert_eq!(ConnectProblem::from_code(problem.code()), Some(problem));
            assert_eq!(ConnectProblem::from_text(problem.text()), Some(problem));
        }
        assert_eq!(ConnectProblem::from_code("other"), None);
        assert_eq!(
            ConnectProblem::from_text(crate::transport::OPERATOR_DIAGNOSTIC_MESSAGE),
            None
        );
    }

    #[test]
    fn an_ordinary_connection_error_has_no_such_problem() {
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(ConnectProblem::of(&refused), None);
    }
}
