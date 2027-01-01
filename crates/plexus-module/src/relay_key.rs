//! Which key this computer uses for GitHub's events at CortexKit's relay.
//!
//! A computer has a key of its own, which the vault makes for it and never
//! gives to another computer. So removing a lost computer ends its key. Until
//! each of the person's computers has one, the vault also keeps the key that
//! the person's computers share, and older vaults know only that one.
use plexus_core::{
    CredentialError, CredentialSource, PermanentCredentialError, ResolvedCredential,
};
use zeroize::Zeroizing;

/// What a key is for. The relay has a stream for each.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignIn {
    /// For the events of CortexKit's public app.
    PublicApp,
    /// For the events of the Fonsos' own bots.
    Bots,
}

impl SignIn {
    pub(crate) const ALL: [Self; 2] = [Self::PublicApp, Self::Bots];

    pub(crate) const fn own(self) -> &'static str {
        match self {
            Self::PublicApp => "relay-own:github",
            Self::Bots => "relay-own:github-apps",
        }
    }

    pub(crate) const fn shared(self) -> &'static str {
        match self {
            Self::PublicApp => "relay:github",
            Self::Bots => "relay:github-apps",
        }
    }
}

/// Tells a refused key from the one that is there later. The secret alone
/// doesn't: after a person switched GitHub off and on again at the relay, the
/// vault gives out the same one with a new version.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct KeyMark {
    version: u64,
    secret: Zeroizing<Vec<u8>>,
}

impl KeyMark {
    pub(crate) fn of(credential: &ResolvedCredential) -> Self {
        Self {
            version: credential.record_version,
            secret: Zeroizing::new(credential.payload().to_vec()),
        }
    }
}

pub(crate) struct RelayKey {
    sign_in: SignIn,
    own: bool,
    credential: ResolvedCredential,
}

impl RelayKey {
    pub(crate) fn secret(&self) -> &[u8] {
        self.credential.payload()
    }

    pub(crate) fn mark(&self) -> KeyMark {
        KeyMark::of(&self.credential)
    }

    pub(crate) fn is_own(&self) -> bool {
        self.own
    }

    /// The relay answered this key with 401, so it has ended, or the person
    /// switched GitHub off there. The vault finds out which, and makes another
    /// own key if it ended. It can't renew the shared key,
    /// and the computer that made it may have ended it on purpose.
    pub(crate) fn report_ended(&self, credentials: &dyn CredentialSource) {
        if self.own {
            credentials.report_id_auth_failure(
                self.sign_in.own(),
                self.credential.record_version,
                401,
            );
        }
    }
}

/// The computer's own key, or the shared one while there is no own key that
/// works. If the relay has `refused` every key there is, this is one of them.
pub(crate) fn read(
    credentials: &dyn CredentialSource,
    sign_in: SignIn,
    refused: impl Fn(&KeyMark) -> bool,
) -> Result<RelayKey, CredentialError> {
    let key = |own, credential| RelayKey {
        sign_in,
        own,
        credential,
    };
    let own = match credentials.get_by_id(sign_in.own()) {
        Ok(own) if !refused(&KeyMark::of(&own)) => return Ok(key(true, own)),
        own => own,
    };
    match (own, credentials.get_by_id(sign_in.shared())) {
        (Ok(_), Ok(shared)) if !refused(&KeyMark::of(&shared)) => Ok(key(false, shared)),
        (Ok(own), _) => Ok(key(true, own)),
        (Err(_), Ok(shared)) => Ok(key(false, shared)),
        (Err(CredentialError::Permanent(PermanentCredentialError::NotFound)), Err(error))
        | (Err(error), Err(_)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plexus_core::{StubCredentialSource, TransientCredentialError};

    const NOT_FOUND: CredentialError =
        CredentialError::Permanent(PermanentCredentialError::NotFound);
    const LOCKED: CredentialError =
        CredentialError::Transient(TransientCredentialError::VaultLocked);

    fn source(
        own: Result<&[u8], CredentialError>,
        shared: Result<&[u8], CredentialError>,
    ) -> StubCredentialSource {
        let source = StubCredentialSource::default();
        for (id, answer) in [("relay-own:github", own), ("relay:github", shared)] {
            match answer {
                Ok(secret) => source.set_success(id.as_bytes(), secret.to_vec(), None, 7),
                Err(error) => source.set_error(id.as_bytes(), error),
            }
        }
        source
    }

    fn chosen(
        source: &StubCredentialSource,
        refused: &[&[u8]],
    ) -> Result<Vec<u8>, CredentialError> {
        read(source, SignIn::PublicApp, |key| {
            refused.contains(&key.secret.as_slice())
        })
        .map(|key| key.secret().to_vec())
    }

    #[test]
    fn the_own_key_comes_first_and_the_shared_one_helps_out() {
        let both = source(Ok(b"own"), Ok(b"shared"));
        assert_eq!(chosen(&both, &[]).unwrap(), b"own");
        assert_eq!(chosen(&both, &[b"own"]).unwrap(), b"shared");
        assert_eq!(chosen(&both, &[b"own", b"shared"]).unwrap(), b"own");

        for error in [NOT_FOUND, CredentialError::AuthRequired, LOCKED] {
            let shared = source(Err(error), Ok(b"shared"));
            assert_eq!(chosen(&shared, &[]).unwrap(), b"shared");
            assert_eq!(chosen(&shared, &[b"shared"]).unwrap(), b"shared");
        }
        let own = source(Ok(b"own"), Err(NOT_FOUND));
        assert_eq!(chosen(&own, &[b"own"]).unwrap(), b"own");
    }

    #[test]
    fn without_a_key_the_more_telling_error_counts() {
        for (own, shared, error) in [
            (NOT_FOUND, NOT_FOUND, NOT_FOUND),
            (
                NOT_FOUND,
                CredentialError::AuthRequired,
                CredentialError::AuthRequired,
            ),
            (LOCKED, NOT_FOUND, LOCKED),
        ] {
            assert_eq!(chosen(&source(Err(own), Err(shared)), &[]), Err(error));
        }
    }

    #[test]
    fn only_an_own_key_that_ended_is_reported() {
        let source = source(Ok(b"own"), Ok(b"shared"));
        let report = |refused: &[&[u8]]| {
            read(&source, SignIn::PublicApp, |key| {
                refused.contains(&key.secret.as_slice())
            })
            .unwrap()
            .report_ended(&source);
            source.auth_failure_reports().len()
        };
        assert_eq!(report(&[b"own"]), 0, "the shared key");
        assert_eq!(report(&[]), 1);
    }
}
