//! Signed permission records to try the reader on.
//!
//! Every key, id and name is made up. The keys are fixed, and both signature schemes give the
//! same signature for the same bytes, so a sample made from here never changes by itself.
#![allow(dead_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_guard::cingulate_grant::{
    resource_label, Action, Decision, DenyAction, DenyComputers, DenyHolder, DenyInput,
    DenyPayload, DenyRowInput, DenySubject, Effect, GrantInput, GrantPayload, Holder, Resource,
    ResourceKind, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_guard::cortexkit_fleet_records::{
    encode_container, encode_list_container, fingerprint, list_signing_input, signing_input,
    Cancel, Computers, Deny, DenyLift, Grant as GrantRecord, LiftedDeny, Record, Revoke, Signer,
};
use cortexkit_fleet_guard::CarrierBook;
use ed25519_dalek::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

pub const HERE: &str = "0000000000000000000000000000000a";
pub const ELSEWHERE: &str = "0000000000000000000000000000000b";
pub const FLEET: &str = "fleet-example";
const DAY_MS: u64 = 86_400_000;

/// Another id for every number, in the form that records need.
pub fn id(number: u64) -> String {
    format!("{number:032x}")
}

pub fn phone() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

/// A phone that no key book knows.
pub fn stranger() -> SigningKey {
    SigningKey::from_slice(&[8; 32]).unwrap()
}

/// The phone's second key, which signs after a tap.
pub fn phone_after_a_tap() -> SigningKey {
    SigningKey::from_slice(&[10; 32]).unwrap()
}

fn computer_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[9; 32])
}

pub fn public_key(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

pub fn computer_public_key() -> [u8; 32] {
    computer_key().verifying_key().to_bytes()
}

/// The key book as Connected Devices sends it to this computer.
#[derive(Clone)]
pub struct Book(pub Value);

impl Book {
    /// With the phone and this computer, in the group. It names no second key.
    pub fn new() -> Self {
        let mut book = Self(json!({
            "box_id": HERE,
            "fleet_id": FLEET,
            "devices": [],
            "computers": [{
                "box_id": HERE,
                "public_keys_b64url": [URL_SAFE_NO_PAD.encode(computer_public_key())],
            }],
        }));
        book.register(&phone());
        book
    }

    pub fn register(&mut self, key: &SigningKey) {
        self.add("devices", key);
    }

    /// The key signs after a tap.
    pub fn register_for_taps(&mut self, key: &SigningKey) {
        if self.0.get("tap_devices").is_none() {
            self.0["tap_devices"] = json!([]);
        }
        self.add("tap_devices", key);
    }

    fn add(&mut self, list: &str, key: &SigningKey) {
        let key = public_key(key);
        self.0[list].as_array_mut().unwrap().push(json!({
            "fingerprint": fingerprint(&key),
            "public_key_b64url": URL_SAFE_NO_PAD.encode(&key),
            "registered_at_ms": 1,
        }));
    }

    pub fn in_fleet(mut self, fleet: Option<&str>) -> Self {
        self.0["fleet_id"] = json!(fleet);
        self
    }

    pub fn read(&self) -> CarrierBook {
        self.read_after(None)
    }

    /// The same while `last_fleet` is the group that was known before.
    pub fn read_after(&self, last_fleet: Option<&str>) -> CarrierBook {
        let mut book = CarrierBook::new(last_fleet.map(str::to_owned));
        let taken = book.take(self.0.to_string().as_bytes()).unwrap();
        assert_eq!(taken.unread, []);
        book
    }
}

fn action(id: &str, label: &str, effect: Effect, digest: &str) -> Action {
    Action {
        id: id.into(),
        definition_digest: digest.into(),
        label: label.into(),
        effect,
    }
}

/// "‹agent› may use ‹package›", for a plugin that asks before each change.
pub fn may_use(agent_id: &str, package: &str, digest: &str) -> RowInput {
    RowInput {
        holder: Holder::Agent {
            agent_id: agent_id.into(),
            workers: None,
        },
        subject: Subject {
            kind: SubjectKind::Package,
            id: package.into(),
            destination: None,
        },
        resource: None,
        actions: vec![
            action("plugin.read", "Read", Effect::Read, digest),
            action(
                "plugin.change",
                "Change things after asking you",
                Effect::Change,
                digest,
            ),
        ],
        groups: Vec::new(),
        methods: None,
    }
}

/// The same for a plugin with tools that change things without asking.
pub fn may_use_unasked(agent_id: &str, package: &str, digest: &str, label: &str) -> RowInput {
    let mut row = may_use(agent_id, package, digest);
    row.actions.push(action(
        "plugin.change_unasked",
        label,
        Effect::Change,
        digest,
    ));
    row
}

/// "‹agent› may use ‹tool› with ‹package›", without being asked.
pub fn always_tool(agent_id: &str, package: &str, tool: &str, digest: &str) -> RowInput {
    let mut row = may_use(agent_id, package, digest);
    row.actions = vec![action(
        &format!("tool.unasked:{tool}"),
        &format!("Use {tool}"),
        Effect::Change,
        digest,
    )];
    row
}

/// "‹agent› may send email with ‹package› (‹account›) to ‹key›", without being asked.
pub fn always_email(
    agent_id: &str,
    package: &str,
    account: &str,
    key: &str,
    digest: &str,
) -> RowInput {
    let mut row = may_use(agent_id, package, digest);
    row.subject.kind = SubjectKind::Connection;
    row.subject.id = format!("{package}:{account}");
    row.resource = Some(Resource {
        kind: ResourceKind::Email,
        key: key.into(),
        label: resource_label(ResourceKind::Email, key).unwrap(),
    });
    row.actions = vec![action(
        "email.send_unasked",
        "Send email",
        Effect::Send,
        digest,
    )];
    row
}

/// A grant for two computers; every member can be changed before it's signed.
#[derive(Clone)]
pub struct GrantSpec {
    pub number: u64,
    pub rows: Vec<RowInput>,
    pub issued_at_ms: u64,
    pub replaces: Vec<String>,
    pub expires_at_ms: Option<i64>,
    /// In the place of the number's id.
    pub grant_id: Option<String>,
}

impl GrantSpec {
    pub fn new(number: u64, rows: Vec<RowInput>, issued_at_ms: u64) -> Self {
        Self {
            number,
            rows,
            issued_at_ms,
            replaces: Vec::new(),
            expires_at_ms: None,
            grant_id: None,
        }
    }

    pub fn replacing(mut self, number: u64) -> Self {
        self.replaces.push(id(number));
        self
    }

    pub fn id(&self) -> String {
        self.grant_id.clone().unwrap_or_else(|| id(self.number))
    }

    /// What Approvals prepares when the person confirms this permission: the same rows in a new
    /// record that takes its place.
    pub fn confirmed(&self) -> Self {
        let digest = fingerprint(format!("ck-confirm/v1:{}", self.digest()).as_bytes());
        Self {
            replaces: vec![self.id()],
            issued_at_ms: self.issued_at_ms + 500,
            grant_id: Some(digest[..32].to_owned()),
            ..self.clone()
        }
    }

    fn parts(&self) -> (Record, Vec<u8>) {
        let computers = vec![HERE.to_owned(), ELSEWHERE.to_owned()];
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: self.id(),
                issuer: "plexus".into(),
                decision: Decision::Use,
                rows: self.rows.clone(),
                computers: computers.clone(),
                expires_at_ms: self.expires_at_ms,
                replaces: self.replaces.clone(),
            },
            i64::try_from(self.issued_at_ms).unwrap(),
        )
        .unwrap();
        let record = Record::Grant(GrantRecord {
            id: self.id(),
            fleet_id: FLEET.into(),
            issuer: "plexus".into(),
            computers: Computers::Listed(computers),
            payload_digest: payload.payload_digest(),
            issued_at_ms: self.issued_at_ms,
            deliver_until_ms: self.issued_at_ms + 7 * DAY_MS,
        });
        (record, payload.canonical_bytes().to_vec())
    }

    pub fn digest(&self) -> String {
        self.parts().0.canonical_digest().unwrap()
    }

    pub fn sign(&self) -> Vec<u8> {
        self.sign_with(&phone())
    }

    pub fn sign_with(&self, key: &SigningKey) -> Vec<u8> {
        let (record, payload) = self.parts();
        by_device(&record, key, Some(&payload))
    }
}

fn by_device(record: &Record, key: &SigningKey, payload: Option<&[u8]>) -> Vec<u8> {
    let signer = Signer::Device {
        fingerprint: fingerprint(&public_key(key)),
    };
    let signature: Signature = key.sign(&signing_input(record, &signer));
    encode_container(record, &signer, signature.to_der().as_bytes(), payload).unwrap()
}

/// Signs a permission that Plexus drew up, as the person's device does.
pub fn sign_drawn(record: &[u8], payload: &[u8], key: &SigningKey) -> Vec<u8> {
    by_device(&Record::decode(record).unwrap(), key, Some(payload))
}

/// Signs all of these with one signature, as the person's device does for a card with several
/// permissions. Each is a record with its payload.
pub fn sign_list(drawn: &[(Vec<u8>, Vec<u8>)], key: &SigningKey) -> Vec<Vec<u8>> {
    let signer = Signer::Device {
        fingerprint: fingerprint(&public_key(key)),
    };
    let mut digests: Vec<_> = drawn
        .iter()
        .map(|(record, _)| fingerprint(record))
        .collect();
    digests.sort();
    let signature: Signature = key.sign(&list_signing_input(&digests, &signer).unwrap());
    let signature = signature.to_der();
    drawn
        .iter()
        .map(|(record, payload)| {
            let record = Record::decode(record).unwrap();
            encode_list_container(
                &record,
                &signer,
                &digests,
                signature.as_bytes(),
                Some(payload),
            )
            .unwrap()
        })
        .collect()
}

/// A removal of whole grants on all computers, made by the person's phone.
pub fn removal(number: u64, grants: &[u64], issued_at_ms: u64) -> Vec<u8> {
    let grants: Vec<_> = grants.iter().map(|&grant| id(grant)).collect();
    removal_of(number, &grants, issued_at_ms)
}

pub fn removal_of(number: u64, grants: &[String], issued_at_ms: u64) -> Vec<u8> {
    let cancels = grants
        .iter()
        .map(|grant| Cancel::Grant {
            grant_id: grant.clone(),
            row_key: None,
            action_id: None,
        })
        .collect();
    removal_with(number, cancels, issued_at_ms)
}

pub fn removal_with(number: u64, cancels: Vec<Cancel>, issued_at_ms: u64) -> Vec<u8> {
    let record = Record::Revoke(Revoke {
        id: id(number),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        computers: Computers::Fleet,
        cancels,
        issued_at_ms,
    });
    by_device(&record, &phone(), None)
}

/// Signs a removal that this computer made, the way Connected Devices does.
pub fn by_computer(record: &[u8]) -> Vec<u8> {
    let Ok(Record::Revoke(revoke)) = Record::decode(record) else {
        panic!("not a removal");
    };
    let signer = Signer::Computer {
        box_id: HERE.into(),
    };
    revoke
        .sign_with(&signer, |text| {
            Ok::<_, std::convert::Infallible>(computer_key().sign(text).to_bytes())
        })
        .unwrap()
}

/// The same for a "Don't allow" that was said on this computer.
pub fn deny_by_computer(record: &[u8], payload: &[u8]) -> Vec<u8> {
    let record = Record::decode(record).unwrap();
    let signer = Signer::Computer {
        box_id: HERE.into(),
    };
    let signature = computer_key().sign(&signing_input(&record, &signer));
    encode_container(&record, &signer, &signature.to_bytes(), Some(payload)).unwrap()
}

pub fn row_key(agent_id: &str, package: &str) -> String {
    format!("agent:{agent_id}|package:{package}|*")
}

/// "‹agent› may not ‹label›" with a plugin, or "No Fonso may …" without an agent. `place` is an
/// email address or domain, or a website, in the form of a record.
pub fn may_not(
    agent_id: Option<&str>,
    package: &str,
    (action, label): (&str, &str),
    place: Option<(ResourceKind, &str)>,
) -> DenyRowInput {
    DenyRowInput {
        holder: agent_id.map_or(DenyHolder::EveryAgent, |agent_id| DenyHolder::Agent {
            agent_id: agent_id.into(),
        }),
        subject: DenySubject {
            kind: SubjectKind::Package,
            id: package.into(),
        },
        resource: place.map(|(kind, key)| Resource {
            kind,
            key: key.into(),
            label: resource_label(kind, key).unwrap(),
        }),
        actions: Some(vec![DenyAction {
            id: action.into(),
            label: label.into(),
        }]),
    }
}

/// A "Don't allow" for the whole group, signed by the person's phone.
pub fn deny(number: u64, rows: Vec<DenyRowInput>, issued_at_ms: u64) -> Vec<u8> {
    deny_on(number, rows, issued_at_ms, Computers::Fleet)
}

pub fn deny_on(
    number: u64,
    rows: Vec<DenyRowInput>,
    issued_at_ms: u64,
    computers: Computers,
) -> Vec<u8> {
    let payload = DenyPayload::encode(DenyInput {
        deny_id: id(number),
        issuer: "plexus".into(),
        computers: match &computers {
            Computers::Fleet => DenyComputers::Fleet,
            Computers::Listed(ids) => DenyComputers::Listed(ids.clone()),
        },
        rows,
    })
    .unwrap();
    deny_with_payload(
        number,
        payload.canonical_bytes(),
        &payload.payload_digest(),
        issued_at_ms,
        computers,
    )
}

/// A "Don't allow" of a later version, about a kind of place that this one doesn't know.
pub fn unread_deny(number: u64, package: &str, issued_at_ms: u64) -> Vec<u8> {
    let payload = format!(
        r#"{{"computers":"fleet","deny_id":"{}","issuer":"plexus","kind":"deny-payload/v1","rows":[{{"holder":{{"kind":"every_agent"}},"resource":{{"key":"any","kind":"moon","label":"the moon"}},"subject":{{"id":"{package}","kind":"package"}}}}]}}"#,
        id(number)
    );
    deny_with_payload(
        number,
        payload.as_bytes(),
        &fingerprint(payload.as_bytes()),
        issued_at_ms,
        Computers::Fleet,
    )
}

fn deny_with_payload(
    number: u64,
    payload: &[u8],
    payload_digest: &str,
    issued_at_ms: u64,
    computers: Computers,
) -> Vec<u8> {
    let record = Record::Deny(Deny {
        id: id(number),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        computers,
        payload_digest: payload_digest.into(),
        issued_at_ms,
    });
    by_device(&record, &phone(), Some(payload))
}

/// Ends the "Don't allow" in this container.
pub fn lift(number: u64, denied: &[u8], issued_at_ms: u64) -> Vec<u8> {
    let container: Value = serde_json::from_slice(denied).unwrap();
    let record = serde_json::to_vec(&container["record"]).unwrap();
    let Record::Deny(deny) = Record::decode(&record).unwrap() else {
        panic!("not a \"Don't allow\"");
    };
    let record = Record::DenyLift(DenyLift {
        id: id(number),
        fleet_id: FLEET.into(),
        issuer: "plexus".into(),
        computers: deny.computers.clone(),
        lifts: vec![LiftedDeny {
            deny_id: deny.id.clone(),
            deny_digest: Record::Deny(deny).canonical_digest().unwrap(),
        }],
        issued_at_ms,
    });
    by_device(&record, &phone(), None)
}
