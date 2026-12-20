//! An isolated JetStream broker and a ckbus stand-in for tests that exercise
//! the real bus client. The stand-in issues throwaway credentials and does not
//! model ckbus authorization.

use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use async_nats::jetstream::{self, stream::Stream};
use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use cortexkit_bus_naming::AccountNames;
use cortexkit_bus_testkit::{
    trust::{box_root_id, signer_root_id, system_root_id, unix_now, TrustChain},
    BusOptions, BusServer, PreloadedAccount,
};
use serde_json::{json, Value};
use subc_protocol::manifest::{
    ManagementOperation, ManagementOperationKind, ModuleManifest, ProviderRole,
};

pub const ACCOUNT: &str = "box_example";

pub struct BusFixture {
    server: BusServer,
    user: Arc<nkeys::KeyPair>,
    jwt: String,
    pub admin: jetstream::Context,
}

impl BusFixture {
    pub async fn start(directory: PathBuf) -> Self {
        let trust = TrustChain::generate();
        let account = trust.box_root_public();
        let server = BusServer::start(BusOptions {
            directory: Some(directory),
            preload: vec![PreloadedAccount {
                public_key: account.clone(),
                signing_keys: vec![account.clone()],
            }],
            trust: Some(trust),
            ..Default::default()
        })
        .await
        .expect("real testkit NATS is required");
        enable_jetstream(&server, &account).await;
        let user = Arc::new(nkeys::KeyPair::new_user());
        let jwt = server
            .trust
            .user_jwt(&box_root_id(), &account, &user, unix_now());
        let key = user.clone();
        let client = async_nats::ConnectOptions::with_jwt(jwt.clone(), move |nonce| {
            let key = key.clone();
            async move { key.sign(&nonce).map_err(async_nats::AuthError::new) }
        })
        .connect(&server.url)
        .await
        .unwrap();
        Self {
            server,
            user,
            jwt,
            admin: jetstream::new(client),
        }
    }

    pub async fn create_event_stream(&self) -> Stream {
        let names = AccountNames::derive(ACCOUNT).unwrap();
        self.admin
            .create_stream(jetstream::stream::Config {
                name: names.streams().event.clone(),
                subjects: vec![names.event_binding()],
                ..Default::default()
            })
            .await
            .unwrap()
    }

    pub async fn start_credential_provider(
        &self,
        path: &Path,
        mut manifest: ModuleManifest,
    ) -> CredentialProvider {
        let ready = Arc::new(tokio::sync::Notify::new());
        let issues = Arc::new(AtomicUsize::new(0));
        let credential = FixtureCredential {
            user: self.user.clone(),
            jwt: self.jwt.clone(),
            url: self.server.url.clone(),
            ready: ready.clone(),
            issues: issues.clone(),
        };
        manifest
            .provides
            .retain(|role| matches!(role, ProviderRole::ManagementSurface { .. }));
        if let ProviderRole::ManagementSurface { operations, .. } = &mut manifest.provides[0] {
            *operations = ["ckbus.credential", "ckbus.nonce_sign"]
                .into_iter()
                .map(|name| ManagementOperation {
                    name: name.into(),
                    kind: ManagementOperationKind::Query,
                    description: None,
                })
                .collect();
        }
        let serve_path = path.to_path_buf();
        let provider = CredentialProvider {
            task: tokio::spawn(async move {
                subc_client_rs::ServeOptions::default()
                    .serve_with(&serve_path, manifest, credential)
                    .await
                    .unwrap();
            }),
            issues,
        };
        tokio::time::timeout(Duration::from_secs(20), ready.notified())
            .await
            .expect("ckbus credential stand-in registered");
        provider
    }
}

pub struct CredentialProvider {
    task: tokio::task::JoinHandle<()>,
    issues: Arc<AtomicUsize>,
}

impl CredentialProvider {
    pub fn issued_count(&self) -> usize {
        self.issues.load(Ordering::SeqCst)
    }
}

impl Drop for CredentialProvider {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct FixtureCredential {
    user: Arc<nkeys::KeyPair>,
    jwt: String,
    url: String,
    ready: Arc<tokio::sync::Notify>,
    issues: Arc<AtomicUsize>,
}

#[async_trait]
impl subc_client_rs::ModuleHandler for FixtureCredential {
    async fn on_hello_ack(&self, _: &subc_protocol::ModuleHelloAckBody) {
        self.ready.notify_one();
    }

    async fn handle(
        &self,
        _: subc_client_rs::RequestCtx,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        let body: Value = serde_json::from_slice(&body).unwrap();
        let result = match body["method"].as_str().unwrap() {
            "ckbus.credential" => {
                self.issues.fetch_add(1, Ordering::SeqCst);
                json!({
                    "jwt": self.jwt,
                    "exp": unix_now() + 900,
                    "credential_public": self.user.public_key(),
                    "acct": ACCOUNT,
                    "server_url": self.url,
                    "inbox_prefix": format!("_INBOX.{}", self.user.public_key()),
                })
            }
            "ckbus.nonce_sign" => {
                let nonce = STANDARD
                    .decode(body["params"]["nonce_b64"].as_str().unwrap())
                    .unwrap();
                json!({"signature_b64": STANDARD.encode(self.user.sign(&nonce).unwrap())})
            }
            // This rig has no hub. The hub event consumer asks anyway and
            // must back off quietly, as it does on a computer whose hub is
            // unreachable.
            "ckbus.hub_credential" => {
                return subc_client_rs::HandlerOutcome::Response(
                    json!({"error":{"code":"hub_unavailable","message":"this test rig has no hub"}})
                        .to_string()
                        .into_bytes(),
                );
            }
            other => panic!("unexpected credential operation: {other}"),
        };
        subc_client_rs::HandlerOutcome::Response(json!({"result":result}).to_string().into_bytes())
    }
}

async fn enable_jetstream(bus: &BusServer, account: &str) {
    let signer = bus.trust.signer.root(&signer_root_id());
    let claims = json!({
        "jti": "fixture", "iat": unix_now(), "iss": signer.pair.public_key(),
        "sub": account, "name": "fixture-account",
        "nats": {
            "type": "account", "version": 2,
            "limits": {
                "subs": -1, "data": -1, "payload": -1, "imports": -1, "exports": -1,
                "wildcards": true, "conn": -1, "leaf": -1, "mem_storage": -1,
                "disk_storage": -1, "streams": -1, "consumer": -1,
            },
            "signing_keys": [account], "default_permissions": {"pub": {}, "sub": {}},
        },
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"ed25519-nkey","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes())
    );
    let jwt = format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(signer.pair.sign(input.as_bytes()).unwrap())
    );
    let user = Arc::new(nkeys::KeyPair::new_user());
    let sys_jwt = bus
        .trust
        .user_jwt(&system_root_id(), &bus.system_account, &user, unix_now());
    let sys = async_nats::ConnectOptions::with_jwt(sys_jwt, move |nonce| {
        let user = user.clone();
        async move { user.sign(&nonce).map_err(async_nats::AuthError::new) }
    })
    .connect(&bus.url)
    .await
    .unwrap();
    let reply = sys
        .request("$SYS.REQ.CLAIMS.UPDATE", jwt.into())
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.payload).unwrap()["data"]["code"],
        200
    );
}
