use super::{blobs, chunk, Refusal};
use plexus_core::jcs::sha256_hex;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path};

pub(in crate::catalog_consumer) const GUIDE_PATH: &str = "skills/guide/SKILL.md";
pub(in crate::catalog_consumer) const GUIDE: &[u8] =
    b"---\nname: guide\ndescription: Review issues.\n---\n\n# Linear\nReview issues.\n";

#[derive(Clone)]
pub(in crate::catalog_consumer) struct SignedFolder {
    pub pin: Value,
    pub members: BTreeMap<String, Vec<u8>>,
}

impl SignedFolder {
    pub fn from_dir(dir: &Path) -> Self {
        fn read(dir: &Path, root: &Path, members: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    read(&path, root, members);
                } else if path.file_name().unwrap() != "expected.json" {
                    // Archive member paths always use `/`, whatever the
                    // host's separator, as `ck.json` names them.
                    let member = path
                        .strip_prefix(root)
                        .unwrap()
                        .components()
                        .map(|part| part.as_os_str().to_str().unwrap())
                        .collect::<Vec<_>>()
                        .join("/");
                    members.insert(member, fs::read(&path).unwrap());
                }
            }
        }
        let mut members = BTreeMap::new();
        read(dir, dir, &mut members);
        Self::from_members(members)
    }

    pub fn from_members(members: BTreeMap<String, Vec<u8>>) -> Self {
        let ck: Value = serde_json::from_slice(&members["ck.json"]).unwrap();
        let pin = json!({
            "name":ck["name"], "version":ck["version"], "kind":"plugin",
            "manifest_sha256":sha256_hex(&members["ck.json"]),
            // The fake peer serves an unpacked archive. Pin the entire member set
            // so two fixtures with one shared file still get distinct lookups.
            "archive_sha256":sha256_hex(&serde_json::to_vec(&members).unwrap()),
        });
        Self { pin, members }
    }

    pub fn assemble(mut ck: Value, mut members: BTreeMap<String, Vec<u8>>) -> Self {
        ck["files"] = json!(members
            .iter()
            .map(|(path, bytes)| json!({
                "path":path, "sha256":sha256_hex(bytes), "bytes":bytes.len(),
            }))
            .collect::<Vec<_>>());
        members.insert("ck.json".into(), serde_json::to_vec(&ck).unwrap());
        Self::from_members(members)
    }

    pub fn plugin(
        name: &str,
        version: &str,
        title: &str,
        server: Option<Value>,
        edit: impl FnOnce(&mut Value),
    ) -> Self {
        let slug = name.split_once("/plugin-").unwrap().1;
        let mut ck = json!({
            "schema":"ck-package/v1", "name":name, "kind":"plugin", "version":version,
            "title":title, "summary":"Review issues.", "license":"MIT", "source":"https://example.test/",
            "requires":{"capabilities":[],"packages":{}}, "body":{"skills":[], "flows":[]},
        });
        let mut members = BTreeMap::from([(
            "plugin.json".into(),
            json!({
                "$schema":"https://agent-plugins.org/schemas/1.1.0/plugin.schema.json", "name":slug,
            })
            .to_string()
            .into_bytes(),
        )]);
        if let Some(server) = server {
            let tag = cortexkit_role_tool_provider::plugin_capability_tag(name, 1).unwrap();
            ck["body"]["capability"] = json!({"tag":tag,"guide":GUIDE_PATH});
            members.insert(GUIDE_PATH.into(), GUIDE.to_vec());
            members.insert(
                "mcp.json".into(),
                json!({
                    "$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json",
                    "mcpServers":{(slug):server},
                })
                .to_string()
                .into_bytes(),
            );
        }
        edit(&mut ck);
        Self::assemble(ck, members)
    }

    pub fn server(url: &Value, auth: Value, tools: Value) -> Value {
        json!({"type":"streamable-http","url":url,"extensions":{"io.cortexkit":{"auth":auth,"tools":tools}}})
    }

    pub fn read(&self, method: &str, params: &Value) -> Result<Value, Refusal> {
        let path = match method {
            "catalog.read_blob" => {
                assert_eq!(params["sha256"], self.pin["manifest_sha256"]);
                "ck.json"
            }
            "catalog.read_member" => {
                assert_eq!(params["archive_sha256"], self.pin["archive_sha256"]);
                params["path"].as_str().unwrap()
            }
            _ => panic!("unexpected method {method}"),
        };
        let bytes = self.members.get(path).ok_or_else(|| {
            Refusal::new(
                "catalog_read_failed",
                format!("test peer has no member {path}"),
            )
        })?;
        Ok(chunk(
            bytes,
            params["offset"].as_u64().unwrap_or(0) as usize,
            params["length"].as_u64().unwrap_or(1024 * 1024) as usize,
        ))
    }
}

pub(super) struct Folders<'a>(pub &'a [&'a SignedFolder]);

/// Turn the common manifest test template into the subset a package can declare.
pub(in crate::catalog_consumer) fn overrides(template: &Value) -> Value {
    let tools: serde_json::Map<_, _> = template["actions_baseline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| {
            let name = action["name"].as_str().unwrap().to_owned();
            let mut policy: serde_json::Map<_, _> = [
                "risk",
                "ask_first",
                "transient_preview",
                "targets",
                "words",
                "returns_credentials",
            ]
            .into_iter()
            .filter_map(|field| {
                action
                    .get(field)
                    .filter(|v| !v.is_null())
                    .map(|value| (field.to_owned(), value.clone()))
            })
            .collect();
            if template["tools"] != "from_server"
                && policy.get("ask_first").and_then(Value::as_bool) == Some(false)
            {
                policy.remove("ask_first");
            }
            (name, Value::Object(policy))
        })
        .collect();
    Value::Object(tools)
}

impl blobs::CatalogPeer for Folders<'_> {
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, Refusal> {
        let folder = self
            .0
            .iter()
            .find(|folder| match method {
                "catalog.read_blob" => folder.pin["manifest_sha256"] == params["sha256"],
                "catalog.read_member" => folder.pin["archive_sha256"] == params["archive_sha256"],
                _ => panic!("unexpected method {method}"),
            })
            .ok_or_else(|| Refusal::new("catalog_read_failed", "test peer has no matching file"))?;
        folder.read(method, &params)
    }
}
