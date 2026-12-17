use super::{check_without_fleet, Check, CheckPackage, PackageStatus, Value, CHECK};
use serde_json::json;

const FIRST_INSTALL: &[u8] =
    include_bytes!("../../../tests/fixtures/catalog-consumer-replaces-v1/first-install.json");
const UPDATE: &[u8] =
    include_bytes!("../../../tests/fixtures/catalog-consumer-replaces-v1/update.json");
const UPDATE_WITHOUT_CAPABILITY: &[u8] = include_bytes!(
    "../../../tests/fixtures/catalog-consumer-replaces-v1/update-without-capability.json"
);
const PRESENT_DEPENDENCY: &[u8] =
    include_bytes!("../../../tests/fixtures/catalog-consumer-replaces-v1/present-dependency.json");

fn request_params(sample: &[u8]) -> Value {
    let [exchange]: [Value; 1] = serde_json::from_slice(sample).unwrap();
    let bytes = exchange["request_bytes"].as_str().unwrap().as_bytes();
    let mut request: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(request["method"], CHECK);
    assert_eq!(request["params"]["review"], "compact/v2");
    request["params"].take()
}

fn single_package(check: &Check) -> &CheckPackage {
    let [entry] = check.packages.as_slice() else {
        panic!("expected one package, got {}", check.packages.len());
    };
    entry
}

#[test]
fn ento_update_decodes_the_replaced_pin_and_ignores_extra_members() {
    fn assert_update(params: Value) {
        let check: Check = serde_json::from_value(params).unwrap();
        let entry = single_package(&check);
        assert!(entry.status == PackageStatus::Added);
        assert_eq!(entry.pin.name, "@cortexkit/plugin-linear");
        assert_eq!(entry.pin.version(), "2.0.0");
        let pin = entry.replaces.as_ref().unwrap();
        assert_eq!(pin.name, "@cortexkit/plugin-linear");
        assert_eq!(pin.kind, "plugin");
        assert_eq!(pin.version(), "1.0.0");
        assert_eq!(
            pin.manifest_sha256,
            "2565814a081719a2f415ba9df825cc2823e98b850a0e33d7a501ae3672c8ab01"
        );
        assert_eq!(
            pin.archive_sha256,
            "214ed14ad0b6097454bf69da7191fdc2aaa3433ea49eff947b4b3e20fc3efb51"
        );
    }

    let mut params = request_params(UPDATE);
    assert_update(params.clone());
    let pin = &mut params["packages"][0]["replaces"];
    // The signed package entry carries metadata that must not affect the
    // identity and digests in the decoded pin.
    for (key, value) in pin.as_object_mut().unwrap() {
        if !matches!(
            key.as_str(),
            "name" | "kind" | "version" | "manifest_sha256" | "archive_sha256"
        ) {
            *value = json!({"ignored": true});
        }
    }
    assert_update(params);
}

#[test]
fn ento_first_install_has_no_replaces() {
    let check: Check = serde_json::from_value(request_params(FIRST_INSTALL)).unwrap();
    let entry = single_package(&check);
    assert!(entry.status == PackageStatus::Added);
    assert_eq!(entry.pin.name, "@cortexkit/plugin-base-skills");
    assert!(entry.replaces.is_none());
}

#[test]
fn ento_update_without_capability_has_no_replaces() {
    let check: Check = serde_json::from_value(request_params(UPDATE_WITHOUT_CAPABILITY)).unwrap();
    let entry = single_package(&check);
    assert!(entry.status == PackageStatus::Added);
    assert_eq!(entry.pin.name, "@cortexkit/plugin-linear");
    assert_eq!(entry.pin.version(), "2.0.0");
    assert!(entry.replaces.is_none());
}

#[test]
fn ento_present_dependency_is_not_an_added_package() {
    let check: Check = serde_json::from_value(request_params(PRESENT_DEPENDENCY)).unwrap();
    let [dependency, added] = check.packages.as_slice() else {
        panic!("expected two packages, got {}", check.packages.len());
    };
    assert_eq!(dependency.pin.name, "@cortexkit/plugin-base-skills");
    assert!(dependency.status == PackageStatus::Present);
    assert!(dependency.replaces.is_none());
    assert_eq!(added.pin.name, "@cortexkit/plugin-dependent");
    assert!(added.status == PackageStatus::Added);
    assert!(added.replaces.is_none());
}

#[tokio::test]
async fn ento_replaces_requires_an_added_entry_of_the_same_name_and_kind() {
    for (field, value) in [
        ("status", "present"),
        ("name", "@cortexkit/plugin-other"),
        ("kind", "flow"),
    ] {
        let mut params = request_params(UPDATE);
        let entry = &mut params["packages"][0];
        let target = if field == "status" {
            entry
        } else {
            &mut entry["replaces"]
        };
        target[field] = json!(value);
        let reply = check_without_fleet(CHECK, &params, &|method: &'static str, _: Value| {
            panic!("invalid replaces ({field}) must not trigger {method}")
        })
        .await;
        assert_eq!(reply["error"]["code"], "invalid_params", "{field}: {reply}");
        assert_eq!(
            reply["error"]["message"],
            "replaces must pin the same package and kind on an added entry",
            "{field}: {reply}"
        );
    }
}
