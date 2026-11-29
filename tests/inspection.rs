use avm_contract_inspector::{
    Artifacts, add_initial_deployment, inspect,
    schema::{Schema, decode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
const ADDRESS: &str = "0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407:0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407";
fn artifacts() -> Artifacts {
    Artifacts {
        wasm: include_bytes!("../examples/attestation-artifacts/contract.wasm").to_vec(),
        acab: include_bytes!("../examples/attestation-artifacts/contract.acab").to_vec(),
        descriptor: include_bytes!("../examples/attestation-artifacts/contract.descriptor")
            .to_vec(),
    }
}
fn snapshot() -> Value {
    serde_json::from_str(include_str!("../examples/account.json")).unwrap()
}
fn schema() -> Schema {
    serde_json::from_str(include_str!("../examples/attestation-schema.json")).unwrap()
}
fn events() -> Value {
    serde_json::from_str(include_str!("../examples/init-events.json")).unwrap()
}
#[test]
fn authentic_artifacts_and_historical_selection_match() {
    let a = artifacts();
    let mut report = inspect(ADDRESS, &snapshot(), &a, Some(&schema())).unwrap();
    assert_eq!(report["verdict"], "match");
    assert_eq!(report["account"]["data_hash_verified"], true);
    assert_eq!(
        report["state_schema"]["result"]["fields"]["attestation_ids"][0],
        "dfc689234e50358bd337a70ee7183007725bfe68ad7633ee01a0db9f5150bc09"
    );
    add_initial_deployment(&mut report, &events(), &a).unwrap();
    assert_eq!(
        report["initial_deployment"]["observations"][0]["wasm_and_descriptor_match_initial_selection"],
        true
    );
    assert_eq!(report["abi_verification"], "local_fingerprint_only");
}
#[test]
fn changed_wasm_reports_mismatch() {
    let mut a = artifacts();
    a.wasm.push(0);
    let report = inspect(ADDRESS, &snapshot(), &a, None).unwrap();
    assert_eq!(report["verdict"], "mismatch");
}
#[test]
fn changed_descriptor_is_detected_in_historical_selection() {
    let mut a = artifacts();
    a.descriptor[0] ^= 1;
    let mut report = inspect(ADDRESS, &snapshot(), &a, None).unwrap();
    add_initial_deployment(&mut report, &events(), &a).unwrap();
    assert_eq!(report["code"]["matches"], true);
    assert_eq!(
        report["initial_deployment"]["observations"][0]["wasm_and_descriptor_match_initial_selection"],
        false
    );
}
#[test]
fn corrupted_state_cannot_be_decoded_as_valid() {
    let mut snapshot = snapshot();
    let mut raw = STANDARD.decode(snapshot["boc"].as_str().unwrap()).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    snapshot["boc"] = json!(STANDARD.encode(raw));
    assert!(
        inspect(ADDRESS, &snapshot, &artifacts(), Some(&schema()))
            .unwrap_err()
            .contains("hash mismatch")
    );
}
#[test]
fn rejects_different_account_and_wrong_schema_binding() {
    let different = format!("{}:{}", "0".repeat(64), "1".repeat(64));
    assert!(inspect(&different, &snapshot(), &artifacts(), None).is_err());
    let mut schema = schema();
    schema.expected_code_hash = Some("00".repeat(32));
    let report = inspect(ADDRESS, &snapshot(), &artifacts(), Some(&schema)).unwrap();
    assert_eq!(report["verdict"], "mismatch");
    assert_eq!(report["state_schema"]["status"], "failed");
}
#[test]
fn rejects_unrelated_or_duplicated_event_fields() {
    let mut e = events();
    e["data"]["blockchain"]["avm_events"]["edges"][0]["node"]["src_dapp_id"] =
        json!("0".repeat(64));
    let mut report = inspect(ADDRESS, &snapshot(), &artifacts(), None).unwrap();
    assert!(add_initial_deployment(&mut report, &e, &artifacts()).is_err());
    let mut e = events();
    let fields = e["data"]["blockchain"]["avm_events"]["edges"][0]["node"]["fields"]
        .as_array_mut()
        .unwrap();
    fields.push(fields[0].clone());
    assert!(add_initial_deployment(&mut report, &e, &artifacts()).is_err());
}
#[test]
fn schema_preserves_u128_and_rejects_unconsumed_bytes() {
    let schema:Schema=serde_json::from_value(json!({"version":1,"name":"amount","fields":[{"name":"amount","layout":{"type":"uint","bits":128}}]})).unwrap();
    let report = decode(&schema, &u128::MAX.to_le_bytes(), "").unwrap();
    assert_eq!(report["fields"]["amount"], u128::MAX.to_string());
    let mut bytes = u128::MAX.to_le_bytes().to_vec();
    bytes.push(0);
    assert!(decode(&schema, &bytes, "").is_err());
}
#[test]
fn schema_checks_array_prefix_bool_and_utf8() {
    let schema:Schema=serde_json::from_value(json!({"version":1,"name":"rows","fields":[{"name":"enabled","layout":{"type":"bool"}},{"name":"values","layout":{"type":"array","length":{"mode":"prefix","bits":8,"max":2},"item":{"type":"uint","bits":16}}}]})).unwrap();
    let report = decode(&schema, &[1, 2, 7, 0, 8, 0], "").unwrap();
    assert_eq!(report["fields"]["values"], json!(["7", "8"]));
    assert!(decode(&schema, &[2, 0], "").is_err());
    assert!(decode(&schema, &[1, 3], "").is_err());
    let text:Schema=serde_json::from_value(json!({"version":1,"name":"text","fields":[{"name":"text","layout":{"type":"text","length":1}}]})).unwrap();
    assert!(decode(&text, &[255], "").is_err());
}
#[test]
fn schema_rejects_duplicate_fields_and_partial_array_items() {
    let schema:Schema=serde_json::from_value(json!({"version":1,"name":"bad","fields":[{"name":"same","layout":{"type":"bool"}},{"name":"same","layout":{"type":"bool"}}]})).unwrap();
    assert!(decode(&schema, &[0, 0], "").is_err());
    let schema:Schema=serde_json::from_value(json!({"version":1,"name":"bad","fields":[{"name":"ids","layout":{"type":"array","length":{"mode":"remaining"},"item":{"type":"bytes","length":32}}}]})).unwrap();
    assert!(decode(&schema, &[0; 33], "").is_err());
}
#[test]
fn cli_offline_entrypoint_has_json_and_distinct_exit_codes() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_avm-contract-inspector"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "inspect",
            "--address",
            ADDRESS,
            "--artifacts",
            "examples/attestation-artifacts",
            "--snapshot",
            "examples/account.json",
            "--schema",
            "examples/attestation-schema.json",
            "--events",
            "examples/init-events.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["source"]["mode"], "offline_snapshot");
    let error = std::process::Command::new(env!("CARGO_BIN_EXE_avm-contract-inspector"))
        .args(["inspect", "--address", "bad", "--artifacts", "."])
        .output()
        .unwrap();
    assert_eq!(error.status.code(), Some(1));
}

#[test]
fn cli_returns_two_for_a_schema_bound_to_different_code() {
    let path = std::env::temp_dir().join(format!(
        "inspector-wrong-schema-{}.json",
        std::process::id()
    ));
    let mut value: Value =
        serde_json::from_str(include_str!("../examples/attestation-schema.json")).unwrap();
    value["expected_code_hash"] = json!("00".repeat(32));
    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_avm-contract-inspector"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "inspect",
            "--address",
            ADDRESS,
            "--artifacts",
            "examples/attestation-artifacts",
            "--snapshot",
            "examples/account.json",
            "--json",
            "--schema",
        ])
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["state_schema"]["status"], "failed");
}
