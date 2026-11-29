use avm_contract_inspector::compare::compare;
use serde_json::{Value, json};
fn report() -> Value {
    serde_json::from_str(include_str!("../evidence/offline-report.json")).unwrap()
}
#[test]
fn ignores_clock_and_transport_but_preserves_exact_balance_changes() {
    let before = report();
    let mut after = before.clone();
    after["source"] = json!({"mode":"different","inspected_at_unix":0});
    assert_eq!(compare(&before, &after).unwrap()["status"], "unchanged");
    after["account"]["balances"]["2"] = json!(u128::MAX.to_string());
    let diff = compare(&before, &after).unwrap();
    assert_eq!(diff["changes"].as_array().unwrap().len(), 1);
    assert_eq!(diff["changes"][0]["path"], "/account/balances/2");
    assert_eq!(diff["changes"][0]["after"], u128::MAX.to_string());
}
#[test]
fn tracks_missing_null_arrays_and_escaped_paths() {
    let mut before = report();
    before["state_schema"]["extra/~"] = Value::Null;
    let mut after = before.clone();
    after["state_schema"]
        .as_object_mut()
        .unwrap()
        .remove("extra/~");
    after["state_schema"]["items"] = json!(["one"]);
    let changes = compare(&before, &after).unwrap()["changes"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(changes[0]["path"], "/state_schema/extra~1~0");
    assert_eq!(changes[0]["before_present"], true);
    assert_eq!(changes[0]["after_present"], false);
    assert_eq!(changes[1]["before_present"], false);
    assert_eq!(changes[1]["after"], json!(["one"]));
}
#[test]
fn rejects_wrong_identity_format_and_incomplete_reports() {
    let before = report();
    for key in [
        "format",
        "address",
        "account",
        "code",
        "artifacts",
        "state_schema",
        "verdict",
        "verdict_scope",
    ] {
        let mut after = before.clone();
        after.as_object_mut().unwrap().remove(key);
        assert!(compare(&before, &after).is_err(), "{key}");
    }
    let mut after = before.clone();
    after["address"] = json!(format!("{}:{}", "0".repeat(64), "1".repeat(64)));
    after["account"]["account_id"] = json!("1".repeat(64));
    assert!(compare(&before, &after).is_err());
}
#[test]
fn cli_comparison_exit_codes_and_json() {
    let path = std::env::temp_dir().join(format!("avm-compare-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let before = report();
    let mut after = before.clone();
    after["account"]["state"] = json!("frozen");
    let a = path.join("before.json");
    let b = path.join("after.json");
    std::fs::write(&a, before.to_string()).unwrap();
    std::fs::write(&b, after.to_string()).unwrap();
    let run = |b: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_avm-contract-inspector"))
            .args(["compare", "--before"])
            .arg(&a)
            .arg("--after")
            .arg(b)
            .arg("--json")
            .output()
            .unwrap()
    };
    assert_eq!(run(&a).status.code(), Some(0));
    let output = run(&b);
    assert_eq!(output.status.code(), Some(2));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["changes"][0]["path"], "/account/state");
    std::fs::write(&b, "{}").unwrap();
    assert_eq!(run(&b).status.code(), Some(1));
    std::fs::remove_dir_all(path).unwrap();
}
