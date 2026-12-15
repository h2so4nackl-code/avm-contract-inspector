use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command};

#[test]
fn cli_replays_bundle_after_clearing_path_and_separates_missing_from_mismatch() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture = root.join("evidence/live");
    let temp = std::env::temp_dir().join(format!("avm-replay-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let cleanup = Cleanup(temp);
    let temp = &cleanup.0;
    for file in ["account.json", "report.json", "init-events.json"] {
        fs::copy(fixture.join(file), temp.join(file)).unwrap();
    }
    let report_path = temp.join("report.json");
    let report: Value = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    let address = report["address"].as_str().unwrap();
    let run = |account: &str, with_schema, flags: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_avm-contract-inspector"));
        cmd.env("PATH", "")
            .args(["verify-bundle", "--bundle"])
            .arg(temp)
            .args(["--address", account, "--artifacts"])
            .arg(root.join("examples/attestation-artifacts"))
            .arg("--json");
        if with_schema {
            cmd.arg("--schema")
                .arg(root.join("examples/attestation-schema.json"));
        }
        let output = cmd.args(flags).output().unwrap();
        let body = serde_json::from_slice::<Value>(&output.stdout).ok();
        (
            output.status.code(),
            body,
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    };
    let (code, body, _) = run(address, true, &[]);
    assert_eq!(code, Some(0));
    let body = body.unwrap();
    assert_eq!(body["status"], "report_reproduced");
    assert_eq!(body["recomputed_inspection_verdict"], "match");
    assert_eq!(
        body["initial_deployment_replay"],
        "recomputed_from_supplied_page"
    );
    assert_eq!(body["changes"], json!([]));

    let pin = report["code"]["observed_blake3"].as_str().unwrap();
    let strict = ["--expected-code-blake3", pin, "--require-initial-selection"];
    let (code, body, _) = run(address, true, &strict);
    assert_eq!(code, Some(0));
    assert_eq!(body.unwrap()["policy"]["status"], "pass");

    let (code, body, _) = run(address, true, &["--expected-code-blake3", &"ab".repeat(32)]);
    assert_eq!(code, Some(2));
    let body = body.unwrap();
    assert_eq!(body["status"], "report_reproduced");
    assert_eq!(body["policy"]["active_code_pin"], "mismatch");
    assert_eq!(
        run(address, true, &["--expected-code-blake3", "nope"]).0,
        Some(1)
    );

    let event_path = temp.join("init-events.json");
    let mut partial: Value = serde_json::from_slice(&fs::read(&event_path).unwrap()).unwrap();
    partial["data"]["blockchain"]["avm_events"]["pageInfo"]["hasPreviousPage"] = json!(true);
    let mut partial_report = report.clone();
    partial_report["initial_deployment"]["earlier_events_available"] = json!(true);
    fs::write(&event_path, partial.to_string()).unwrap();
    fs::write(&report_path, partial_report.to_string()).unwrap();
    assert_eq!(run(address, true, &[]).0, Some(0));
    let (code, body, _) = run(address, true, &strict);
    assert_eq!(code, Some(2));
    let body = body.unwrap();
    assert_eq!(body["status"], "report_reproduced");
    assert_eq!(body["policy"]["initial_selections"], "incomplete");

    fs::write(&report_path, report.to_string()).unwrap();
    fs::remove_file(temp.join("init-events.json")).unwrap();
    let (code, body, _) = run(address, true, &[]);
    assert_eq!(code, Some(2));
    assert_eq!(body.unwrap()["status"], "incomplete_evidence");
    let (code, body, _) = run(address, true, &strict);
    assert_eq!(code, Some(2));
    assert_eq!(body.unwrap()["policy"]["initial_selections"], "incomplete");

    let mut changed = report.clone();
    changed["account"]["balances"]["2"] = json!(u128::MAX.to_string());
    fs::write(&report_path, changed.to_string()).unwrap();
    let (code, body, _) = run(address, true, &[]);
    assert_eq!(code, Some(2));
    let body = body.unwrap();
    assert_eq!(body["status"], "report_mismatch");
    assert_eq!(body["changes"][0]["path"], "/account/balances/2");

    let (code, _, error) = run(address, false, &[]);
    assert_eq!(code, Some(1));
    assert!(error.contains("provide a state layout"));
    let wrong = format!("{}:{}", "a".repeat(64), address.split_once(':').unwrap().1);
    let (code, _, error) = run(&wrong, true, &[]);
    assert_eq!(code, Some(1));
    assert!(error.contains("different addresses"));

    fs::write(temp.join("account.json"), b"{\"boc\":\"not base64!\"}").unwrap();
    assert_eq!(run(address, true, &[]).0, Some(1));
}
