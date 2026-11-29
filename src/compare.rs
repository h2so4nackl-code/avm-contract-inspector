//! Compare saved Inspector reports. This does not authenticate their origin.
use serde_json::{Map, Value, json};

fn validate(report: &Value) -> Result<String, String> {
    if report["format"] != "avm-contract-inspector/v1" {
        return Err("unsupported or missing report format".into());
    }
    let address = super::address(report["address"].as_str().ok_or("missing report address")?)?;
    for key in ["account", "code", "artifacts", "state_schema"] {
        if !report[key].is_object() {
            return Err(format!("missing or invalid report section: {key}"));
        }
    }
    if !matches!(report["verdict"].as_str(), Some("match" | "mismatch")) {
        return Err("missing or invalid report verdict".into());
    }
    if report["verdict_scope"] != "active_account_wasm_and_optional_state_schema" {
        return Err("unsupported or missing verdict scope".into());
    }
    if report["account"]["account_id"] != address.split_once(':').unwrap().1 {
        return Err("report account ID differs from report address".into());
    }
    Ok(address)
}

fn walk(path: &str, before: Option<&Value>, after: Option<&Value>, changes: &mut Vec<Value>) {
    if before == after {
        return;
    }
    if let (Some(Value::Object(a)), Some(Value::Object(b))) = (before, after) {
        let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
        for key in keys {
            let escaped = key.replace('~', "~0").replace('/', "~1");
            walk(
                &format!("{path}/{escaped}"),
                a.get(key),
                b.get(key),
                changes,
            );
        }
    } else {
        changes.push(json!({"path":path,"before_present":before.is_some(),"after_present":after.is_some(),"before":before,"after":after}));
    }
}

pub fn compare(before: &Value, after: &Value) -> Result<Value, String> {
    let address = validate(before)?;
    if validate(after)? != address {
        return Err("reports refer to different addresses".into());
    }
    // Source, clock and transport metadata are intentionally excluded.
    let sections = [
        "verdict",
        "verdict_scope",
        "account",
        "code",
        "artifacts",
        "state_schema",
        "initial_deployment",
        "abi_verification",
        "current_descriptor_verification",
    ];
    let project = |report: &Value| -> Value {
        Value::Object(
            sections
                .iter()
                .filter_map(|key| {
                    report
                        .get(*key)
                        .map(|value| ((*key).to_owned(), value.clone()))
                })
                .collect::<Map<_, _>>(),
        )
    };
    let mut changes = Vec::new();
    walk(
        "",
        Some(&project(before)),
        Some(&project(after)),
        &mut changes,
    );
    Ok(
        json!({"format":"avm-contract-inspector/comparison-v1","address":address,
        "status":if changes.is_empty(){"unchanged"}else{"changed"},
        "scope":"saved_report_content_without_source_metadata",
        "authentication":"input_reports_not_reverified", "changes":changes}),
    )
}
