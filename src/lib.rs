#![forbid(unsafe_code)]
pub mod compare;
pub mod schema;
use avm_shellnet_explorer::decode_account;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const READER: &str = "https://shellnet.ackinacki.org";
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub fn address(value: &str) -> Result<String, String> {
    let value = value.to_ascii_lowercase();
    if value.len() != 129
        || value.as_bytes()[64] != b':'
        || !value
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 64 || b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("address must be dapp_id:account_id with 64 hex digits per component".into());
    }
    Ok(value)
}
pub fn fingerprint(bytes: &[u8]) -> Value {
    json!({"bytes":bytes.len(),"blake3":blake3::hash(bytes).to_hex().to_string(),"sha256":hex::encode(Sha256::digest(bytes))})
}
pub struct Artifacts {
    pub wasm: Vec<u8>,
    pub acab: Vec<u8>,
    pub descriptor: Vec<u8>,
}

pub fn inspect(
    requested: &str,
    snapshot: &Value,
    artifacts: &Artifacts,
    state_schema: Option<&schema::Schema>,
) -> Result<Value, String> {
    let requested = address(requested)?;
    if !artifacts.wasm.starts_with(b"\0asm\x01\0\0\0") {
        return Err("contract.wasm lacks the WebAssembly v1 header".into());
    }
    if !artifacts.acab.starts_with(b"ACAB") {
        return Err("contract.acab lacks the ACAB header".into());
    }
    if artifacts.descriptor.is_empty() {
        return Err("contract.descriptor is empty".into());
    }
    let account = decode_account(snapshot)?;
    if account["account_id"] != requested.split_once(':').unwrap().1 {
        return Err("snapshot account ID differs from the requested address".into());
    }
    let wasm = fingerprint(&artifacts.wasm);
    let acab = fingerprint(&artifacts.acab);
    let descriptor = fingerprint(&artifacts.descriptor);
    let code_matches = account["code_hash"] == wasm["blake3"];
    let schema_result = if let Some(schema) = state_schema {
        let raw = STANDARD
            .decode(snapshot["boc"].as_str().ok_or("missing boc")?)
            .map_err(|_| "invalid boc")?;
        let length = account["data_bytes"]
            .as_u64()
            .ok_or("missing decoded data size")? as usize;
        // The shared strict decoder already validated that data is the final field.
        let data = raw
            .get(raw.len().checked_sub(length).ok_or("invalid data length")?..)
            .ok_or("invalid state range")?;
        match schema::decode(schema, data, account["code_hash"].as_str().unwrap_or("")) {
            Ok(value) => json!({"status":"decoded","result":value}),
            Err(error) => json!({"status":"failed","error":error}),
        }
    } else {
        json!({"status":"not_requested"})
    };
    let matches =
        code_matches && account["state"] == "active" && schema_result["status"] != "failed";
    Ok(
        json!({"format":"avm-contract-inspector/v1","address":requested,
        "verdict":if matches{"match"}else{"mismatch"},"verdict_scope":"active_account_wasm_and_optional_state_schema","account":account,
        "code":{"matches":code_matches,"local_blake3":wasm["blake3"],"observed_blake3":account["code_hash"]},
        "artifacts":{"wasm":wasm,"acab":acab,"descriptor":descriptor},"state_schema":schema_result,
        "abi_verification":"local_fingerprint_only","current_descriptor_verification":"not_exposed_by_account_readback"}),
    )
}

pub fn add_initial_deployment(
    report: &mut Value,
    events: &Value,
    artifacts: &Artifacts,
) -> Result<(), String> {
    let rows = events
        .pointer("/data/blockchain/avm_events/edges")
        .and_then(Value::as_array)
        .ok_or("missing initialization event page")?;
    if events.get("errors").is_some() {
        return Err("initialization event query returned errors".into());
    }
    let more = events
        .pointer("/data/blockchain/avm_events/pageInfo/hasPreviousPage")
        .and_then(Value::as_bool)
        .ok_or("missing initialization pagination information")?;
    let (dapp, account) = report["address"]
        .as_str()
        .ok_or("missing report address")?
        .split_once(':')
        .unwrap();
    let mut matches = Vec::new();
    for row in rows {
        let node = &row["node"];
        if node["src_dapp_id"] != dapp
            || node["src_account"] != account
            || node["event_name"] != "avm.account.init"
        {
            return Err(
                "initialization query returned an event for another account or event name".into(),
            );
        }
        let fields = node["fields"]
            .as_array()
            .ok_or("invalid initialization fields")?;
        let mut values = std::collections::BTreeMap::new();
        for field in fields {
            let key = field["name"].as_str().ok_or("invalid event field name")?;
            let value = field["value"].as_str().ok_or("invalid event field value")?;
            if values.insert(key, value).is_some() {
                return Err("duplicate initialization event field".into());
            }
        }
        let package = hex::decode(values.get("package").ok_or("missing package ID")?)
            .map_err(|_| "invalid package ID")?;
        let selected = values
            .get("selected_code")
            .ok_or("missing selected code ID")?;
        if package.len() != 32
            || hex::decode(selected)
                .map_err(|_| "invalid selected code ID")?
                .len()
                != 32
        {
            return Err("initialization identities must be 32 bytes".into());
        }
        let mut preimage = b"AVM_CODE_SELECTION".to_vec();
        preimage.extend(&package);
        preimage.extend(blake3::hash(&artifacts.wasm).as_bytes());
        preimage.extend(blake3::hash(&artifacts.descriptor).as_bytes());
        let computed = blake3::hash(&preimage).to_hex().to_string();
        matches.push(json!({"package_id":hex::encode(package),"observed_selected_code_id":selected,
            "computed_selected_code_id":computed,"wasm_and_descriptor_match_initial_selection":computed==selected.to_ascii_lowercase(),
            "block_id":node["block_id"],"transaction_hash":node["tx_hash"],"block_time":node["time"]}));
    }
    report["initial_deployment"] = json!({"scope":"historical_initialization_events","earlier_events_available":more,"observations":matches});
    Ok(())
}
