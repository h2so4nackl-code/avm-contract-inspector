#![forbid(unsafe_code)]
use avm_contract_inspector::{
    Artifacts, MAX_FILE_BYTES, READER, add_initial_deployment, address, inspect, schema::Schema,
};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Parser)]
#[command(
    version,
    about = "Compare local AVM artifacts and decode verified Shellnet state"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
#[derive(Subcommand)]
enum Commands {
    /// Compare two saved reports without network access. Exit 2 means changed.
    Compare {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Recompute a report from its saved account/events and supplied artifacts, without network.
    VerifyBundle {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        address: String,
        #[arg(long)]
        artifacts: PathBuf,
        #[arg(long)]
        schema: Option<PathBuf>,
        /// Require that the replayed active WASM equals this independent BLAKE3 pin.
        #[arg(long)]
        expected_code_blake3: Option<String>,
        /// Require a nonempty, complete supplied init page and all selections to match.
        #[arg(long)]
        require_initial_selection: bool,
        #[arg(long)]
        json: bool,
    },
    Inspect {
        #[arg(long)]
        address: String,
        #[arg(long)]
        artifacts: PathBuf,
        /// Raw /v2/account JSON. Omit to read live Shellnet.
        #[arg(long)]
        snapshot: Option<PathBuf>,
        /// Raw GraphQL initialization-event JSON. Defaults to a live read in live mode.
        #[arg(long)]
        events: Option<PathBuf>,
        #[arg(long)]
        schema: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        /// Write snapshots and report to a new directory.
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },
}
fn read(path: &Path) -> Result<Vec<u8>> {
    if !path.metadata()?.is_file() {
        return Err("input must be a regular file".into());
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The metadata check may race with a path replacement. Never block on a FIFO.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("input must be a regular file".into());
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err("input exceeds 16 MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("input exceeds 16 MiB".into());
    }
    Ok(bytes)
}
fn fetch(url: &str, body: Option<Value>) -> Result<Value> {
    let mut command = Command::new("curl");
    command.args([
        "--disable",
        "--globoff",
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "30",
        "--max-filesize",
        "16777216",
        url,
    ]);
    if let Some(body) = body {
        command.args([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            &body.to_string(),
        ]);
    }
    let output = command
        .output()
        .map_err(|_| "curl is required for live reads")?;
    if !output.status.success() {
        return Err(format!(
            "Shellnet read failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}
fn write_new(dir: &Path, name: &str, value: &Value) -> Result<()> {
    let mut file = File::options()
        .write(true)
        .create_new(true)
        .open(dir.join(name))?;
    serde_json::to_writer_pretty(&mut file, value)?;
    writeln!(file)?;
    Ok(())
}
fn read_artifacts(directory: &Path) -> Result<Artifacts> {
    Ok(Artifacts {
        wasm: read(&directory.join("contract.wasm"))?,
        acab: read(&directory.join("contract.acab"))?,
        descriptor: read(&directory.join("contract.descriptor"))?,
    })
}

fn read_schema(path: Option<&Path>) -> Result<Option<Schema>> {
    path.map(|p| read(p).and_then(|b| Ok(serde_json::from_slice(&b)?)))
        .transpose()
}

fn verify_bundle(
    bundle: &Path,
    requested: &str,
    directory: &Path,
    schema_path: Option<&Path>,
    expected_code_blake3: Option<&str>,
    require_initial_selection: bool,
    output_json: bool,
) -> Result<u8> {
    let code_pin = expected_code_blake3.map(str::to_ascii_lowercase);
    if code_pin
        .as_ref()
        .is_some_and(|pin| pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("expected code BLAKE3 pin must be 64 hexadecimal characters".into());
    }
    let requested = address(requested)?;
    let saved: Value = serde_json::from_slice(&read(&bundle.join("report.json"))?)?;
    let snapshot: Value = serde_json::from_slice(&read(&bundle.join("account.json"))?)?;
    let artifacts = read_artifacts(directory)?;
    let schema = read_schema(schema_path)?;
    let needs_schema = match saved["state_schema"]["status"].as_str() {
        Some("not_requested") => false,
        Some("decoded" | "failed") => true,
        _ => return Err("invalid or missing saved state schema status".into()),
    };
    if needs_schema != schema.is_some() {
        return Err("provide a state layout if and only if the saved inspection used one".into());
    }
    let mut reproduced = inspect(&requested, &snapshot, &artifacts, schema.as_ref())?;
    let events_path = bundle.join("init-events.json");
    let event_bytes = match events_path.metadata() {
        Ok(_) => Some(read(&events_path)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let section = if let Some(bytes) = event_bytes {
        let events: Value = serde_json::from_slice(&bytes)?;
        add_initial_deployment(&mut reproduced, &events, &artifacts)?;
        "recomputed_from_supplied_page"
    } else if saved["initial_deployment"] == json!({"status":"not_requested"}) {
        reproduced["initial_deployment"] = json!({"status":"not_requested"});
        "not_requested_in_saved_report"
    } else {
        "no_event_snapshot"
    };
    let mut saved_projection = saved.clone();
    if section == "no_event_snapshot" {
        // The account report can still be reproduced. Do not treat omitted
        // historical evidence as equal or as proof of a historical mismatch.
        saved_projection
            .as_object_mut()
            .ok_or("invalid saved report")?
            .remove("initial_deployment");
    }
    let comparison = avm_contract_inspector::compare::compare(&saved_projection, &reproduced)?;
    let result = if comparison["status"] == "changed" {
        "report_mismatch"
    } else if section == "no_event_snapshot" {
        "incomplete_evidence"
    } else {
        "report_reproduced"
    };
    let mut report = json!({
        "format":"avm-contract-inspector/bundle-replay-v1",
        "address":requested,
        "status":result,
        "recomputed_inspection_verdict":reproduced["verdict"],
        "initial_deployment_replay":section,
        "changes":comparison["changes"],
        "authentication":"supplied_files_only_no_network_no_canonical_chain_or_provenance_verification"
    });
    let mut policy_status = "not_requested";
    if code_pin.is_some() || require_initial_selection {
        let code_status = if let Some(pin) = code_pin {
            if reproduced["verdict"] == "match" && reproduced["code"]["observed_blake3"] == pin {
                "pass"
            } else {
                "mismatch"
            }
        } else {
            "not_requested"
        };
        let init = &reproduced["initial_deployment"];
        let initial_status = if !require_initial_selection {
            "not_requested"
        } else if section != "recomputed_from_supplied_page"
            || init["earlier_events_available"] != false
            || !init["observations"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        {
            "incomplete"
        } else if init["observations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["wasm_and_descriptor_match_initial_selection"] == true)
        {
            "pass"
        } else {
            "mismatch"
        };
        policy_status = if [code_status, initial_status].contains(&"mismatch") {
            "mismatch"
        } else if result != "report_reproduced" || initial_status == "incomplete" {
            "incomplete"
        } else {
            "pass"
        };
        report["policy"] = json!({
            "status": policy_status,
            "active_code_pin": code_status,
            "initial_selections": initial_status,
        });
    }
    if output_json {
        serde_json::to_writer_pretty(std::io::stdout(), &report)?;
        println!();
    } else {
        println!("AVM offline bundle replay\nAddress  {requested}\nStatus   {result}");
        println!("Recomputed inspection verdict: {}", reproduced["verdict"]);
        println!("Initial deployment: {section}");
        for change in report["changes"].as_array().unwrap() {
            println!("Changed: {}", change["path"].as_str().unwrap());
        }
        if policy_status != "not_requested" {
            println!("Policy: {}", report["policy"]);
        }
        println!("This does not authenticate the saved files or prove network finality.");
    }
    Ok(
        if result == "report_reproduced" && matches!(policy_status, "not_requested" | "pass") {
            0
        } else {
            2
        },
    )
}

fn run() -> Result<u8> {
    let command = Cli::parse().command;
    if let Commands::Compare {
        before,
        after,
        json,
    } = &command
    {
        let before: Value = serde_json::from_slice(&read(before)?)?;
        let after: Value = serde_json::from_slice(&read(after)?)?;
        let report = avm_contract_inspector::compare::compare(&before, &after)?;
        if *json {
            serde_json::to_writer_pretty(std::io::stdout(), &report)?;
            println!();
        } else {
            println!(
                "AVM report comparison\nAddress  {}\nStatus   {}",
                report["address"].as_str().unwrap(),
                report["status"].as_str().unwrap()
            );
            for change in report["changes"].as_array().unwrap() {
                let show = |side: &str| {
                    if change[format!("{side}_present")] == false {
                        "<absent>".to_owned()
                    } else {
                        change[side].to_string()
                    }
                };
                println!(
                    "{}\n  before {}\n  after  {}",
                    change["path"].as_str().unwrap(),
                    show("before"),
                    show("after")
                );
            }
            println!("Saved report contents only; input reports are not reverified.");
        }
        return Ok(if report["status"] == "unchanged" {
            0
        } else {
            2
        });
    }
    if let Commands::VerifyBundle {
        bundle,
        address,
        artifacts,
        schema,
        expected_code_blake3,
        require_initial_selection,
        json,
    } = &command
    {
        return verify_bundle(
            bundle,
            address,
            artifacts,
            schema.as_deref(),
            expected_code_blake3.as_deref(),
            *require_initial_selection,
            *json,
        );
    }
    let Commands::Inspect {
        address: input,
        artifacts: directory,
        snapshot,
        events,
        schema,
        json,
        output_dir,
    } = command
    else {
        unreachable!()
    };
    let requested = address(&input)?;
    let (dapp, account) = requested.split_once(':').unwrap();
    let artifacts = read_artifacts(&directory)?;
    let schema = read_schema(schema.as_deref())?;
    let offline = snapshot.is_some();
    let snapshot = match snapshot {
        Some(p) => serde_json::from_slice(&read(&p)?)?,
        None => fetch(
            &format!("{READER}/v2/account?account_id={account}&dapp_id={dapp}"),
            None,
        )?,
    };
    let mut report = inspect(&requested, &snapshot, &artifacts, schema.as_ref())?;
    let event_snapshot = match events {
        Some(p) => Some(serde_json::from_slice(&read(&p)?)?),
        None if !offline => {
            let query = format!(
                "{{blockchain{{avm_events(src_dapp_id:{},src_account:{},event_name:\"avm.account.init\",last:50){{pageInfo{{hasPreviousPage startCursor}}edges{{node{{event_name src_dapp_id src_account block_id tx_hash time fields{{name type value}}}}}}}}}}}}",
                json!(dapp),
                json!(account)
            );
            match fetch(&format!("{READER}/graphql"), Some(json!({"query":query}))) {
                Ok(value) => Some(value),
                Err(error) => {
                    report["initial_deployment"] =
                        json!({"status":"read_failed","error":error.to_string()});
                    None
                }
            }
        }
        None => None,
    };
    if let Some(events) = &event_snapshot {
        add_initial_deployment(&mut report, events, &artifacts)?;
    }
    if report.get("initial_deployment").is_none() {
        report["initial_deployment"] = json!({"status":"not_requested"});
    }
    report["source"] = json!({"mode":if offline{"offline_snapshot"}else{"live_shellnet"},"reader":if offline{Value::Null}else{json!(READER)},"inspected_at_unix":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()});
    if let Some(dir) = output_dir {
        // A new directory prevents overwriting evidence from an earlier run.
        fs::create_dir(&dir)?;
        write_new(&dir, "account.json", &snapshot)?;
        if let Some(events) = event_snapshot {
            write_new(&dir, "init-events.json", &events)?;
        }
        write_new(&dir, "report.json", &report)?;
    }
    let exit = if report["verdict"] == "match" { 0 } else { 2 };
    if json {
        serde_json::to_writer_pretty(std::io::stdout(), &report)?;
        println!();
    } else {
        println!(
            "AVM Contract Inspector\nAddress  {requested}\nVerdict  {}\nState    {}",
            report["verdict"].as_str().unwrap(),
            report["account"]["state"].as_str().unwrap()
        );
        println!("Scope    active account WASM and optional state schema");
        println!(
            "WASM     {}\nObserved {}\nData     {} bytes, BLAKE3 verified",
            report["code"]["local_blake3"].as_str().unwrap(),
            report["code"]["observed_blake3"],
            report["account"]["data_bytes"]
        );
        println!(
            "Schema   {}",
            report["state_schema"]["status"].as_str().unwrap()
        );
        if report["state_schema"]["status"] == "decoded" {
            println!(
                "{}",
                serde_json::to_string_pretty(&report["state_schema"]["result"]["fields"])?
            );
        }
        if let Some(error) = report["state_schema"].get("error") {
            println!("Schema error  {error}");
        }
        if let Some(observations) = report["initial_deployment"]["observations"].as_array() {
            println!("Initial deployment observations  {}", observations.len());
            for observation in observations {
                println!(
                    "Initial WASM + descriptor selection match  {}",
                    observation["wasm_and_descriptor_match_initial_selection"]
                );
            }
        }
        println!("ABI      local fingerprint only\nUse --json for the complete report.");
    }
    Ok(exit)
}
fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("avm-contract-inspector: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod input_tests {
    use super::*;
    #[test]
    fn oversized_sparse_input_is_rejected() {
        let path = std::env::temp_dir().join(format!(
            "avm-contract-inspector-input-{}",
            std::process::id()
        ));
        let file = File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len(MAX_FILE_BYTES + 1).unwrap();
        drop(file);
        let result = read(&path);
        std::fs::remove_file(path).unwrap();
        assert_eq!(result.unwrap_err().to_string(), "input exceeds 16 MiB");
    }
}
