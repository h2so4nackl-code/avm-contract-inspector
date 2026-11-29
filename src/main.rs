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
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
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
    let artifacts = Artifacts {
        wasm: read(&directory.join("contract.wasm"))?,
        acab: read(&directory.join("contract.acab"))?,
        descriptor: read(&directory.join("contract.descriptor"))?,
    };
    let schema: Option<Schema> = schema
        .map(|p| read(&p).and_then(|b| Ok(serde_json::from_slice(&b)?)))
        .transpose()?;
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
