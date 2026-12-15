# AVM Contract Inspector

Read-only Rust CLI for comparing local AVM artifacts with a finalized Shellnet account and decoding its verified state using a developer-supplied layout. Version 3.0.0 targets AVM SDK 0.6.7.

## What it verifies

- The BLAKE3 hash of `contract.wasm` against the code hash returned by the account reader.
- The account serialization, code metadata consistency and BLAKE3 hash of its state through the pinned [AVM Shellnet Explorer decoder](https://github.com/h2so4nackl-code/avm-shellnet-explorer/tree/e8abb551ce6668012c314bbb7932ed122ffc3da9/rust).
- A supplied state layout, optional expected code hash, exact field boundaries and complete consumption of the state.
- The local WASM + descriptor selection against the historical `avm.account.init` event, when available.

The JSON report also fingerprints WASM, ACAB and descriptor with SHA-256 and BLAKE3. A matching active WASM plus a successful optional state decode produces the primary `match` verdict. The report states this verdict's scope. The historical selection comparison has its own result, because an account can have been upgraded since initialization. The account readback does not expose its current descriptor or ABI. Their present on-chain identity remains unverified by this tool.

## Build

Linux or WSL, Rust 1.99.1, Cargo and curl for live reads. The decoder dependency is pinned to a full Git commit and all resolved crate versions are locked.

```sh
cargo build --release --locked
cargo test --locked
```

## Inspect a live deployment

The example artifacts are the Build Attestations registry compiled with AVM SDK 0.6.7. This command performs two public reads and writes the snapshots and report to a new directory.

```sh
./target/release/avm-contract-inspector inspect \
  --address 0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407:0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407 \
  --artifacts examples/attestation-artifacts \
  --schema examples/attestation-schema.json \
  --output-dir inspection-run-1 \
  --json
```

The expected files in `--artifacts` are `contract.wasm`, `contract.acab` and `contract.descriptor`. The tool checks the WASM and ACAB headers and fingerprints them. Runtime admission validation is outside its checks. Live requests use the SDK-documented https://shellnet.ackinacki.org reader. The CLI requires a complete `dapp_id:account_id` address and normalizes hexadecimal letter case.

The exported files are `account.json`, `init-events.json` when available, and `report.json`. The output directory must be new. `report.json` is written last and marks a completed export. A filesystem error can leave an incomplete directory, so use a new directory for a retry.

## Repeat with saved evidence

```sh
./target/release/avm-contract-inspector inspect \
  --address 0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407:0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407 \
  --artifacts examples/attestation-artifacts \
  --snapshot examples/account.json \
  --events examples/init-events.json \
  --schema examples/attestation-schema.json
```

`--snapshot` takes the raw `/v2/account` JSON containing `boc`. `--events` takes raw GraphQL output for `avm.account.init`, filtered by both DApp and account, including `pageInfo.hasPreviousPage`. Supplying a snapshot disables network reads. Snapshot identity and the byte hash are checked, but offline input relies on the supplied address for the DApp context and does not establish freshness or authenticate the Block Manager.

Exit codes are 0 for a scoped match, 2 for a primary mismatch, and 1 for technical errors. Argument syntax errors use Clap's exit code 2. A failure of the optional live initialization-event read is recorded in the report and does not override successful account verification. A historical descriptor-selection mismatch also has its own comparison result, rather than changing a current-code comparison.

## Recompute an exported report

`verify-bundle` checks the saved report against the original account bytes
and optional event page, rather than comparing two JSON claims. Provide the
expected full address, local artifacts, and the same state layout (if used).
The bundled historical example can be replayed without network access:

```sh
./target/release/avm-contract-inspector verify-bundle \
  --bundle evidence/live \
  --address 0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407:0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407 \
  --artifacts examples/attestation-artifacts \
  --schema examples/attestation-schema.json \
  --json
```

Exit 0 means the saved verdict and compared report fields were reproduced
from the supplied files, even if the historical inspection verdict was a
mismatch. Exit 2 distinguishes a report contradiction from an unavailable
event snapshot; independently reproducible account differences are still
reported when that file is missing. Exit 1 indicates malformed/incompatible
input or a missing required file. Source mode and timestamps are not
replayed. This does not authenticate the provenance of the saved bytes,
verify consensus/finality, or establish that a state layout is accurate.
Identity comes from the requested address and existing account/DApp checks,
not from network queries during replay.

## Gate a replay against an independent policy

Append `--expected-code-blake3 <trusted-hash>` to `verify-bundle` when you
need a successful active-code comparison, successful decode if a layout was
used, and an observed code hash matching an independently pinned 64-digit
BLAKE3 hash. Obtain that pin from a source you trust, not from the report
under review. Add `--require-initial-selection` when the expected historical
initial WASM and descriptor should also match: the supplied page must
contain observations, claim no earlier pages, and agree at every supplied
observation. These flags can be used together. Without them existing replay
behavior and output are unchanged.

The optional `policy` section distinguishes a mismatch from incomplete
evidence. Exit 2 means the configured gate or ordinary replay did not pass,
even if the legacy replay status alone says the report was reproduced.
The page's pagination metadata is not authenticated, so these checks do
not establish canonical account identity, consensus finality, or historical
completeness independently of the supplied evidence.

## Compare saved reports

Use the `compare` command to find changes between inspections of the same full address, without network access.

```sh
./target/release/avm-contract-inspector compare \
  --before inspection-run-1/report.json \
  --after inspection-run-2/report.json \
  --json
```

Omit `--json` for a terminal summary. Exit codes are 0 for unchanged report content, 2 for changes and 1 for invalid or incompatible input. Both files must use the v1 Inspector format and supported verdict scope, include the required object sections, and agree on the address and embedded account ID. The input size limit also applies here.

The comparison includes account metadata and balances, code and artifact hashes, schema results, historical deployment observations and verification scope. It ignores the entire `source` section, including inspection time and live/offline transport metadata. Paths use JSON Pointer escaping. Arrays are compared as complete values. Each change has `before_present` and `after_present` flags to distinguish an absent field from a JSON null. Values retain their JSON types and exact decimal strings.

This compares saved report content. It does not re-read Shellnet, revalidate the original account bytes, establish chronological ordering, or authenticate either input. A changed result is a difference to review and does not by itself establish an unsafe upgrade. Reports produced with different schema files can also differ.

## State layout format

`examples/attestation-schema.json` decodes the registry's 32-byte owner, 32-byte authorized signer and remaining 32-byte attestation IDs. Its expected code hash binds interpretation to this deployed version. Layouts without that field are marked unbound. Field names and semantics are assertions supplied by the schema author.

Supported layouts use this shape.

```json
{
  "version": 1,
  "name": "Example state",
  "fields": [
    {"name": "enabled", "layout": {"type": "bool"}},
    {"name": "amount", "layout": {"type": "uint", "bits": 128}},
    {"name": "owner", "layout": {"type": "bytes", "length": 32}},
    {"name": "label", "layout": {"type": "text", "length": 8}},
    {"name": "ids", "layout": {
      "type": "array",
      "length": {"mode": "prefix", "bits": 16, "max": 256},
      "item": {"type": "bytes", "length": 32}
    }}
  ]
}
```

Unsigned values and length prefixes are little-endian. Supported widths are 8, 16, 32, 64 and 128 bits. Numeric values are emitted as decimal strings to preserve their exact width. Booleans are one byte, 0 or 1. Text requires valid UTF-8. Bytes are emitted as hexadecimal strings. Array lengths can also be `{"mode":"fixed","count":2}` or `{"mode":"remaining"}`. Remaining arrays require fixed-size items and must consume the rest of the state. Arrays are limited to 4096 items, decoding to 8192 values, schema nesting to 16 levels and named fields to 256. Input files are limited to 16 MiB.

## Included verification

The live inspection on 29 November 2026 matched the registry's active WASM and initial WASM + descriptor selection. It verified and decoded 96 state bytes, including attestation ID `dfc689234e50358bd337a70ee7183007725bfe68ad7633ee01a0db9f5150bc09`. Results and snapshots are under `evidence/`. All 15 integration tests passed locally with Rust 1.99.1 on Linux on 29 November 2026, including four report-comparison tests. `evidence/comparison-report.json` compares the included offline and live reports and finds no differences in the compared sections. The test suite also exercises changed WASM, changed descriptor, corrupted account data, an unrelated account, wrong code-bound schemas, malformed layout input and the CLI's normal entrypoint.

## Identity references

The artifact comparison follows the SDK's pinned [fixture oracle](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/scripts/tests/fixture_oracle.py) and [packaged lifecycle checks](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/scripts/tests/packaged_lifecycle.py).

```text
code_hash = BLAKE3(wasm_bytes)
selected_code_id = BLAKE3("AVM_CODE_SELECTION" || package_id || code_hash || BLAKE3(descriptor_bytes))
```

The package ID comes from each initialization event. This handles a package whose first code differs from the local version being inspected. ACAB is fingerprinted locally and is outside this identity preimage. Network account layout, event fields and paging are documented in the SDK's [Shellnet guide](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/docs/network.md#shellnet). Completeness and finality rely on the Block Manager, whose paging can omit late-indexed events below a cursor already passed.
