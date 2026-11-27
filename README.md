# pgc-ri2-snapshot

**RI-2 — the snapshot format, the inspector and the condition language** (binary: `inspect`).

Fixes how admitted artifacts become a snapshot with a content-derived identity, reads a sealed
snapshot for people and tools, and evaluates the condition language every rule is written in.
[ARCHITECTURE.md](ARCHITECTURE.md) describes what this repository owns.

> The repository holds no snapshot. Construction seals each one into the workspace's `snapshots/`,
> and anyone can rebuild it from its proposal and get the same identity.

```
admitted artifacts → format: canonical form · digest · layout → snapshots/<identity>
snapshots/<identity> → accept checks 1–5 → inspect: declared reads · web page
```

## Crates

| Crate | Holds |
|---|---|
| `crates/format`, crate `pgc-ri2-snapshot-format` | The canonical form, the digest, the layout and acceptance checks 1 to 5. [SPECIFICATION.md](SPECIFICATION.md) fixes each one byte for byte |
| `crates/conditions`, crate `pgc-ri2-conditions` | The condition language, a subset of CEL. Construction and the runtime both evaluate rules with it |
| `crates/inspector`, crate `pgc-ri2-snapshot-inspector` | The `inspect` binary. It answers the reads a sealed snapshot declares, on the command line and in a local web page |

The inspector and the conditions crate depend on the format crate. The format crate depends on
nothing in this workspace.

## Build

```sh
cargo build --release
cargo test
```

## Use

```sh
I=target/release/inspect
S=../snapshots/<identity>
$I $S --reads
$I $S platform::PBRO_ARTIFACTS_BY_KIND kind=authority
$I $S --evidence ../evidence platform::PBRO_DETERMINATIONS_ABOUT identity=platform::PPNP_LOCAL_UNSIGNED
$I $S --show platform::PPAU_OWNER
$I $S --evidence ../evidence --serve
$I --release <release package>
$I --release <release package> --trace webmail::DBCS_SEND_MESSAGE
```

| Command | Does |
|---|---|
| `--reads` | Lists the reads the snapshot declares |
| `<read> <input>=<value>` | Answers one declared read, in canonical form |
| `--show <identity>` | Prints one leaf, indented for people |
| `--serve` | Serves the same answers as a web page on `127.0.0.1:7878`. Add `--port <n>` to choose another. Its **Operations** page shows each operation of a domain on one row, from `platform::PBRO_OPERATIONS` (D44) |
| `--release <package>` | Verifies a release package: its identity, every member's digest, that it holds nothing unlisted, each snapshot and the chain, `changed`, and each runtime attestation. A public copy may withhold the decision logs its `withheld.json` names. It writes nothing |
| `--release <package> --trace <identity>` | Verifies the package, then follows one artifact of its head to the ledger questions behind it, each with the decision entry that confirmed the answer |

Each prints its answer and exits 0, or prints `refused:` and the reason and exits 1. The inspector
opens a snapshot only after acceptance checks 1 to 5 pass, and refuses any question the snapshot
does not declare.

## The web page

The page shows the snapshot, a map of its kinds, each kind with its contract's fields, each artifact
with its links, each constitution's rows, and the records about any identity. Add `?json` to a
page's address to see the answers it used, or ask one read directly at
`/read/<read>?<input>=<value>`. The page listens on 127.0.0.1 only, answers GET requests only, loads
nothing from the network, and runs no script.

## Dependencies

| Crate | For |
|---|---|
| `sha2` | SHA-256, the digest of every leaf and root (SPECIFICATION.md §2) |

The web page uses the standard library's TCP listener.
