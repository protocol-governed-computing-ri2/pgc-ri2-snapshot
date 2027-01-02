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
| `crates/inspector`, crate `pgc-ri2-snapshot-inspector` | The `inspect` binary. It answers the reads a sealed snapshot declares, on the command line and in a local web page, verifies a release package, and prints any artifact's reading view on demand |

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
S=../snapshots/signed_federated.0/genesis/releases/0/binding
A="--evidence ../evidence --token ../data/platform/operator.token"
$I $S $A --reads
$I $S $A platform::PBRO_ARTIFACTS_BY_KIND kind=platform_authority
$I $S $A platform::PBRO_DETERMINATIONS_ABOUT identity=platform::PPNP_SIGNED_FEDERATED
$I $S $A --show platform::PPAU_OWNER
$I $S $A --serve
$I --new-token <file>
$I --release <release package> --trust ../data/keys/signed_federated.pub
$I --release <release package> --trace --owner ../pgc-ri2-platforms/OWNER.pub web_mail_client::DBCS_SEND_MESSAGE
```

| Command | Does |
|---|---|
| `--reads` | Lists the reads the snapshot declares |
| `<read> <input>=<value>` | Answers one declared read, in canonical form |
| `--show <identity>` | Prints one leaf, indented for people |
| `--serve` | Serves the same answers as a web page on `127.0.0.1:7878`. Add `--port <n>` to choose another. Its **Workflows** page shows one atomic workflow per row, grouped under the subdomain that owns it, with the record types it reads and which of them cross a subdomain, from `platform::PBRO_OPERATIONS` (D44, D66). Its **Authorization** page shows who may run what: each actor, how the platform knows them, what a grant lets them start, and whether that creates, reads, updates or deletes a record. Its **Authority** page shows who may change the rules: who proposes, which role accepts, where each authority's power comes from and what it covers. Both pages list the gaps they find in the data model |
| `--explain <file> --serve` | Serves the page with an explanation beside each condition: one plain sentence and one example that it refuses. The platform keeps them in `pgc-ri2-platforms/CONDITIONS.md`, outside every seal. The page shows one only beside the exact condition it was written for, by digest |
| `--concerns <file> --serve` | Adds the **Concerns** page: the platform under the seven questions about a run, and the frame that serves them. Each question shows the artifacts, settings and rules that this seal holds for it. `pgc-ri2-transformation/catalogs/PLATFORM_CONCERNS.md` keeps the questions, outside every seal. Where that catalog and the seal disagree, the page names the difference |
| `--new-token <file>` | Writes a new operator token that only its owner can read. Refuses a file that exists |
| `--release <package>` | Verifies a release package: its identity, every member's digest, that it holds nothing unlisted, each snapshot and the chain, the operator's signatures on a signed platform, `changed`, and each runtime attestation. `--trust <public key file>` names the operator's key; with none, the output names the key that signed. It writes nothing |
| `--release <package> --trace --owner <public key file> <identity>...` | Verifies the package once, then follows each named artifact of its head to the rules behind it, each with its sentences, the change request that holds it and the key that approved that change. It refuses a key that this owner did not appoint |

Each prints its answer and exits 0, or prints `refused:` and the reason and exits 1. The inspector
opens a snapshot only after acceptance checks 1 to 5 pass, and refuses any question the snapshot
does not declare.

**Every read of a snapshot is determined first, and leaves a record (SM-13, AI-18).** Each
reader (`PBAC`) in the snapshot says how the inspector identifies it. The claimed profile's
`read_surface.readers` names the actors that may read. `--token` names the token file that
identifies the actor declared with `operator_token`. The file must be readable by its owner alone,
and owned by the account that owns the snapshot. `--as` names an actor declared with
`declared_name`. A reader that shows neither is unidentified, and the inspector refuses it unless
the profile gives every caller standing. Each read and each refusal writes a `read` record into `--evidence`. The web page
starts only with the token and uses a private address to set a browser cookie. A release
check, `--release`, needs no token: a stranger checks a release without access to the platform
(AI-16).

## The web page

On macOS use `--serve --open` or `--serve --port 7879 --open` to open the
authenticated page directly. Otherwise open the full URL, including the private
`?token=…` query. The browser then sends the operator cookie on subsequent
requests. If the page reports an unidentified reader, reopen that URL and
allow cookies on `127.0.0.1`. The operator is identified by the token alone.

### Snapshot explorer

Open the store from this repository to browse multiple releases in one server.

```sh
target/release/inspect ../snapshots --evidence ../evidence --token ../data/platform/operator.token --explain ../pgc-ri2-platforms/CONDITIONS.md --concerns ../pgc-ri2-transformation/catalogs/PLATFORM_CONCERNS.md --serve --open
```

The explorer loads `names.json` at startup. It checks each seal independently,
including its accepted name and identity, token ownership and operator standing.
The terminal lists skipped seals. Restart after rebuilding the store. Separate
tabs keep their selections by digest. Passing one seal directory still restricts
the server to that seal.

- **Latest** marks the highest visible release number. A part name identifies
  what was sealed. **Parts held by this seal** shows the full composition.
- **Family rules** and **Family patterns** combine a manifest with
  its exact member seals. If a pin is unavailable or disagrees with the named
  release, the combined view stops. Shared artifact versions count once by
  digest. Source links open the contributing seal. Append `?json` to see
  each seal's declared answers.
- **Compare seals** compares artifact leaves by identity and digest. Follow
  either digest to inspect that version. Counts exclude projections and WASM
  implementations. A change to an artifact's envelope also changes its digest.

Inspection reads sealed data and writes read evidence. The runtime separately
checks completeness and activation before executing requests. The manifest selects the domain snapshots that one server runs together.

### Inside one seal

The header identifies the open release, its platform, the reader and the
snapshot digest. A genesis shows platform rules. Open a domain release for
its workflow rules or a manifest for permitted calls.

**Rules** (`/rules`) includes domain rules from sealed provenance alongside
requirements, conditions, authorizations, guards and requests. Choose **All
coded rules** or a single **Rule code**. Workflow rules use RGNT (Grant),
RTRG (Trigger), RGUA (Guard), RACT (Action) and RRSP (Response). Shared
rules use RDEF (Definition), RCON (Constraint), RBAN (Ban), RDTY (Duty)
and RTRT (Trust). Expand **Rule codes and meanings** to see counts by
code with the other filters applied. Searching for a code alone selects
that category exactly.

For example, select system `web_wallet` and code `RGUA` or open
`/all/latest/rules?scope=web_wallet&code=RGUA` in the store explorer.
Search by words, rule digest or a complete address such as
`web_wallet::DBWF_OPEN_ETH_WALLET#RGUA/active_user`. A workflow or domain
constitution links to each of its rules. Only the owning artifact contributes
the address. Other artifacts can cite the same provenance. Matching constitution
rows and the workflow's own guards supply statements where available. Sealed references alone do not contain
the original rule prose. History can show the same address on several artifact
versions. Compare patterns groups repeated references and identical digests
separately.

Choose a category or source artifact in the sidebar. Use **Apply**
to combine search terms with a system, enforcement stage, evidence type or
declared gap. Counts show how many entries would match each choice with the
other filters in effect. The header counts artifact leaves against all leaves,
including WASM components and projections. CS and CT declarations count as
artifacts. Their compiled WebAssembly implementations count as component leaves.
The Rules view counts distinct source artifacts
against all artifacts that contribute rules. The number beside each source
counts matching entries within that artifact. Open a card for its declared fields, matching checks,
source link and raw JSON. Artifact pages link back to their rules.

**Compare patterns** carries the selection to **Patterns** (`/patterns`).
It groups identical checks, authorizations, messages and repeated requirement
IDs. It also shows declared gap values, requirements with several checks and
constitution conditions without a local enforcement reference. These are
review aids. Only the source declaration determines what a check means.

Expanding a card or collapsing a list uses the current page. Submitting filters
or following links makes fresh recorded reads. Append `?json` (or `&json` with
existing filters) to inspect the underlying answers before display filtering.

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

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
