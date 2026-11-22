# Snapshot inspector — plan

The inspector answers questions about a sealed snapshot. Transformation asks it about the baseline
it changes, so every design starts from what the baseline actually holds: the closed loop. People
browse the same answers in a web page. The inspector reads the sealed snapshot and the evidence
folder directly. It never asks a running platform, so the runtime stays thin.

## 1. Why read the sealed snapshot

- **The baseline never changes.** A sealed snapshot is immutable, named by its content, and
  describes itself. A question about it has one answer, whoever asks and whenever.
- **Construction and execution stay apart.** Construction seals, execution runs, and the inspector
  reads what construction sealed. None of the three needs another to be running.
- **The genesis already declares it.** The profile's read surface says
  `reach: local_read_tool_on_same_host` and `openness: operator_only`. The five read operations
  (`PBRO_*`) read the snapshot's projections. The inspector implements that read surface (`5b`).
  It adds no inspection boundary (`5a`), which the profile leaves out.
- **The runtime stays thin.** If a runtime port arrives later, it serves the same declared reads,
  for live state only.

## 2. The repository

**The repository becomes a Cargo workspace of two crates, so a later split moves one folder.**

```
pgc-ri2-snapshot/                 formerly pgc-ri2-snapshot-format
  SPECIFICATION.md                the format, byte for byte (unchanged)
  doc/                            plans and the inspector's own specification
  crates/format/                  crate pgc-ri2-snapshot-format: canonical form, digest, layout,
                                  and acceptance checks 1 to 5
  crates/inspector/               crate pgc-ri2-snapshot-inspector: library and the `inspect` binary
```

- **The dependency runs one way.** The inspector depends on the format crate, and the format crate
  never depends on the inspector. Construction depends on the format crate only.
- **The format crate keeps its name and its interface.** Construction's manifest changes only the
  path.
- **A split is mechanical.** Move `crates/inspector/` to its own repository, and point its manifest
  at the format crate by git address instead of by path.

## 3. What moves

| Code | From | To | Why |
|---|---|---|---|
| Acceptance checks 1 to 5: identity, integrity, totality, claimed profile, store index | Construction's `seal.rs` | The format crate | They check the format alone. `SPECIFICATION.md` §4 already defines them |
| Loading a snapshot into an index, and printing a leaf (`--show`) | Construction's `seal.rs` | The inspector | They read a snapshot, and seal nothing |
| Acceptance check 6: the composition rules run again | Construction | Stays | It needs the rule evaluator, which lives in construction |

`construct --accept` keeps working. It calls the format crate for checks 1 to 5, then runs check 6.

## 4. The inspector

**It checks before it answers.** On opening a snapshot, the inspector runs acceptance checks 1 to 5
and refuses the snapshot whole on any failure. It never falls back to another source (IN-10).

**It answers only declared reads.** It finds the read operations among the snapshot's own artifact
leaves, and answers a question only when a declaration asks it. It checks the inputs against the
declaration's `inputs`, and its answer against the declaration's `answer`. It uses only the
projections the declaration `reads`. It refuses a question no declaration covers, and one it cannot
answer (IN-9). The code knows how to produce each answer field, such as `identities` or
`governed_by`. Two reads share `answers: what_it_contains`, so the answer's fields, not `answers`,
pick the code. It holds no list of questions of its own.

| Read operation | Answers | Reads |
|---|---|---|
| `PBRO_ARTIFACT_BY_IDENTITY_V0` | One artifact's declaration | The identity index |
| `PBRO_ARTIFACTS_BY_KIND_V0` | The identities of one kind | The kind index |
| `PBRO_GOVERNANCE_OF_V0` | What governs an artifact | The identity index |
| `PBRO_DETERMINATIONS_ABOUT_V0` | The records about an identity | The identity index and the evidence folder |
| `PBRO_SNAPSHOT_SELF_V0` | What the snapshot holds and claims | The root |

**Records come from the evidence folder.** A determination record sits beside the snapshot, not in
it. The evidence folder has no index yet, so the inspector reads every record in the folder the
caller names. It refuses the whole folder when a file is not named by its own digest. A record is
about an identity when its determinative part names it.

**The same question gives the same answer.** An answer depends only on the snapshot, the evidence
folder and the question. So transformation can record each question it asked, by snapshot
identity, read and inputs, as a captured input of its derivation. A reviewer can replay a design
against its baseline.

## 5. Two ways in

**The command line serves tools.**

```sh
inspect <snapshot-dir> [--evidence <dir>] <read-operation> [<input>=<value> ...]
```

It prints the answer in canonical form and exits 0, or prints the refusal and exits 1. The Python
transformation tools call it, so the inspector exists once, in Rust.

**The web page serves people.**

```sh
inspect <snapshot-dir> [--evidence <dir>] --serve [--port <n>]
```

It listens on `127.0.0.1` only, as the profile's read surface requires, and answers GET requests
only. Every page is built from the answers of declared reads, so the page can show nothing a read
cannot answer:

| Page | Shows |
|---|---|
| The snapshot | Its identity, claimed profile, leaf counts, and the acceptance result |
| The kinds map | The lanes as columns, the categories as rows, and each kind as a box with its artifact count. A table beside it shows what each category may refer to |
| A kind | Its contract's fields, and every artifact of that kind |
| An artifact | Its envelope and declaration, with each identity in it as a link |
| A constitution | Its rows: requirement, title, condition or gap, proof and reason |
| The records about an identity | Each record's type, consequence, and what it governs |

Adding `?json` to a page's address returns the answers the page used. The server draws the kinds map as
inline SVG. The page needs no script library and loads nothing from the network.

## 6. Language and dependencies

**Rust.** The canonical form and the digest exist once, in the format crate, and the inspector
reuses them. A Python inspector would repeat them. Rust also keeps the inspector small enough to
host anywhere the runtime goes. The Python tools reach it through the command line.

**No new dependency.** The web server uses the standard library's TCP listener and handles GET
only. That suits one operator on one host. A busier read surface would declare a need for a server
crate in the inspector's manifest.

## 7. Steps

| Step | Delivers | Done when |
|---|---|---|
| 1 | The workspace: the format crate moves into `crates/format/`, and the inspector crate starts empty | `cargo test` passes, construction builds against the new path, and every slice-1 check still passes |
| 2 | Acceptance checks 1 to 5 move into the format crate | `construct --accept` and `tools/tests/acceptance_cases.py` give the same results |
| 3 | The inspector library and command line: open, check, and the five reads | Each read answers on the genesis, refuses a question no declaration covers, and refuses a forged snapshot |
| 4 | The web page: the six pages and their JSON forms | A person can walk from the snapshot to any artifact, and from a constitution row to its invariant |
| 5 | The closed loop: transformation records the questions it asks | A derivation record names its baseline and every question with its answer digest |

## 8. Open decisions

1. **The name.** `pgc-ri2-snapshot` covers the format, acceptance and inspection. The GitHub
   rename is the owner's action, and GitHub redirects the old address.
2. **Prose.** The snapshot holds machine blocks only, so the page shows declarations, not the prose
   people wrote. Showing prose needs either a prose leaf in the format, which changes every
   identity, or a read of the registry, which leaves the sealed snapshot. Neither is needed for
   step 3.
3. **The field language.** Checking a read's inputs and answer against its declaration uses the
   field language, which lives in construction. The inspector can start with the few shapes the
   five reads declare. Sharing the field language would move it into a crate of its own.
