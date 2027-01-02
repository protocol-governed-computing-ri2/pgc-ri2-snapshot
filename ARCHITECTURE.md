# Architecture — `pgc-ri2-snapshot`

This document describes what this repository is, what it owns, and what it never does. Read it
before any code. It assumes no prior familiarity with Protocol-Governed Computing.

For how the RI-2 repositories compose, see `.github/ARCHITECTURE.md`.

---

## 1. What this repo is

This is **what a snapshot is, and how anyone reads one.** A snapshot is the system at one moment, in
a form that can be named, checked and run. This repository fixes its bytes, reads it for people and
tools, and holds the one condition language every rule is written in.

> A snapshot is not a build output among others. Its identity is the digest of its own content, so
> two people comparing identities compare the systems themselves.

**What this repo is not.** It holds no snapshot. It admits nothing and seals nothing: construction
does both, using the format crate. It runs no request: the runtime does, using the same crate and the
same condition language.

## 2. Where it sits

```
                          pgc-ri2-snapshot   ← YOU ARE HERE
                ┌────────────────┬──────────────────┬─────────────────┐
                │  format        │  conditions      │  inspector      │
                │  bytes · digest│  the condition   │  declared reads │
                │  layout ·      │  language        │  CLI · web page │
                │  checks 1–5    │                  │                 │
                └───────┬────────┴────────┬─────────┴────────┬────────┘
                        │                 │                  │
          ┌─────────────┼─────────────────┤                  │ reads
          ▼             ▼                 ▼                  ▼
    construction    execution         construction      snapshots/<identity>
    seals, accepts  reads, records    applies rules     people and tools
                                      execution too
```

Notice the direction of every arrow. **The crates here depend on nothing outside this repository,
and the machines depend on them.** The inspector and the conditions crate depend on the format crate,
never the reverse, so each crate could move to a repository of its own.

## 3. The central idea: one byte form, one digest

Everything RI-2 names by digest rests on one rule: **the same meaning always gives the same bytes.**

| Part | Fixed by |
|---|---|
| **Canonical form** | Canonical JSON (RFC 8785). The format refuses a value with no canonical form |
| **Digest** | SHA-256 over the canonical bytes |
| **Leaf** | One artifact or projection in its canonical form, or one component's bytes |
| **Part** | A member's policy, behavior or binding: its leaves, and the digest of their list (D41) |
| **Root** | `root.json`, which lists each member's parts and each projection, and describes the snapshot. Only a snapshot whose every member holds exactly the three runnable parts, policy, behavior and binding, runs. A federation's manifest seals a fourth part, `manifest`, in `federations/`, and never runs |
| **Identity** | The digest of the root's bytes. It covers every leaf and the self-description |
| **Name** | A name for people, such as `web_shop.0@signed_federated.0:binding`. The store's `names.json` binds each name to one identity (D42) |
| **Layout** | A system's folder, `<platform>.<n>/genesis/` or `<platform>.<n>/<domain>/`, stores each version of each artifact and component once, in `artifacts/<namespace>/<KIND>/<NAME>/<m>.json` and `components/<namespace>/<NAME>/<m>.wasm`, under the release `<m>` that first sealed it (D43). Each seal is a folder `releases/<m>/<part>/`, holding `root.json` and `projections/`. A leaf the release does not store sits under a release down the seal's baseline chain |

`SPECIFICATION.md` fixes each one byte for byte. A checker written in any language can reproduce a
snapshot's identity from that document alone.

## 4. Acceptance trusts no recorded value

Before anything reads a snapshot, acceptance checks it from its bytes, and refuses it whole at the
first failure:

1. **Identity:** the folder follows the root's name, and the names index binds that name to the digest of `root.json`.
2. **Integrity:** every leaf exists where its name says, and its digest equals the listed one.
3. **Totality:** the folder holds the root and the listed leaves, and nothing else.
4. **Claimed profile:** the profile the root claims is a leaf of kind `platform_profile`.
5. **Store index:** the store index lists exactly the other leaves.

The format crate performs checks 1 to 5. Check 6, which runs the composition rules again, belongs to
construction, beside the rule evaluator.

## 5. The inspector reads only what the snapshot declares

The inspector opens a snapshot only after checks 1 to 5 pass. It answers a question only when one of
the snapshot's own read operations (`PBRO_*`) declares it, and refuses every other question. **So the
platform decides what anyone may learn about it**, and the inspector holds no query of its own. It
never asks a running platform, and construction and execution never need it running.

**It reads the sealed snapshot because a sealed snapshot never changes.** The snapshot is named by
its content and describes itself, so a question about it has one answer, whoever asks and whenever.
The genesis declares this read surface: its profile says `reach: local_read_tool_on_same_host` and
`openness: operator_only`, and its read operations read the snapshot's projections (`5b`). The
inspector implements that surface and adds no inspection boundary (`5a`). A later runtime port
would serve the same declared reads, for live state only.

The same answers serve a web page on `127.0.0.1`. The page answers GET requests only, loads nothing
from the network, and runs no script. Each page is built from declared reads, and `?json` shows the
answers it used.

**The inspector verifies a release package before anyone reads it.** `inspect --release` checks
the package's identity, the digest of every member, that the package holds no file its root leaves
out, each snapshot with acceptance checks 1 to 5, the chain from the head, and the list of changed
artifacts, and each predecessor release beside it, down the chain (`src/release.rs`). An evidence member is digested on its determinative part, so a rebuild
gives the same identity. `--trace --owner <public key file> <identity>...` verifies once, then reads each artifact's provenance in the head, and
finds each rule in the packaged change requests, by its address and its digest, with the key that approved it and that the owner appointed
(`src/change_request.rs`). `--view <identity>...` prints the reading
view of each artifact, written from its leaf alone; `--view <name>` does the same on a sealed snapshot,
as a read that leaves a record. The package holds no views (D63). `SPECIFICATION.md` §7
fixes what it holds.

## 6. One condition language, two readers

A constitution states each rule that spans artifacts as a condition. A domain states its rules the
same way: a shared one in its constitution, and a workflow's own in the workflow. The conditions crate evaluates a small subset of the Common
Expression Language: every expression it accepts is valid CEL. Construction applies constitutions
with it, and the runtime evaluates domain rules with it, **so both read every rule the same way.**

Each evaluation runs within a step budget, and any error is a fault. An error never passes a rule.

## 7. What it owns, and what it never does

**It owns:**

- **the snapshot format:** the canonical form, the digest, the layout and acceptance checks 1 to 5;
- **the inspector:** every declared read, on the command line and in a local web page;
- **the condition language:** the one evaluator construction and the runtime share.

**It never:**

- **holds a snapshot.** Snapshots live in the workspace's `snapshots/`, outside every repository.
- **answers an undeclared question.**
- **answers a reader the claimed profile gives no standing**, wherever the reader connects from.
- **opens a snapshot that fails acceptance.**
- **lets a rule pass on error.**
- **writes a snapshot.** Only construction seals.

## 8. Try it: ask a snapshot what it allows

```sh
W=~/protocol-governed-computing-ri2
S=$W/snapshots/signed_federated.0/genesis/releases/0/binding
I=$W/pgc-ri2-snapshot/target/release/inspect
A="--evidence $W/evidence --token $W/data/platform/operator.token"
$I $S $A --reads
$I $S $A platform::PBRO_EVERYTHING x=1
$I $S --evidence $W/evidence --reads
```

```
platform::PBRO_ARTIFACTS_BY_KIND
  inputs: kind
  answer: identities
platform::PBRO_ARTIFACT_BY_IDENTITY
  inputs: identity
  answer: declaration, kind
…
refused: the snapshot declares no read platform::PBRO_EVERYTHING
refused: the reader unidentified has no standing: platform::PPNP_SIGNED_FEDERATED gives standing to operator, client, checker (no --token was given)
```

### What just happened

The first command listed what the snapshot lets its reader ask. The second asked something it does not
declare, and the inspector refused rather than looking. The third asked without the operator token,
and the inspector refused the reader, though it runs on the same machine. Each of the three left a
read record in the evidence folder. Run `$I $S $A --serve`
and open `http://127.0.0.1:7878/` to browse the same answers.

## 9. Layout

```
SPECIFICATION.md        the snapshot's bytes: canonical form, digest, layout, acceptance
crates/
    format/             crate pgc-ri2-snapshot-format
        canonical.rs    the canonical form
        value.rs        the value model
        layout.rs       where each leaf lives
        accept.rs       acceptance checks 1 to 5
        signature.rs    the operator's signature over a snapshot identity, and a person's over a statement: make a key, sign, verify
    conditions/         crate pgc-ri2-conditions: the condition language
    inspector/          crate pgc-ri2-snapshot-inspector, binary inspect
        lib.rs          the declared reads
        web.rs          the local web page
        web/explained.rs  the explanations that `--explain` names, each shown only beside its exact condition
        web/authorization.rs  who may run what
        web/authority.rs  who may change the rules
        web/concerns.rs  the platform by its concerns, from the catalog that `--concerns` names and the seal's reads
```

## 10. Rules this repo enforces

1. **The same meaning always gives the same bytes**, and every digest covers those bytes.
2. **A snapshot's identity covers every leaf and its own description.**
3. **Acceptance trusts no recorded value**, and refuses a snapshot whole.
4. **The inspector answers only declared reads**, and only from an accepted snapshot.
5. **The web page reads only.** It listens on this host, answers GET requests, and runs no script.
6. **One condition language serves construction and the runtime**, and an error never passes a rule.
7. **The format crate depends on nothing in this workspace.**

## 11. How to know it works

```sh
cargo test
cd ~/protocol-governed-computing-ri2/pgc-ri2-transformation && python3 -I tools/tests/cel_cases.py ../pgc-ri2-construction/tests/cel_cases.txt
```

The unit tests cover the canonical form, the layout and the web page. The shared condition language
cases run through the Python evaluator here, and through the Rust evaluator in construction's
`cargo test`, and both must agree. The regression's acceptance cases forge sealed snapshots, and each
must fail at the check it targets.

## 12. Where the architecture is explained

- `SPECIFICATION.md`: the bytes, the condition language (§6) and the release package (§7), for anyone writing a second checker.
- `.github/ARCHITECTURE.md`: how the repositories build a snapshot and run it.
