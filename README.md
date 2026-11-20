# pgc-ri2-snapshot

How RI-2 turns admitted artifacts into a snapshot, and how anyone reads one. The repository is a
Cargo workspace of two crates. The inspector depends on the format crate, and the format crate
depends on nothing in this workspace, so either crate can move to a repository of its own.

| Crate | Holds |
|---|---|
| `crates/format`, crate `pgc-ri2-snapshot-format` | The canonical form, the digest, the layout, and acceptance checks 1 to 5. [SPECIFICATION.md](SPECIFICATION.md) fixes each one byte for byte |
| `crates/inspector`, crate `pgc-ri2-snapshot-inspector` | The `inspect` binary. It answers the reads a sealed snapshot declares, on the command line and in a local web page |

The repository holds no snapshot. Construction depends on the format crate to seal a snapshot and
to accept one. Check 6 of acceptance, which runs the composition rules again, stays in
construction with the rule evaluator.

## The inspector

The inspector opens a snapshot only after acceptance checks 1 to 5 pass. It answers a question
only when one of the snapshot's own read operations (`PBRO_*`) declares it, and refuses every other
question. Construction and execution never need it running, and it never asks a running platform.

```sh
cargo build --release
I=target/release/inspect
S=../snapshots/<identity>
$I $S --reads                                                          # the declared reads
$I $S platform::PBRO_ARTIFACTS_BY_KIND_V0 kind=authority                # one answer, in canonical form
$I $S --evidence ../evidence platform::PBRO_DETERMINATIONS_ABOUT_V0 identity=platform::PPNP_LOCAL_UNSIGNED_V0
$I $S --show platform::PPAU_OWNER_V0                                   # one leaf, indented for people
$I $S --evidence ../evidence --serve                                   # the web page, on 127.0.0.1:7878
```

Each command prints its answer and exits 0, or prints `refused:` and the reason and exits 1.

The web page shows the snapshot, a kinds map, each kind with its contract's fields, each artifact
with its links, each constitution's rows, each the rule in force for its requirement, and the records about any
identity. It builds every page from declared reads. Add `?json` to a page's address to see the
answers it used, or ask one read directly at `/read/<read>?<input>=<value>`. The page listens on
127.0.0.1 only and answers GET requests only, as the profile's read surface requires. It loads
nothing from the network and runs no script.

[doc/INSPECTOR_PLAN.md](doc/INSPECTOR_PLAN.md) explains why the inspector reads the sealed snapshot
directly, and what comes next.

```sh
cargo test
```

## Dependencies

One crate, `sha2`, computes SHA-256 (SPECIFICATION.md §2). The web page uses the standard library's
TCP listener.
