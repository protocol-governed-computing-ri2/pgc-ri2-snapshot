//! `inspect`: answer the reads a sealed snapshot declares, to a reader that has standing.
//!
//! `inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <actor>] <read> [<input>=<value> ...]`
//! prints the answer in canonical form, or the refusal. `--reads` lists the declared reads. `--show
//! <name>` prints one leaf indented for people, and `--view <name>` prints its reading view.
//! `--serve [--port <n>] [--open]` serves the answers as a web page on 127.0.0.1. Every form opens the
//! snapshot only after acceptance checks 1 to 5 pass. With `--explain <file>`, the page shows the platform's
//! explanation of each condition beside it. With `--concerns <file>`, it shows the platform by its concerns.
//!
//! **Every read is determined, and leaves a record in the evidence folder** (`access.rs`). The
//! snapshot's identifications say how the inspector knows a reader. `--token` names the file of
//! the operator token. `--as` names a reader identified by a declared name. A reader that shows
//! neither is unidentified. The profile's readers decide who may read. `inspect --new-token <file>`
//! writes a new token.
//!
//! `inspect --release <package>` verifies a release package and writes nothing (`release.rs`).
//! `--trace --owner <public key file> <identity>...` then follows each artifact named back to the rules behind
//! it, and to the key that approved them and that this owner appointed,
//! and `--view <identity>...` prints the reading view of each artifact named, in order.
//! A stranger checks a release without access to the platform (AI-16), so these need no token.

mod change_request;
mod release;
mod web;

use std::path::Path;

use pgc_ri2_snapshot_format::{accept, from_canonical};
use pgc_ri2_snapshot_inspector::access::{self, UNIDENTIFIED};
use pgc_ri2_snapshot_inspector::{canonical_text, pretty, view, Inputs, Snapshot};

const USAGE: &str = "usage: inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <actor>] <read> [<input>=<value> ...]
       inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <actor>] --reads
       inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <actor>] --show <leaf-name>
       inspect <snapshot-dir> --evidence <dir> [--token <file> | --as <actor>] --view <leaf-name>
       inspect <snapshot-dir|store-dir> --evidence <dir> --token <file> [--explain <file>] [--concerns <file>] --serve [--port <n>] [--open]
       inspect --new-token <file>
       inspect --release <package> [--trust <public key file> | --trace --owner <public key file> <identity>... | --view <identity>...]";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args.iter().map(String::as_str).collect::<Vec<_>>()));
}

fn refuse(why: &str) -> i32 {
    println!("refused: {why}");
    1
}

/// How a reader asked to be identified.
#[derive(Default)]
struct Shown<'a> {
    evidence: Option<&'a str>,
    token: Option<&'a str>,
    claimed_name: Option<&'a str>,
    explain: Option<&'a str>,
    concerns: Option<&'a str>,
}

fn run(a: &[&str]) -> i32 {
    if let ["--new-token", file] = a {
        return match access::new_token(Path::new(file)) {
            Ok(()) => {
                println!("wrote a new operator token to {file}. Only its owner can read it.");
                0
            }
            Err(why) => refuse(&why),
        };
    }
    if let ["--release", package, "--trace", "--owner", owner, identities @ ..] = a {
        if identities.is_empty() {
            return refuse("--trace names at least one artifact");
        }
        let key = pgc_ri2_snapshot_format::signature::read_public(Path::new(owner));
        return match key.and_then(|k| release::trace(Path::new(package), &k, identities)) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(why) => refuse(&format!("release {package}: {why}")),
        };
    }
    if let ["--release", package, "--view", identities @ ..] = a {
        if identities.is_empty() {
            return refuse("--view names at least one artifact");
        }
        return match release::view(Path::new(package), identities) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(why) => refuse(&format!("release {package}: {why}")),
        };
    }
    if let ["--release", package, trust @ ..] = a {
        let trusted = match trust {
            [] => Ok(None),
            ["--trust", file] => pgc_ri2_snapshot_format::signature::read_public(Path::new(file)).map(Some),
            _ => {
                eprintln!("{USAGE}");
                return 2;
            }
        };
        return match trusted.and_then(|t| release::verify_by(Path::new(package), t.as_deref())) {
            Ok(line) => {
                println!("{line}");
                0
            }
            Err(why) => refuse(&format!("release {package}: {why}")),
        };
    }
    let [dir, rest @ ..] = a else {
        eprintln!("{USAGE}");
        return 2;
    };
    let mut rest: &[&str] = rest;
    let dir = Path::new(dir);
    let mut shown = Shown::default();
    loop {
        match rest {
            ["--evidence", e, more @ ..] => (shown.evidence, rest) = (Some(*e), more),
            ["--token", t, more @ ..] => (shown.token, rest) = (Some(*t), more),
            ["--as", c, more @ ..] => (shown.claimed_name, rest) = (Some(*c), more),
            ["--explain", f, more @ ..] => (shown.explain, rest) = (Some(*f), more),
            ["--concerns", f, more @ ..] => (shown.concerns, rest) = (Some(*f), more),
            _ => break,
        }
    }
    let Some(evidence) = shown.evidence.map(Path::new) else {
        return refuse("every read leaves a record: give --evidence <dir>");
    };
    if let ["--serve", options @ ..] = rest {
        let args = options.strip_suffix(&["--open"]).unwrap_or(options);
        let port = match args {
            [] => 7878,
            ["--port", p] => match p.parse() {
                Ok(port) => port,
                Err(_) => return refuse(&format!("{p} is not a port")),
            },
            _ => return refuse(USAGE),
        };
        let open = args.len() != options.len();
        for given in [shown.explain.map(|f| web::explain(Path::new(f))), shown.concerns.map(|f| web::concerns(Path::new(f)))] {
            if let Some(Err(why)) = given {
                return refuse(&why);
            }
        }
        if dir.join(pgc_ri2_snapshot_format::names::INDEX).is_file() {
            let Some(file) = shown.token else { return refuse("the snapshot explorer needs --token <file>"); };
            return web::serve_store(dir, Path::new(file), port, evidence, open);
        }
        return match Snapshot::open(dir, Some(evidence)) {
            Ok(snap) => web::serve(&snap, port, identify(&snap, dir, &shown).1, evidence, open),
            Err(why) => refuse(&format!("snapshot {}: {why}", dir.display())),
        };
    }
    let snap = match Snapshot::open(dir, Some(evidence)) {
        Ok(s) => s,
        Err(why) => return refuse(&format!("snapshot {}: {why}", dir.display())),
    };
    let (principal, _, note) = identify(&snap, dir, &shown);
    let refuse_read = |why: String| refuse(&match &note {
        Some(n) => format!("{why} ({n})"),
        None => why,
    });
    match rest {
        ["--reads"] => match snap.determined(&principal, evidence, "declared_reads", &Inputs::new(), |s| {
            Ok(s.reads().into_iter().map(|(id, d)| {
                let names = |k: &str| d.get(k).map(|m| m.map().keys().collect::<Vec<_>>().join(", ")).unwrap_or_default();
                format!("{id}\n  inputs: {}\n  answer: {}", names("inputs"), names("answer"))
            }).collect::<Vec<_>>())
        }) {
            Ok(lines) => {
                lines.iter().for_each(|l| println!("{l}"));
                0
            }
            Err(why) => refuse_read(why),
        },
        ["--show", name] => match snap.determined(&principal, evidence, &format!("leaf:{name}"), &Inputs::new(), |_| show(dir, name)) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(why) => refuse_read(why),
        },
        ["--view", name] => match snap.determined(&principal, evidence, &format!("leaf:{name}"), &Inputs::new(), |_| view_of(dir, name)) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(why) => refuse_read(why),
        },
        [read, inputs @ ..] if !read.starts_with("--") => {
            let mut parsed = Inputs::new();
            for i in inputs {
                let Some((k, v)) = i.split_once('=') else {
                    return refuse(&format!("{i} is not <input>=<value>"));
                };
                parsed.insert(k.to_string(), v.to_string());
            }
            match snap.read_as(&principal, evidence, read, &parsed) {
                Ok(answer) => {
                    println!("{}", canonical_text(&answer));
                    0
                }
                Err(why) => refuse_read(why),
            }
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// The reader's principal, the operator token when the reader showed a valid one, and a note on
/// why a reader that showed something stays unidentified. The identifications decide what
/// counts: the token identifies the reader whose credential it is, and `--as` names a reader
/// identified by a declared name.
fn identify(snap: &Snapshot, dir: &Path, shown: &Shown) -> (String, Option<String>, Option<String>) {
    if let Some(t) = shown.token {
        return match access::operator_token(dir, Path::new(t)).and_then(|token| snap.token_holder().map(|actor| (actor, token))) {
            Ok((actor, token)) => (actor, Some(token), None),
            Err(why) => (UNIDENTIFIED.into(), None, Some(why)),
        };
    }
    if let Some(name) = shown.claimed_name {
        return match snap.named_actor(name) {
            Some(actor) => (actor, None, None),
            None => (UNIDENTIFIED.into(), None, Some(format!("no reader {name} is identified by the name a reader gives, so --as {name} counts for nothing"))),
        };
    }
    (UNIDENTIFIED.into(), None, Some("no --token was given".into()))
}

/// One leaf, found by its name, indented for people.
fn show(dir: &Path, name: &str) -> Result<String, String> {
    accept::check(dir)?;
    let leaf = accept::leaf(dir, name)?;
    if leaf.leaf_type == "component" {
        return Ok(format!("{name}: a component of {} bytes, digest {}", leaf.bytes.len(), leaf.digest));
    }
    let value = from_canonical(&leaf.bytes).map_err(|r| r.0)?;
    Ok(format!("# {name}\n# {}  digest {}\n{}", leaf.path.display(), leaf.digest, pretty(&value)))
}

/// One artifact leaf, found by its name, as its reading view.
fn view_of(dir: &Path, name: &str) -> Result<String, String> {
    accept::check(dir)?;
    let leaf = accept::leaf(dir, name)?;
    if leaf.leaf_type == "component" {
        return Err(format!("{name} is a component, and only an artifact has a reading view"));
    }
    Ok(view(&from_canonical(&leaf.bytes).map_err(|r| r.0)?))
}
