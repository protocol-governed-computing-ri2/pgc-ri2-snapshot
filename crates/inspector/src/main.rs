//! `inspect`: answer the reads a sealed snapshot declares.
//!
//! `inspect <snapshot-dir> [--evidence <dir>] <read> [<input>=<value> ...]` prints the answer in
//! canonical form, or the refusal. `--reads` lists the declared reads. `--show <name>` prints one
//! leaf indented for people. `--serve [--port <n>]` serves the answers as a web page on 127.0.0.1.
//! Every form opens the snapshot only after acceptance checks 1 to 5 pass.
//!
//! `inspect --release <package>` verifies a release package and writes nothing (`release.rs`).
//! `--trace <identity>` then follows one artifact of its head back to the ledger questions behind it.

mod release;
mod web;

use std::path::Path;

use pgc_ri2_snapshot_format::{accept, from_canonical};
use pgc_ri2_snapshot_inspector::{canonical_text, pretty, Inputs, Snapshot};

const USAGE: &str = "usage: inspect <snapshot-dir> [--evidence <dir>] <read> [<input>=<value> ...]
       inspect <snapshot-dir> [--evidence <dir>] --reads
       inspect <snapshot-dir> [--evidence <dir>] --serve [--port <n>]
       inspect <snapshot-dir> --show <leaf-name>
       inspect --release <package> [--trace <identity>]";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args.iter().map(String::as_str).collect::<Vec<_>>()));
}

fn refuse(why: &str) -> i32 {
    println!("refused: {why}");
    1
}

fn run(a: &[&str]) -> i32 {
    if let ["--release", package, "--trace", identity] = a {
        return match release::trace(Path::new(package), identity) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(why) => refuse(&format!("release {package}: {why}")),
        };
    }
    if let ["--release", package] = a {
        return match release::verify(Path::new(package)) {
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
    let dir = Path::new(dir);
    let (evidence, rest) = match rest {
        ["--evidence", e, more @ ..] => (Some(Path::new(*e)), more),
        _ => (None, rest),
    };
    if let ["--show", name] = rest {
        return match show(dir, name) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(why) => refuse(&why),
        };
    }
    let snap = match Snapshot::open(dir, evidence) {
        Ok(s) => s,
        Err(why) => return refuse(&format!("snapshot {}: {why}", dir.display())),
    };
    match rest {
        ["--reads"] => {
            for (id, d) in snap.reads() {
                let names = |k: &str| d.get(k).map(|m| m.map().keys().collect::<Vec<_>>().join(", ")).unwrap_or_default();
                println!("{id}\n  inputs: {}\n  answer: {}", names("inputs"), names("answer"));
            }
            0
        }
        ["--serve"] => web::serve(&snap, 7878),
        ["--serve", "--port", p] => match p.parse() {
            Ok(port) => web::serve(&snap, port),
            Err(_) => refuse(&format!("{p} is not a port")),
        },
        [read, inputs @ ..] if !read.starts_with("--") => {
            let mut parsed = Inputs::new();
            for i in inputs {
                let Some((k, v)) = i.split_once('=') else {
                    return refuse(&format!("{i} is not <input>=<value>"));
                };
                parsed.insert(k.to_string(), v.to_string());
            }
            match snap.answer(read, &parsed) {
                Ok(answer) => {
                    println!("{}", canonical_text(&answer));
                    0
                }
                Err(why) => refuse(&why),
            }
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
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
