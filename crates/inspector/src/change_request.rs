//! The rules in the change requests of a release package, as the trace of an artifact needs them.
//!
//! A change request holds its rules below `## Authoritative`, in blocks of YAML in a small form: a name, a colon, and text, a
//! list, or names and values of its own. An artifact names each rule it came from by the rule's address, such as `RGNT/person`, and
//! by the digest of what the rule holds. Many workflows hold a rule at one address, so the digest decides.

use pgc_ri2_snapshot_format::signature;
use std::collections::BTreeMap;

use pgc_ri2_snapshot_format::digest;

/// What a name holds.
enum Held {
    Text(String),
    List(Vec<Held>),
    Names(Vec<(String, Held)>),
}

/// One rule, or the front of the parents: its heading, its sentences, and where it stands.
pub struct Rule {
    pub change: usize,
    pub file: String,
    pub address: String,
    pub heading: String,
    pub says: Vec<String>,
    pub digest: String,
}

/// Each category of rule: its code, and the headings that end where a name of their own begins.
const CATEGORIES: [(&str, &str, bool); 10] = [
    ("Grant", "RGNT", true),
    ("Trigger", "RTRG", true),
    ("Guard", "RGUA", true),
    ("Action", "RACT", true),
    ("Response", "RRSP", true),
    ("Definition", "RDEF", false),
    ("Constraint", "RCON", false),
    ("Ban", "RBAN", false),
    ("Duty", "RDTY", false),
    ("Trust", "RTRT", false),
];

/// The text that JSON quotes hold.
fn quoted(text: &str) -> Result<String, String> {
    let bad = || format!("these quotes do not hold one text: {text}");
    let inner = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')).ok_or_else(bad)?;
    let (mut units, mut chars) = (Vec::new(), inner.chars());
    while let Some(c) = chars.next() {
        let one = match c {
            '"' => return Err(bad()),
            '\\' => match chars.next() {
                Some(c @ ('"' | '\\' | '/')) => c,
                Some('n') => '\n',
                Some('t') => '\t',
                Some('r') => '\r',
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    units.push(u16::from_str_radix(&hex, 16).map_err(|_| bad())?);
                    continue;
                }
                _ => return Err(bad()),
            },
            c => c,
        };
        units.extend_from_slice(one.encode_utf16(&mut [0; 2]));
    }
    String::from_utf16(&units).map_err(|_| bad())
}

/// Where the first `mark` stands outside quotes and brackets.
fn outside(text: &str, mark: char) -> Option<usize> {
    let (mut depth, mut inside, mut escaped) = (0i32, false, false);
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if inside {
            escaped = c == '\\';
            inside = c != '"';
        } else if c == mark && depth == 0 {
            return Some(i);
        } else {
            match c {
                '"' => inside = true,
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                _ => {}
            }
        }
    }
    None
}

/// A name and what stands after its colon. A quoted name may hold a colon.
fn split(line: &str) -> Result<(String, &str), String> {
    let from = if line.starts_with('"') { outside(line, ':').ok_or(format!("this line has no name: {line}"))? } else { 0 };
    let at = line[from..].match_indices(':').map(|(i, _)| from + i).find(|i| line[i + 1..].is_empty() || line[i + 1..].starts_with(' '))
        .ok_or(format!("this line has no name: {line}"))?;
    let name = if line.starts_with('"') { quoted(&line[..at])? } else { line[..at].to_string() };
    Ok((name, line[at + 1..].trim()))
}

fn flow(text: &str) -> Result<Held, String> {
    let text = text.trim();
    let close = match text.chars().next() {
        Some('[') => ']',
        Some('{') => '}',
        Some('"') => return quoted(text).map(Held::Text),
        _ => return Ok(Held::Text(text.into())),
    };
    let mut rest = text[1..].strip_suffix(close).ok_or(format!("this opens and never closes: {text}"))?;
    let mut parts = Vec::new();
    while let Some(i) = outside(rest, ',') {
        parts.push(&rest[..i]);
        rest = &rest[i + 1..];
    }
    if !rest.trim().is_empty() {
        parts.push(rest);
    }
    if close == ']' {
        return parts.into_iter().map(flow).collect::<Result<_, _>>().map(Held::List);
    }
    parts.into_iter().map(|p| split(p.trim()).and_then(|(k, v)| Ok((k, flow(v)?)))).collect::<Result<_, _>>().map(Held::Names)
}

/// The names from line `i` on that stand `depth` in, and the line after them.
fn block(lines: &[(usize, &str)], mut i: usize, depth: usize) -> Result<(Vec<(String, Held)>, usize), String> {
    let mut found = Vec::new();
    while i < lines.len() && lines[i].0 == depth {
        let (name, rest) = split(lines[i].1)?;
        i += 1;
        let value = if rest == ">-" {
            let mut words = Vec::new();
            while i < lines.len() && lines[i].0 > depth {
                words.push(lines[i].1);
                i += 1;
            }
            Held::Text(words.join(" "))
        } else if rest.is_empty() && i < lines.len() && lines[i].0 > depth {
            let (inner, next) = block(lines, i, lines[i].0)?;
            i = next;
            Held::Names(inner)
        } else {
            flow(rest)?
        };
        found.push((name, value));
    }
    Ok((found, i))
}

/// A text as the generator writes it before it takes the digest: JSON in letters of ASCII alone.
fn ascii(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' '..='~' => out.push(c),
            _ => c.encode_utf16(&mut [0; 2]).iter().for_each(|u| out.push_str(&format!("\\u{u:04x}"))),
        }
    }
    out.push('"');
}

fn json(v: &Held, out: &mut String) {
    match v {
        Held::Text(t) => ascii(t, out),
        Held::List(l) => {
            out.push('[');
            for (i, x) in l.iter().enumerate() {
                out.push_str(if i > 0 { ", " } else { "" });
                json(x, out);
            }
            out.push(']');
        }
        Held::Names(n) => {
            let sorted: BTreeMap<&str, &Held> = n.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push('{');
            for (i, (k, x)) in sorted.into_iter().enumerate() {
                out.push_str(if i > 0 { ", " } else { "" });
                ascii(k, out);
                out.push_str(": ");
                json(x, out);
            }
            out.push('}');
        }
    }
}

fn digest_of(v: &Held) -> String {
    let mut text = String::new();
    json(v, &mut text);
    digest(text.as_bytes())
}

fn snake(text: &str) -> String {
    let words: Vec<String> = text.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|w| !w.is_empty()).map(str::to_lowercase).collect();
    words.join("_").trim_matches('_').to_string()
}

fn address(category: &str, heading: &str) -> Result<String, String> {
    let (_, code, begins) = CATEGORIES.iter().find(|c| c.0 == category).ok_or(format!("{heading}: no category is called {category}"))?;
    let name = match heading.split_once(" · ") {
        _ if !begins => snake(heading),
        Some((part, rest)) => format!("{}{}", if part == "Who may learn" { "learn_" } else { "" }, snake(rest)),
        None => String::new(),
    };
    Ok(if name.is_empty() { code.to_string() } else { format!("{code}/{name}") })
}

/// The number of the change that a file belongs to, by its name: `CR_1_FORGET_CONTACT.md` belongs to change 1.
fn number(path: &str) -> Option<usize> {
    path.rsplit('/').next()?.strip_prefix("CR_")?.split('_').next()?.parse().ok()
}

/// The text of every block of rules. The last block of a file holds its cases, or where they start, and no rule.
fn blocks(text: &str) -> Option<String> {
    let below = text.split_once("\n## Authoritative\n")?.1;
    let below = ["\n### Test cases\n", "\n### Where test cases start\n"].iter().fold(below, |b, h| b.split_once(h).map_or(b, |(rules, _)| rules));
    let found: Vec<&str> = below.split("```yaml\n").skip(1).filter_map(|b| Some(b.split_once("```")?.0)).collect();
    (!found.is_empty()).then(|| found.join("\n"))
}

/// Every rule of these change requests, those of a later change first. Files are given by path and text.
pub fn rules(files: &[(String, String)]) -> Result<Vec<Rule>, String> {
    let mut files: Vec<(usize, &str, &str)> = files.iter().filter_map(|(p, t)| Some((number(p)?, p.as_str(), t.as_str()))).collect();
    files.sort();
    let (mut found, mut front): (Vec<Rule>, BTreeMap<String, Held>) = (Vec::new(), BTreeMap::new());
    for (change, path, text) in files {
        let below = blocks(text).ok_or(format!("{path}: it holds no rules"))?;
        let below = below.as_str();
        let lines: Vec<(usize, &str)> = below.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .map(|l| (l.len() - l.trim_start_matches(' ').len(), l.trim())).collect();
        let (names, end) = block(&lines, 0, 0).map_err(|e| format!("{path}: {e}"))?;
        if end < lines.len() {
            return Err(format!("{path}: this line stands in the wrong column: {}", lines[end].1));
        }
        let parent = path.contains("_PARENT_");
        for (heading, held) in names {
            let category = match &held {
                Held::Names(n) => n.iter().find(|(k, _)| k == "category").and_then(|(_, v)| if let Held::Text(t) = v { Some(t.clone()) } else { None }),
                _ => None,
            };
            if let Some(category) = category {
                found.push(Rule { change, file: path.into(), address: address(&category, &heading)?, says: said(below, &heading), digest: digest_of(&held), heading });
            } else if parent && matches!(held, Held::Text(_)) && heading != "question" {
                front.insert(heading, held);
            }
        }
        // the front of a parent, on the fronts before it
        if parent {
            let whole = Held::Names(std::mem::take(&mut front).into_iter().collect());
            found.push(Rule { change, file: path.into(), address: "front".into(), heading: "the first lines of the parent".into(), says: Vec::new(), digest: digest_of(&whole) });
            if let Held::Names(n) = whole {
                front = n.into_iter().collect();
            }
        }
    }
    found.sort_by_key(|r| std::cmp::Reverse(r.change));
    Ok(found)
}

/// The sentences that the generator wrote above a rule. How far a shared rule reaches is no sentence of it.
fn said(text: &str, heading: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let named = |l: &str| !l.starts_with([' ', '#']) && split(l).is_ok_and(|(n, _)| n == heading);
    let at = lines.iter().position(|l| named(l)).unwrap_or(0);
    let from = lines[..at].iter().rposition(|l| !l.starts_with("# ")).map_or(0, |i| i + 1);
    lines[from..at].iter().map(|l| l[2..].to_string()).filter(|l| !l.starts_with("Moat: ")).collect()
}

/// The key whose holder approved change `n`. `owner` must have signed that key's appointment for the domain, and
/// that key the change's rules.
pub fn approved_by(manifest: &str, owner: &str, n: usize) -> Result<String, String> {
    let named = |mut lines: Box<dyn Iterator<Item = &str> + '_>, name: &str| lines.find_map(|l| l.trim().strip_prefix(name).map(String::from));
    let own = || manifest.lines().skip_while(move |l| l.trim() != format!("- cr: {n}")).skip(1).take_while(|l| !l.trim_start().starts_with("- cr: "));
    let top = || manifest.lines().take_while(|l| *l != "changes:");
    let missing = || format!("nobody approved CR_{n}");
    let (system, key) = (named(Box::new(top()), "system: ").ok_or_else(missing)?, named(Box::new(top()), "key: ").ok_or_else(missing)?);
    let appointment = named(Box::new(top()), "appointment: ").ok_or(format!("the owner appointed nobody to approve the rules of {system}"))?;
    signature::check_statement(owner, &appointment, &format!("appoint {system} {key}")).map_err(|why| format!("the owner did not appoint the key that approves the rules of {system}: {why}"))?;
    let (rules, signed) = (named(Box::new(own()), "rules: ").ok_or_else(missing)?, named(Box::new(own()), "signature: ").ok_or_else(missing)?);
    signature::check_statement(&key, &signed, &format!("approve {system} CR_{n} {rules}")).map_err(|why| format!("the approval of CR_{n}: {why}"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT: &str = "# CR_0 · shop\n\n## Authoritative\n\n### Shared rules\n\n```yaml\ndomain: shop\nwhy: It sells.\n\n# ---- What is always true ----\n\n# No two items share a title.\n# Moat: every workflow.\nOne item · each title:\n  category: Constraint\n  unique:\n    record: item\n    fields: [title, \"a: b\"]\n  otherwise: \"Déjà \\\"vu\\\".\"\n```\n";

    #[test]
    fn a_rule_is_found_by_its_address_and_digest_with_its_sentence() {
        let found = rules(&[("requirements/change_requests/cr_0/CR_0_PARENT_SHOP.md".into(), PARENT.into())]).unwrap();
        let r = found.iter().find(|r| r.address == "RCON/one_item_each_title").unwrap();
        assert_eq!(r.says, ["No two items share a title."]);
        // what Python's json.dumps gives with sorted keys
        let text = r#"{"category": "Constraint", "otherwise": "D\u00e9j\u00e0 \"vu\".", "unique": {"fields": ["title", "a: b"], "record": "item"}}"#;
        assert_eq!(r.digest, digest(text.as_bytes()));
        assert_eq!(found.iter().find(|r| r.address == "front").unwrap().digest, digest(br#"{"domain": "shop", "why": "It sells."}"#));
    }

    #[test]
    fn a_parent_holds_its_rules_in_several_blocks() {
        let one = rules(&[("cr_0/CR_0_PARENT_SHOP.md".into(), PARENT.into())]).unwrap();
        let split = PARENT.replace("why: It sells.\n", "why: It sells.\n```\n\n### Information model\n\n```yaml\n") + "\n### Where test cases start\n\n```yaml\nstarts:\n  nothing:\n    given: nothing\n```\n";
        let many = rules(&[("cr_0/CR_0_PARENT_SHOP.md".into(), split)]).unwrap();
        let told = |r: &[Rule]| r.iter().map(|r| (r.address.clone(), r.digest.clone(), r.says.clone())).collect::<Vec<_>>();
        assert_eq!(told(&one), told(&many));
    }

    #[test]
    fn quotes_hold_one_text() {
        assert_eq!(quoted(r#""yes""#).as_deref(), Ok("yes"));
        assert_eq!(quoted(r#""a \"b\" \u00e9 \ud83d\ude00""#).as_deref(), Ok("a \"b\" é 😀"));
        assert!(quoted(r#""a" b""#).is_err());
    }

    #[test]
    fn an_approval_counts_only_under_its_signature() {
        let at = std::env::temp_dir().join(format!("pgc-approval-{}", std::process::id()));
        let _ = std::fs::remove_file(&at);
        let key = signature::person_key(&at).unwrap();
        let signed = signature::sign_statement(&at, "approve shop CR_1 1a2b").unwrap();
        let appointed = signature::sign_statement(&at, &format!("appoint shop {key}")).unwrap();
        std::fs::remove_file(&at).unwrap();
        let owner = key.as_str();
        let m = format!("system: shop\nkey: {key}\nappointment: {appointed}\nchanges:\n  - cr: 0\n    request: a\n  - cr: 1\n    request: b\n    approval:\n      rules: 1a2b\n      signature: {signed}\n");
        assert_eq!(approved_by(&m, owner, 1).as_ref(), Ok(&key));
        assert_eq!(approved_by(&m, owner, 0).unwrap_err(), "nobody approved CR_0");
        for (a, b) in [("1a2b", "1a2c"), ("system: shop", "system: bank"), ("- cr: 1", "- cr: 2")] {
            assert!((1..3).all(|n| approved_by(&m.replace(a, b), owner, n).is_err()), "{b}");
        }
        // somebody names and appoints a key of their own, and signs the rules with it
        let other = signature::person_key(&at).unwrap();
        let sign = |said: &str| signature::sign_statement(&at, said).unwrap();
        let forged = m.replace(&key, &other).replace(&appointed, &sign(&format!("appoint shop {other}"))).replace(&signed, &sign("approve shop CR_1 1a2b"));
        std::fs::remove_file(&at).unwrap();
        assert_eq!(approved_by(&forged, &other, 1).as_ref(), Ok(&other));
        assert!(approved_by(&forged, owner, 1).unwrap_err().contains("the owner did not appoint the key"));
    }
}
