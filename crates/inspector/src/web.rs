//! The web page: the same declared reads, for people.
//!
//! The server listens on 127.0.0.1 only, as the profile's read surface requires
//! (`reach: local_read_tool_on_same_host`), and answers GET requests only. Pages use each seal's
//! declared reads and accepted root metadata. Add `?json` to see the answers a page used.
//! The page loads nothing from the network and runs no script.
//!
//! **Reaching 127.0.0.1 gives no standing (AI-18).** When the operator token identifies a
//! reader, the server starts only with that token, and opens or prints an address that carries
//! it. The browser shows the token once, in `?token=`, and the server keeps it in a cookie after
//! that. `?as=` names a reader identified by a declared name. Every other request is unidentified,
//! and gets a refusal with a record unless the profile gives every caller standing.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

use pgc_ri2_snapshot_format::Value;
use pgc_ri2_snapshot_inspector::access::{same_token, UNIDENTIFIED};
use pgc_ri2_snapshot_inspector::{canonical_text, map, pretty, Inputs, Snapshot};

mod authorization;
mod rules;
mod kind_index;
mod explorer;

type Response = (&'static str, &'static str, String);

enum Site<'a> {
    Single(&'a Snapshot),
    Store(explorer::Store),
}

pub fn serve_store(dir: &Path, file: &Path, port: u16, evidence: &Path, open: bool) -> i32 {
    match explorer::Store::open(dir, file, evidence) {
        Ok((store, token)) => listen(Site::Store(store), port, Some(token), evidence, open),
        Err(why) => { println!("refused: {why}"); 1 }
    }
}

const COOKIE: &str = "ri2_token";

pub fn serve(snap: &Snapshot, port: u16, token: Option<String>, evidence: &Path, open: bool) -> i32 {
    if let (Ok(actor), None) = (snap.token_holder(), &token) {
        println!("refused: the operator token identifies {actor}, and the page needs it: give --token <file>");
        return 1;
    }
    listen(Site::Single(snap), port, token, evidence, open)
}

fn listen(site: Site, port: u16, token: Option<String>, evidence: &Path, open: bool) -> i32 {
    let label = match &site {
        Site::Single(snap) => format!("snapshot {}", snap.identity),
        Site::Store(_) => "snapshot explorer".to_owned(),
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            println!("refused: cannot listen on 127.0.0.1:{port}: {e}");
            return 1;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let mut url = format!("http://127.0.0.1:{port}/");
    if let Some(t) = &token {
        url.push_str("?token=");
        url.push_str(t);
    }
    if open && open_browser(&url) {
        println!("serving {label} on port {port} in your browser");
    } else {
        if open {
            eprintln!("Could not open the browser automatically. Open the complete private URL below.");
        }
        println!("serving {label} at {url}");
    }
    for stream in listener.incoming().flatten() {
        let _ = handle(&site, stream, token.as_deref(), evidence);
    }
    0
}

#[cfg(target_os = "macos")]
fn open_browser(url: &str) -> bool {
    // Pass the private URL on stdin so the token never appears in the process arguments.
    use std::process::{Command, Stdio};
    let Ok(mut child) = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript"])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() else { return false };
    // The URL consists only of a fixed loopback origin, a numeric port and an optional hex token.
    let sent = child.stdin.take().is_some_and(|mut input| writeln!(input, r#"
        ObjC.import("AppKit");
        const url = $.NSURL.URLWithString("{url}");
        if (!$.NSWorkspace.sharedWorkspace.openURL(url)) throw Error("Could not open URL");
    "#).is_ok());
    child.wait().is_ok_and(|status| status.success()) && sent
}

#[cfg(not(target_os = "macos"))]
fn open_browser(_url: &str) -> bool { false }

/// A valid token in the URL starts a cookie. A valid cookie continues the session.
fn operator(request: &str, query: &str, token: Option<&str>) -> Option<bool> {
    let in_query = query.split('&').filter_map(|q| q.split_once('=')).find(|(k, _)| *k == "token").map(|(_, v)| decode(v));
    let in_cookie = request.lines().filter_map(|l| l.split_once(':')).filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';').map(str::trim).filter_map(|c| c.split_once('=')).collect::<Vec<_>>())
        .find(|(k, _)| *k == COOKIE).map(|(_, v)| v.to_string());
    if let Some(t) = token {
        if in_query.as_deref().is_some_and(|q| same_token(q, t)) {
            return Some(true);
        }
        if in_cookie.as_deref().is_some_and(|c| same_token(c, t)) {
            return Some(false);
        }
    }
    None
}

/// The reader's principal: the actor the operator token identifies, when the request shows the
/// token in its query or its cookie; the reader it names in `?as=`, when a declared name identifies
/// that reader; otherwise unidentified. The flag says whether to keep the token in a cookie.
fn reader(snap: &Snapshot, query: &str, authenticated: Option<bool>) -> (String, bool) {
    if let (Some(keep), Ok(actor)) = (authenticated, snap.token_holder()) {
        return (actor, keep);
    }
    let named = query.split('&').filter_map(|q| q.split_once('=')).find(|(k, _)| *k == "as").and_then(|(_, v)| snap.named_actor(&decode(v)));
    (named.unwrap_or_else(|| UNIDENTIFIED.into()), false)
}

// A request can span several TCP packets. Never decide standing on partial headers.
fn request_head(stream: &mut impl Read) -> std::io::Result<String> {
    let mut buf = [0u8; 16384];
    let mut n = 0;
    while n < buf.len() {
        let start = n.saturating_sub(3);
        let read = stream.read(&mut buf[n..])?;
        if read == 0 { break; }
        n += read;
        if let Some(end) = buf[start..n].windows(4).position(|s| s == b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&buf[..start + end + 4]).into_owned());
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "incomplete or oversized HTTP headers"))
}

fn handle(site: &Site, mut stream: TcpStream, token: Option<&str>, evidence: &Path) -> std::io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    let request = request_head(&mut stream)?;
    let mut parts = request.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    let ((status, kind, body), keep) = if method == "GET" {
        dispatch(site, target, &request, token, evidence)
    } else {
        (("405 Method Not Allowed", "text/plain", "The inspector answers GET requests only.\n".to_string()), false)
    };
    let cookie = match (keep, token) {
        (true, Some(t)) => format!("Set-Cookie: {COOKIE}={t}; Path=/; HttpOnly; SameSite=Strict\r\n"),
        _ => String::new(),
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\n{cookie}Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())
}

fn dispatch(site: &Site, target: &str, request: &str, token: Option<&str>, evidence: &Path) -> (Response, bool) {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let authenticated = operator(request, query, token);
    if target.split('?').next() == Some("/") && token.is_some() && authenticated.is_none() {
        if query.split('&').any(|pair| pair.starts_with("token=")) {
            eprintln!("Inspector sign-in failed. The browser sent a token that does not match this server.");
        } else {
            eprintln!("Inspector sign-in failed. The browser sent no token in the URL and no valid operator cookie.");
        }
    }
    match site {
        Site::Single(snap) => {
            let (principal, keep) = reader(snap, query, authenticated);
            (route(snap, target, &principal, evidence, false), keep)
        }
        Site::Store(store) => match authenticated {
            Some(keep) => (store.route(target, evidence), keep),
            None => (store.denied(target, evidence), false),
        },
    }
}

fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or(()) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn route(snap: &Snapshot, target: &str, principal: &str, evidence: &Path, scoped: bool) -> Response {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = decode(path);
    let json = query.split('&').any(|q| q == "json");
    // A reader without standing gets one refusal, with its record, and no page (SM-13).
    if snap.standing(principal).is_err() {
        let why = snap.determined(principal, evidence, &format!("page:{path}"), &Inputs::new(), |_| Ok(())).err().unwrap_or_default();
        let help = if principal == UNIDENTIFIED && snap.token_holder().is_ok() {
            if query.split('&').any(|pair| pair.starts_with("token=")) {
                "<p>The URL token does not match this inspector. Use this server’s current URL or restart with <code>--serve --open</code> on macOS.</p>"
            } else {
                "<p>No URL token or valid operator cookie arrived. On macOS restart with <code>--serve --open</code>. Otherwise open the full URL printed by the inspector. Allow cookies for 127.0.0.1.</p>"
            }
        } else { "" };
        return ("403 Forbidden", "text/html", layout("Refused", &format!("<p class=refused>refused: {}</p>{help}", esc(&why)), None));
    }
    if let Some(read) = path.strip_prefix("/read/") {
        let inputs: Inputs = query.split('&').filter_map(|q| q.split_once('=')).filter(|(k, _)| !["token", "as"].contains(k))
            .map(|(k, v)| (decode(k), decode(v))).collect();
        return match snap.read_as(principal, evidence, read, &inputs) {
            Ok(a) => ("200 OK", "application/json", canonical_text(&a) + "\n"),
            Err(why) => ("400 Bad Request", "application/json", canonical_text(&map(vec![("refused", Value::Str(why))])) + "\n"),
        };
    }
    let mut page = Page { snap, used: Vec::new(), principal, evidence };
    let built = match path.as_str() {
        "/" => page.overview(),
        "/kinds" => page.kinds(),
        "/kind-index" => page.kind_index(query),
        "/operations" => page.operations("."),
        "/authorization" => page.authorization(query),
        "/rules" | "/patterns" => page.rules(query, path == "/patterns"),
        "/profile" => page.profile(),
        "/members" => page.members(scoped),
        p => match p.split_once('/').map(|(_, r)| r).and_then(|r| r.split_once('/')) {
            Some(("kind", k)) => page.kind(k),
            Some(("artifact", id)) => page.artifact(id),
            Some(("records", id)) => page.records(id),
            _ => return ("404 Not Found", "text/html", layout("Not found", &format!("<p>No page at <code>{}</code>.</p>", esc(&path)), None)),
        },
    };
    if json {
        let used = Value::List(page.used);
        return ("200 OK", "application/json", canonical_text(&used) + "\n");
    }
    match built {
        Ok((title, body)) => ("200 OK", "text/html", layout(&title, &body, Some((&path, snap, principal, scoped)))),
        Err(why) => ("400 Bad Request", "text/html", layout("Refused", &format!("<p class=refused>refused: {}</p>", esc(&why)), None)),
    }
}

/// The lane of a kind that people author: its road and its track, such as `domain behavior`.
fn lane(e: &Value) -> String {
    [e.str_at(&["road"]), e.str_at(&["track"])].into_iter().flatten().collect::<Vec<_>>().join(" ")
}

/// Whether people author this kind. Runs produce the others, at level 0. They have no code, and a
/// snapshot holds none of their records.
fn authored(e: &Value) -> bool {
    e.get("code").is_some()
}

/// The definition the registry lists for a kind.
fn definition(vocab: &Value, kind: &str) -> Option<String> {
    vocab.get("registry")?.list().iter().find(|e| e.str_at(&["kind"]) == Some(kind))?.str_at(&["definition"]).map(String::from)
}

/// The kinds that runs produce, each with a link to its definition.
fn produced(entries: &[Value]) -> String {
    let mut out = String::from("<h2>Kinds that runs produce</h2><p class=muted>Runs write these records to the evidence and the domains' stores. A snapshot holds none of them.</p><table><tr><th>Kind</th><th>Road</th><th>Category</th></tr>");
    for e in entries.iter().filter(|e| !authored(e)) {
        let kind = esc(e.str_at(&["kind"]).unwrap_or(""));
        out.push_str(&format!(
            "<tr><td><a href=\"./kind/{kind}\">{kind}</a></td><td>{}</td><td>{}</td></tr>",
            esc(e.str_at(&["road"]).unwrap_or("")), esc(e.str_at(&["category"]).unwrap_or(""))
        ));
    }
    out + "</table>"
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn link(id: &str) -> String {
    format!("<a href=\"./artifact/{0}\"><code>{0}</code></a>", esc(id))
}

/// Escape text, and turn each artifact identity in it into a link.
fn linked(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_lowercase() && (i == 0 || !(chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_')) {
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_lowercase() || chars[j] == '_') {
                j += 1;
            }
            if j + 2 < chars.len() && chars[j] == ':' && chars[j + 1] == ':' && chars[j + 2].is_ascii_uppercase() {
                let mut k = j + 2;
                while k < chars.len() && (chars[k].is_ascii_uppercase() || chars[k].is_ascii_digit() || chars[k] == '_') {
                    k += 1;
                }
                let id: String = chars[i..k].iter().collect();
                out.push_str(&format!("<a href=\"./artifact/{0}\">{0}</a>", esc(&id)));
                i = k;
                continue;
            }
            out.push_str(&esc(&chars[i..j].iter().collect::<String>()));
            i = j;
            continue;
        }
        out.push_str(&esc(&chars[i].to_string()));
        i += 1;
    }
    out
}

fn context(snap: &Snapshot, principal: &str) -> String {
    let mut fields = String::new();
    let mut field = |label: &str, value: &str| {
        fields.push_str(&format!("<div><dt>{label}</dt><dd>{}</dd></div>", esc(value)));
    };
    if let Ok(name) = pgc_ri2_snapshot_format::names::parse(&snap.name) {
        let platform = name.platform.as_ref().unwrap_or(&name.own);
        field("Platform", &format!("{}.{}", platform.system, platform.number));
        if name.platform.is_some() {
            field(if name.part == "manifest" { "Federation" } else { "Domain" }, &name.own.system);
        }
        field("Release", &name.own.number.to_string());
        field("Part", &name.part);
    }
    field("Artifact leaves", &format!("{} of {}", snap.artifact_count(), snap.leaves));
    let actor = snap.actors().into_iter().find(|(id, _, _)| *id == principal)
        .map(|(_, name, _)| name).unwrap_or(principal);
    field("Reader", actor);
    format!(r#"<dl class="context wrap">{fields}<div><dt>Identity</dt><dd><a href="./" title="{}"><code>{}…</code></a></dd></div></dl>"#,
        esc(&snap.identity), esc(&snap.identity.chars().take(12).collect::<String>()))
}

fn layout(title: &str, body: &str, page: Option<(&str, &Snapshot, &str, bool)>) -> String {
    let mut nav = String::new();
    let mut base = "/".to_owned();
    if let Some((_, snap, _, true)) = page {
        base = format!("/s/{}/", snap.identity);
        nav.push_str(r#"<a href="/">All Systems</a><a href="/seals">Explorer</a>"#);
        if snap.name.ends_with(":manifest") {
            nav.push_str(&format!(r#"<a href="/family/{}/rules">Family rules</a>"#, snap.identity));
        }
    }
    for (path, label) in [("/", "Snapshot"), ("/kinds", "Kinds map"), ("/kind-index", "Kind index"), ("/authorization", "Authorization"), ("/operations", "Workflows"),
                          ("/rules", "Rules"), ("/patterns", "Patterns"), ("/profile", "Profile"), ("/members", "Members")] {
        let current = if page.is_some_and(|(p, _, _, _)| p == path) { " aria-current=page" } else { "" };
        nav.push_str(&format!(r#"<a href=".{path}"{current}>{label}</a>"#));
    }
    let context = page.map(|(_, snap, principal, _)| context(snap, principal)).unwrap_or_default();
    document(title, body, &nav, &context, &base)
}

fn document(title: &str, body: &str, nav: &str, context: &str, base: &str) -> String {
    format!(r#"<!doctype html><html lang=en><head><meta charset=utf-8><base href="{base}"><meta name=viewport content="width=device-width, initial-scale=1">
<title>{t} · RI-2 Inspector</title><style>{css}</style></head><body>
<header><div class="bar wrap"><strong>RI-2 <span>Inspector</span></strong><nav aria-label="Inspector">{nav}</nav></div></header>
{context}<main class=wrap><h1>{t}</h1>{body}</main></body></html>"#,
        t = esc(title), css = include_str!("web/inspector.css"))
}

/// One page: the reads it asked, in order, so `?json` can show them.
struct Page<'a> {
    snap: &'a Snapshot,
    used: Vec<Value>,
    /// The reader's principal, and the folder each read's record goes to.
    principal: &'a str,
    evidence: &'a Path,
}

impl Page<'_> {
    /// Ask the declared read whose answer holds exactly these fields.
    fn ask(&mut self, fields: &[&str], inputs: &[(&str, &str)]) -> Result<Value, String> {
        let read = self.snap.read_answering(fields)?;
        let inputs: Inputs = inputs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let answer = self.snap.read_as(self.principal, self.evidence, &read, &inputs)?;
        self.used.push(map(vec![
            ("read", Value::Str(read)),
            ("inputs", Value::Map(pgc_ri2_snapshot_format::Map(inputs.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone()))).collect()))),
            ("answer", answer.clone()),
        ]));
        Ok(answer)
    }

    fn artifact_read(&mut self, id: &str) -> Result<Value, String> {
        self.ask(&["kind", "declaration"], &[("identity", id)])
    }

    fn identities(&mut self, kind: &str) -> Result<Vec<String>, String> {
        let a = self.ask(&["identities"], &[("kind", kind)])?;
        Ok(a.get("identities").map(|l| l.strs().into_iter().map(String::from).collect()).unwrap_or_default())
    }

    /// The vocabulary's declaration, found through the claimed profile.
    fn vocabulary(&mut self) -> Result<Value, String> {
        let claimed = self.snap.claimed.clone();
        let profile = self.artifact_read(&claimed)?;
        let vocab = profile.str_at(&["declaration", "refers_to", "kind_vocabulary"]).ok_or("the claimed profile names no kind vocabulary")?.to_string();
        Ok(self.artifact_read(&vocab)?.get("declaration").cloned().unwrap_or(Value::List(vec![])))
    }

    /// One table per system: a row per workflow, a column per kind, each cell the artifacts the
    /// workflow reaches by reference, and a dash where the ledger decided there are none.
    fn operations(&mut self, base: &str) -> Result<(String, String), String> {
        let mut systems: Vec<String> = Vec::new();
        for wf in self.identities("atomic_workflow")? {
            let ns = wf.split_once("::").map(|(n, _)| n.to_string()).unwrap_or_default();
            if !systems.contains(&ns) {
                systems.push(ns);
            }
        }
        let short = |id: &str| format!("<a href=\"{base}/artifact/{0}\"><code>{1}</code></a>", esc(id), esc(id.split_once("::").map(|(_, n)| n).unwrap_or(id)));
        let cell = |v: Option<&Value>| {
            let ids = v.map(|l| l.strs()).unwrap_or_default();
            if ids.is_empty() { "<span class=muted>—</span>".to_string() } else { ids.iter().map(|i| short(i)).collect::<Vec<_>>().join("<br>") }
        };
        // Keep admission separate from realization. Only follow declared reads.
        let mut starts = BTreeMap::<String, String>::new();
        if !systems.is_empty() && self.vocabulary()?.get("vocabulary").is_some_and(|v|
            v.list().iter().any(|e| authored(e) && e.str_at(&["kind"]) == Some("grant_set"))) {
            for id in self.identities("grant_set")? {
                let answer = self.artifact_read(&id)?;
                let wf = answer.str_at(&["declaration", "workflow"]).ok_or("Grant set missing workflow")?;
                let grants = answer.at(&["declaration", "grants"]).ok_or("Missing grants")?.list();
                let section = starts.entry(wf.to_owned()).or_default();
                section.push_str(&format!("<details><summary>Start paths ({})</summary>{}", grants.len(), short(&id)));
                for g in grants {
                    let name = esc(g.str_at(&["grant"]).unwrap_or(""));
                    let reason = esc(g.str_at(&["reason"]).unwrap_or(""));
                    section.push_str(&format!("<p><b>{name}</b> · {reason}</p><pre>{}</pre>", esc(&pretty(g))));
                }
                section.push_str("</details>");
            }
        }
        let mut body = String::from("<p class=muted>Each row shows one atomic workflow under its owning subdomain. Follow its references to ingress, egress, step contracts, components and announced events. Expand Start paths under a workflow to see its grants, or open <a href='./authorization'>Authorization</a> to start from the people. Realization shows the bindings of components. A dash means no reference was returned in this seal. Law N1 makes each name mirror the reference behind it.</p>");
        if systems.is_empty() {
            body.push_str("<p>This snapshot holds no workflow.</p>");
        }
        for sys in systems {
            let a = self.ask(&["operations", "unreached", "decided_by"], &[("system", &sys)])?;
            let rows = a.get("operations").map(|l| l.list().to_vec()).unwrap_or_default();
            let head = |label: &str, column: &str| format!("<th>{label}<br><span class=muted>{}</span></th>",
                esc(&a.at(&["decided_by", column]).map(|l| l.strs().join(", ")).unwrap_or_default()));
            body.push_str(&format!("<h2>{}</h2>", esc(&sys)));
            // one table per subdomain, in the order the workflows first name them (design 2b)
            let mut subdomains: Vec<String> = Vec::new();
            for r in &rows {
                let sd = r.str_at(&["subdomain"]).unwrap_or("").to_string();
                if !subdomains.contains(&sd) {
                    subdomains.push(sd);
                }
            }
            let mut seen: BTreeMap<String, usize> = BTreeMap::new();
            for sd in &subdomains {
                let title = if sd.is_empty() { "<span class=muted>no subdomain</span>".to_string() } else { format!("Subdomain {}", short(sd)) };
                let count = rows.iter().filter(|r| r.str_at(&["subdomain"]).unwrap_or("") == sd).count();
                let total = rows.len();
                body.push_str(&format!("<h3>{title} <span class=muted>· {count} of {total} workflows</span></h3><table><tr>{}{}{}{}{}{}{}<th>Reads</th><th>Changes</th></tr>",
                    head("Workflow", "workflow"), head("Ingress", "ingress"), head("Egress", "egress"),
                    head("Steps", "steps"), head("Components", "capabilities"), head("Realization", "bindings"), head("Events", "announces")));
                for r in rows.iter().filter(|r| r.str_at(&["subdomain"]).unwrap_or("") == sd) {
                    for f in ["steps", "capabilities"] {
                        for i in r.get(f).map(|l| l.strs()).unwrap_or_default() {
                            *seen.entry(i.to_string()).or_default() += 1;
                        }
                    }
                    let wf = r.str_at(&["workflow"]).ok_or("Missing workflow")?;
                    let declaration = self.artifact_read(wf)?;
                    let changes = declaration.at(&["declaration", "intent", "affects"])
                        .map(Value::list).unwrap_or_default().iter()
                        .filter_map(|change| change.str_at(&["target"])).map(short)
                        .collect::<Vec<_>>();
                    let changes = if changes.is_empty() { "—".to_string() } else { changes.join("<br>") };
                    let across = r.get("reads_across").map(|l| l.strs()).unwrap_or_default();
                    let reads = r.get("reads").map(|l| l.strs()).unwrap_or_default();
                    let reads_cell = if reads.is_empty() { "<span class=muted>—</span>".to_string() } else {
                        reads.iter().map(|i| if across.contains(i) { format!("{} <span class=muted>across subdomains</span>", short(i)) } else { short(i) }).collect::<Vec<_>>().join("<br>")
                    };
                    body.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{changes}</td></tr>",
                        {
                            let paths = starts.get(wf).map(String::as_str).unwrap_or("<small>No grant set in this view</small>");
                            format!("{}{paths}", short(wf))
                        },
                        cell(r.get("ingress")), cell(r.get("egress")), cell(r.get("steps")), cell(r.get("capabilities")),
                        cell(r.get("bindings")), cell(r.get("announces")), reads_cell
                    ));
                }
                body.push_str("</table>");
            }
            let shared: Vec<String> = seen.iter().filter(|(_, n)| **n > 1).map(|(i, n)| format!("{} ({n} operations)", short(i))).collect();
            if !shared.is_empty() {
                body.push_str(&format!("<p>Shared by several operations: {}</p>", shared.join(", ")));
            }
            let unreached: Vec<String> = a.get("unreached").map(|l| l.strs().into_iter().map(short).collect()).unwrap_or_default();
            if !unreached.is_empty() {
                body.push_str(&format!("<p>Reached by no workflow: {}</p>", unreached.join(", ")));
            }
        }
        Ok(("Workflows".into(), body))
    }

    /// Who may do what: the people of this seal's domains, or the people who decide its rules.
    fn authorization(&mut self, query: &str) -> Result<(String, String), String> {
        let governance = authorization::governance(query);
        let mut gaps = authorization::Gaps::default();
        let content = if governance {
            let mut view = authorization::Deciders::default();
            self.deciders(".", &mut view)?;
            view.render(&mut gaps)
        } else {
            self.people(".", &mut gaps)?
        };
        Ok(("Authorization".into(), authorization::heading("./authorization", governance, &gaps) + &content + &gaps.render()))
    }

    fn snapshot_self(&mut self) -> Result<Value, String> {
        self.ask(&["snapshot", "constituents", "claimed_profile"], &[])
    }

    fn overview(&mut self) -> Result<(String, String), String> {
        let me = self.snapshot_self()?;
        let vocab = self.vocabulary()?;
        let artifacts = self.snap.artifact_count();
        let projections = self.snap.projection_count();
        let components = self.snap.leaves - artifacts - projections;
        let mut body = format!(
            "<p>Identity <code>{}</code><br>Claims {}<br><b>{} leaves</b> · {artifacts} artifacts · {components} WASM components · {projections} projections</p>\
<p class=muted>Artifacts include CS and CT declarations. WASM components implement side effects (CS) and transforms (CT). The store index lists {} constituents and excludes itself.</p>\
<p class=muted>The inspector opened this snapshot after acceptance checks 1 to 5 passed: identity, integrity, totality, the claimed profile and the store index. Check 6, the composition rules, runs in construction (<code>construct --accept</code>).</p>",
            esc(&self.snap.identity), link(me.str_at(&["claimed_profile"]).unwrap_or("")), self.snap.leaves,
            me.get("constituents").map(|c| c.list().len()).unwrap_or(0)
        );
        body.push_str("<h2>Parts held by this seal</h2><div class=pins>");
        for (member, part) in &self.snap.parts {
            body.push_str(&format!("<span>{} · {}</span>", esc(member), esc(part)));
        }
        body.push_str("</div>");
        let all = vocab.get("vocabulary").map(|v| v.list().to_vec()).unwrap_or_default();
        let entries: Vec<&Value> = all.iter().filter(|e| authored(e)).collect();
        let mut lanes: Vec<String> = Vec::new();
        for e in &entries {
            if !lanes.contains(&lane(e)) {
                lanes.push(lane(e));
            }
        }
        for l in lanes {
            let mut lane_total = 0;
            let mut table = String::from("<table><tr><th>Code</th><th>Kind</th><th>Category</th><th>Artifacts</th></tr>");
            for e in entries.iter().filter(|e| lane(e) == l) {
                let kind = e.str_at(&["kind"]).unwrap_or("");
                let n = self.identities(kind)?.len();
                lane_total += n;
                table.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><a href=\"./kind/{k}\">{k}</a></td><td>{}</td><td>{n}</td></tr>",
                    esc(e.str_at(&["code"]).unwrap_or("")), esc(e.str_at(&["category"]).unwrap_or("")), k = esc(kind)
                ));
            }
            body.push_str(&format!("<h2>{} <span class=muted>· {lane_total} of {artifacts} artifacts</span></h2>{table}</table>", esc(&l)));
        }
        body.push_str(&produced(&all));
        Ok(("Snapshot".into(), body))
    }

    fn kinds(&mut self) -> Result<(String, String), String> {
        let vocab = self.vocabulary()?;
        let all = vocab.get("vocabulary").map(|v| v.list().to_vec()).unwrap_or_default();
        let entries: Vec<&Value> = all.iter().filter(|e| authored(e)).collect();
        let categories = self.categories(&vocab)?;
        let mut lanes: Vec<String> = Vec::new();
        for e in &entries {
            if !lanes.contains(&lane(e)) {
                lanes.push(lane(e));
            }
        }
        let cats: Vec<String> = categories.iter().filter_map(|c| c.str_at(&["category"]).map(String::from)).collect();
        let (label_w, col_w, box_h, gap, head_h) = (180, 240, 26, 6, 34);
        let mut rows_h = Vec::new();
        for c in &cats {
            let most = lanes.iter().map(|l| entries.iter().filter(|e| lane(e) == **l && e.str_at(&["category"]) == Some(c)).count()).max().unwrap_or(0);
            rows_h.push(most.max(1) * (box_h + gap) + 14);
        }
        let width = label_w + lanes.len() * col_w + 10;
        let height = head_h + rows_h.iter().sum::<usize>() + 10;
        let mut svg = format!("<svg viewBox=\"0 0 {width} {height}\" width=\"100%\" role=img aria-label=\"Kinds by lane and category\" xmlns=\"http://www.w3.org/2000/svg\">");
        for (i, l) in lanes.iter().enumerate() {
            let x = label_w + i * col_w;
            svg.push_str(&format!("<text x=\"{}\" y=\"20\" class=cat>{}</text>", x + 6, esc(l)));
            svg.push_str(&format!("<line x1=\"{x}\" y1=\"28\" x2=\"{x}\" y2=\"{height}\" stroke=\"currentColor\" stroke-opacity=\".15\"/>"));
        }
        let palette = ["#5b8def", "#d9822b", "#2f9e72", "#a05ec9", "#c94f6d", "#7a8794"];
        let mut y = head_h;
        for (ci, c) in cats.iter().enumerate() {
            svg.push_str(&format!("<text x=\"4\" y=\"{}\" class=cat>{}</text>", y + 18, esc(c)));
            svg.push_str(&format!("<line x1=\"0\" y1=\"{y}\" x2=\"{width}\" y2=\"{y}\" stroke=\"currentColor\" stroke-opacity=\".15\"/>"));
            for (li, l) in lanes.iter().enumerate() {
                let mut by = y + 6;
                for e in entries.iter().filter(|e| lane(e) == *l && e.str_at(&["category"]) == Some(c.as_str())) {
                    let kind = e.str_at(&["kind"]).unwrap_or("");
                    let n = self.identities(kind)?.len();
                    let x = label_w + li * col_w + 6;
                    svg.push_str(&format!(
                        "<a href=\"./kind/{k}\"><rect x=\"{x}\" y=\"{by}\" width=\"{w}\" height=\"{box_h}\" rx=\"4\" fill=\"{col}\" fill-opacity=\".16\" stroke=\"{col}\"/>\
<text x=\"{tx}\" y=\"{ty}\">{code} {k} ({n})</text></a>",
                        k = esc(kind), w = col_w - 14, col = palette[ci % palette.len()], tx = x + 8, ty = by + 17,
                        code = esc(e.str_at(&["code"]).unwrap_or(""))
                    ));
                    by += box_h + gap;
                }
            }
            y += rows_h[ci];
        }
        svg.push_str("</svg>");
        let mut body = format!("<p class=muted>Each box counts artifacts of one kind across the {} artifacts in this snapshot. Each column is a lane, a road and its track, and each row is a category. <a href='./kind-index'>Browse the Kind Code Index</a></p>{svg}", self.snap.artifact_count());
        body.push_str("<h2>What each category may refer to</h2><table><tr><th>Category</th><th>May refer to</th><th>Authority</th><th>Runs</th></tr>");
        for c in &categories {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(c.str_at(&["category"]).unwrap_or("")),
                esc(&c.get("may_reference").map(|m| m.strs().join(", ")).unwrap_or_default()),
                esc(&c.str_at(&["grants_authority"]).unwrap_or("").replace('_', " ")),
                esc(&c.str_at(&["runs"]).unwrap_or("").replace('_', " "))
            ));
        }
        body.push_str("</table>");
        body.push_str(&produced(&all));
        Ok(("Kinds map".into(), body))
    }

    /// The categories. The definition of a kind definition states them, and the registry names it.
    fn categories(&mut self, vocab: &Value) -> Result<Vec<Value>, String> {
        let id = definition(vocab, "kind_definition").ok_or("the registry names no definition for kind_definition")?;
        Ok(self.artifact_read(&id)?.at(&["declaration", "categories"]).map(|c| c.list().to_vec()).unwrap_or_default())
    }

    fn kind(&mut self, kind: &str) -> Result<(String, String), String> {
        let vocab = self.vocabulary()?;
        let entry = vocab.get("vocabulary").map(|v| v.list().to_vec()).unwrap_or_default().into_iter()
            .find(|e| e.str_at(&["kind"]) == Some(kind)).ok_or_else(|| format!("the vocabulary lists no kind {kind}"))?;
        let mut body = if authored(&entry) {
            format!(
                "<p>Code <code>{}</code> · lane {} · category {} · governance assertion {}</p>",
                esc(entry.str_at(&["code"]).unwrap_or("")), esc(&lane(&entry)),
                esc(entry.str_at(&["category"]).unwrap_or("")), esc(entry.str_at(&["governance_assertion"]).unwrap_or(""))
            )
        } else {
            format!(
                "<p>Runs produce this kind · road {} · category {}</p>",
                esc(entry.str_at(&["road"]).unwrap_or("")), esc(entry.str_at(&["category"]).unwrap_or(""))
            )
        };
        if let Some(c) = definition(&vocab, kind) {
            let decl = self.artifact_read(&c)?;
            if let Some(from) = decl.at(&["declaration", "produced", "fields_from"]).and_then(Value::as_str) {
                body.push_str(&format!(
                    "<h2>Fields</h2><p>A record of this kind takes its fields from the {} it follows ({}). A snapshot holds no record of this kind.</p>",
                    esc(&from.replace('_', " ")), link(&c)
                ));
                return Ok((format!("Kind {kind}"), body));
            }
            body.push_str(&format!("<h2>Fields</h2><p>From the definition {}.</p><table><tr><th>Field</th><th>Required</th><th>Holds</th></tr>", link(&c)));
            if let Some(Value::Map(fields)) = decl.at(&["declaration", "fields"]) {
                for (f, def) in &fields.0 {
                    let req = matches!(def.get("required"), Some(Value::Bool(true)));
                    body.push_str(&format!("<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>", esc(f), if req { "yes" } else { "no" }, esc(def.str_at(&["holds"]).unwrap_or(""))));
                }
            }
            body.push_str("</table>");
        }
        let ids = self.identities(kind)?;
        body.push_str(&format!("<h2>Artifacts of this kind <span class=muted>· {} of {} in this snapshot</span></h2><ol>", ids.len(), self.snap.artifact_count()));
        for id in &ids {
            body.push_str(&format!("<li>{}</li>", link(id)));
        }
        body.push_str("</ol>");
        Ok((format!("Kind {kind}"), body))
    }

    fn artifact(&mut self, id: &str) -> Result<(String, String), String> {
        let a = self.artifact_read(id)?;
        let kind = a.str_at(&["kind"]).unwrap_or("").to_string();
        let gov = self.ask(&["governed_by"], &[("identity", id)])?;
        let governed: Vec<String> = gov.get("governed_by").map(|g| g.strs().into_iter().map(link).collect()).unwrap_or_default();
        let mut body = format!(
            "<p>Kind <a href=\"./kind/{k}\">{k}</a> · <a href=\"./records/{i}\">records about it</a></p><p>Governed by: {}</p>",
            if governed.is_empty() { "genesis".into() } else { governed.join(", ") },
            k = esc(&kind), i = esc(id)
        );
        let ids = self.identities(&kind)?;
        if let Some(i) = ids.iter().position(|value| value == id) {
            body.push_str(&format!("<p>Artifact {} of {} in this kind</p>", i + 1, ids.len()));
        }
        if rules::KINDS.contains(&kind.as_str()) {
            body.push_str(&format!(r#"<a href="./rules?source={}">Browse rules from this artifact →</a>"#, esc(id)));
        }
        let decl = a.get("declaration").cloned().unwrap_or(Value::List(vec![]));
        if kind == "platform_constitution" || kind == "domain_constitution" {
            body.push_str(&rows(id, &decl));
        }
        body.push_str(&format!("<h2>Declaration</h2><pre>{}</pre>", linked(&pretty(&decl))));
        Ok((id.to_string(), body))
    }

    /// One table per system: a row per realization binding, with the fuel its component's runs used
    /// under this snapshot against the fuel each run earned.
    fn profile(&mut self) -> Result<(String, String), String> {
        let mut systems: Vec<String> = Vec::new();
        for b in self.identities("domain_realization_binding")? {
            let ns = b.split_once("::").map(|(n, _)| n.to_string()).unwrap_or_default();
            if !systems.contains(&ns) {
                systems.push(ns);
            }
        }
        let short = |id: &str| format!("<a href=\"./artifact/{0}\"><code>{1}</code></a>", esc(id), esc(id.split_once("::").map(|(_, n)| n).unwrap_or(id)));
        let mut body = String::from("<p class=muted>Each row is one component, with the workflow and step it serves. Fuel counts the work a run does, the same on every machine. The runs are the execution records in the evidence folder under this snapshot. Each run earns its fuel: the binding's base, plus a cost per record the store hands back and per byte of the request. Peak is the most any run used of the fuel it earned.</p>");
        if systems.is_empty() {
            body.push_str("<p>This snapshot binds no component.</p>");
        }
        for sys in systems {
            let a = self.ask(&["steps"], &[("system", &sys)])?;
            body.push_str(&format!("<h2>{}</h2><table><tr><th>Workflow</th><th>Step</th><th>Component</th><th>Runs</th><th>Median</th><th>95th</th><th>Max</th><th>Base</th><th>Per record</th><th>Per byte</th><th>Peak</th></tr>", esc(&sys)));
            for r in a.get("steps").map(Value::list).unwrap_or(&[]) {
                let n = |k: &str| match r.get(k) { Some(Value::Int(i)) => i.to_string(), _ => String::new() };
                body.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}%</td></tr>",
                    short(r.str_at(&["workflow"]).unwrap_or("")), short(r.str_at(&["step"]).unwrap_or("")), short(r.str_at(&["component"]).unwrap_or("")),
                    n("runs"), n("median"), n("p95"), n("max"), n("base"), n("per_record"), n("per_byte"), n("peak_percent")));
            }
            body.push_str("</table>");
        }
        Ok(("Fuel profile".into(), body))
    }

    /// One table per manifest the snapshot holds: each member domain, its release, and
    /// the identity of the release's sealed binding. The manifest points to each member, and copies
    /// nothing from it.
    fn members(&mut self, scoped: bool) -> Result<(String, String), String> {
        let manifests = self.identities("manifest")?;
        let mut body = String::from("<p class=muted>A federation composes domain releases. Its manifest names each member by its release and by the identity of the release's executable seal, and lists the services one member may ask of another. Each member keeps its own ledger, snapshot chain and owner.</p>");
        if manifests.is_empty() {
            body.push_str("<p>This snapshot holds no manifest.</p>");
        }
        for m in manifests {
            let a = self.artifact_read(&m)?;
            body.push_str(&format!("<h2><a href=\"./artifact/{0}\"><code>{0}</code></a></h2><table><tr><th>Domain</th><th>Release</th><th>Seal</th></tr>", esc(&m)));
            for member in a.at(&["declaration", "members"]).map(Value::list).unwrap_or(&[]) {
                let f = |k: &str| esc(member.str_at(&[k]).unwrap_or(""));
                let seal = f("seal");
                let release = if scoped && explorer::valid_digest(&seal) {
                    format!(r#"<a href="/s/{seal}/">{}</a>"#, f("release"))
                } else { f("release") };
                body.push_str(&format!("<tr><td>{}</td><td><code>{release}</code></td><td><code>{seal}</code></td></tr>", f("domain")));
            }
            body.push_str("</table>");
            let requests = a.at(&["declaration", "requests"]).map(Value::list).unwrap_or(&[]);
            if !requests.is_empty() {
                body.push_str("<table><tr><th>Caller</th><th>May ask</th></tr>");
                for r in requests {
                    body.push_str(&format!("<tr><td>{}</td><td><code>{}</code></td></tr>", esc(r.str_at(&["caller"]).unwrap_or("")), esc(r.str_at(&["contract"]).unwrap_or(""))));
                }
                body.push_str("</table>");
            }
        }
        Ok(("Members".into(), body))
    }

    fn records(&mut self, id: &str) -> Result<(String, String), String> {
        let a = self.ask(&["records"], &[("identity", id)])?;
        let records = a.get("records").map(|r| r.list().to_vec()).unwrap_or_default();
        let mut body = format!("<p>About {}. {} records in the evidence folder name it.</p>", link(id), records.len());
        body.push_str("<table><tr><th>Type</th><th>Consequence</th><th>Governed by</th><th>Subject</th></tr>");
        for r in &records {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                esc(r.str_at(&["record_type"]).unwrap_or("")), esc(r.str_at(&["consequence"]).unwrap_or("")),
                link(r.str_at(&["governing_ref"]).unwrap_or("")), esc(r.str_at(&["subject_ref"]).unwrap_or(""))
            ));
        }
        body.push_str("</table>");
        Ok((format!("Records about {id}"), body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_become_links() {
        assert_eq!(linked("x platform::PPCN_A, y"), "x <a href=\"./artifact/platform::PPCN_A\">platform::PPCN_A</a>, y");
        assert_eq!(linked("a<b"), "a&lt;b");
    }

    #[test]
    fn only_the_token_or_its_cookie_opens_the_explorer() {
        let token = Some("example");
        assert_eq!(operator("", "as=operator", token), None);
        assert_eq!(operator("Cookie: ri2_token=wrong", "token=wrong", token), None);
        assert_eq!(operator("", "token=example", token), Some(true));
        assert_eq!(operator("Cookie: x=y; ri2_token=example", "", token), Some(false));
    }

    #[test]
    fn decode_reads_percent_escapes() {
        assert_eq!(decode("platform%3A%3APPCN_A"), "platform::PPCN_A");
    }
}

/// A constitution's rows. Each row is the rule in force for its requirement, and a refusal names it
/// as `<constitution>#<requirement>`.
fn rows(id: &str, decl: &Value) -> String {
    let mut out = String::from("<h2>Rows</h2><table><tr><th>Rule</th><th>Title</th><th>Refused when, or gap</th><th>Proof</th></tr>");
    for r in decl.get("enforcement").map(|e| e.list().to_vec()).unwrap_or_default() {
        let req = r.str_at(&["requirement"]).unwrap_or("");
        let how = match r.str_at(&["refuses_when"]) {
            Some(c) => format!("<code>{}</code>", esc(c)),
            None => format!("gap: {}", esc(r.str_at(&["gap"]).unwrap_or(""))),
        };
        // a row that runs ahead of the published standard names the proposed change it rests on
        let ahead = match (r.str_at(&["ahead"]), r.get("change")) {
            (Some(a), Some(c)) => format!(" <small>{} · change {}</small>", esc(&a.replace('_', " ")), esc(&canonical_text(c))),
            _ => String::new(),
        };
        out.push_str(&format!(
            "<tr><td><code>{}#{}</code></td><td>{}{ahead}</td><td>{how}</td><td>{}</td></tr>",
            esc(id), esc(req), esc(r.str_at(&["title"]).unwrap_or("")), esc(r.str_at(&["proof"]).unwrap_or(""))
        ));
    }
    out.push_str("</table>");
    out
}
