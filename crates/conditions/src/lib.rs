//! The condition language: a small subset of the Common Expression Language (CEL). It matches
//! `tools/lib/condition_language.py` in `pgc-ri2-transformation`, and `pgc-ri2-snapshot/SPECIFICATION.md` §6 there
//! defines it. Construction applies a constitution's conditions with it, and the runtime evaluates a
//! domain's rules and an ingress's authorization with it, so both read every rule the same way.
//!
//! A constitution's `conditions` field states each rule that spans artifacts as data. A finding
//! arises for each subject, and each item of `each`, where `check` is false. `&&` and `||` evaluate
//! left to right and stop early. Any other error stops construction as a fault: an error never
//! passes a rule.
//!
//! `matches` accepts the pattern subset of RE2 that `pattern` defines. One evaluation runs at most
//! `BUDGET` steps, and an evaluation that runs out is a fault.

use std::cell::{Cell, RefCell};
use std::fmt::Write;
use std::collections::HashMap;
use std::rc::Rc;

use pgc_ri2_snapshot_format::Value;

/// The evaluator's identity, as one word: the SHA-256 of this file's source. A record lists it
/// among its environment readings, so a checker can tell which evaluator judged a rule.
pub fn evaluator() -> String {
    format!("evaluator_sha256_{}", pgc_ri2_snapshot_format::digest(include_bytes!("lib.rs")))
}

/// Whether `s` reads as an identity, `<namespace>::<NAME>`.
pub fn is_identity(s: &str) -> bool {
    match s.split_once("::") {
        Some((ns, name)) => {
            !ns.is_empty()
                && ns.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                && !name.is_empty()
                && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        }
        None => false,
    }
}

/// Text quoted as the reference checker prints it with `repr`, so both readers report alike.
pub fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// A value an expression works on. Lists and mappings are shared, so reading a field copies nothing.
#[derive(Clone, Debug)]
pub enum V {
    Null,
    Bool(bool),
    Int(i64),
    Str(Rc<str>),
    List(Rc<Vec<V>>),
    Map(Rc<Vec<(String, V)>>),
}

impl PartialEq for V {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (V::Null, V::Null) => true,
            (V::Bool(a), V::Bool(b)) => a == b,
            (V::Int(a), V::Int(b)) => a == b,
            (V::Str(a), V::Str(b)) => a == b,
            (V::List(a), V::List(b)) => a == b,
            (V::Map(a), V::Map(b)) => a.len() == b.len() && a.iter().all(|(k, v)| field(b, k) == Some(v)),
            _ => false,
        }
    }
}

fn field<'a>(m: &'a [(String, V)], key: &str) -> Option<&'a V> {
    m.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn from_value(v: &Value) -> V {
    match v {
        Value::Str(s) => V::Str(s.as_str().into()),
        Value::Int(i) => V::Int(*i),
        Value::Bool(b) => V::Bool(*b),
        Value::List(l) => V::List(Rc::new(l.iter().map(from_value).collect())),
        Value::Map(m) => V::Map(Rc::new(m.0.iter().map(|(k, v)| (k.clone(), from_value(v))).collect())),
    }
}

pub fn s(x: &str) -> V {
    V::Str(x.into())
}

/// The value as Python's `repr` prints it, inside a list or a mapping.
fn py_repr(v: &V) -> String {
    match v {
        V::Null => "None".into(),
        V::Bool(b) => if *b { "True".into() } else { "False".into() },
        V::Int(i) => i.to_string(),
        V::Str(x) => repr_str(x),
        V::List(l) => format!("[{}]", l.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        V::Map(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", repr_str(k), py_repr(v))).collect::<Vec<_>>().join(", ")),
    }
}

/// The value as a message shows it: words bare, `None`, `true` and `false`, the rest as `repr`.
pub fn text_of(v: &V) -> String {
    match v {
        V::Null => "None".into(),
        V::Bool(b) => if *b { "true".into() } else { "false".into() },
        V::Int(i) => i.to_string(),
        V::Str(x) => x.to_string(),
        other => py_repr(other),
    }
}

fn short(v: &V, n: usize) -> String {
    text_of(v).chars().take(n).collect()
}

// ---------- reading an expression ----------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(i64),
    Str(String),
    Name(String),
    Op(&'static str),
    End,
}

const OPS: [&str; 25] = ["&&", "||", "==", "!=", "<=", ">=", "-", "+", "*", "/", "%", "<", ">", "!", "?", ":", ".", ",", "(", ")", "[", "]", "{", "}", "\u{0}"];

fn tokens(text: &str) -> Result<Vec<Tok>, String> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch.is_ascii_digit() {
            let start = i;
            while i < c.len() && c[i].is_ascii_digit() {
                i += 1;
            }
            let n: String = c[start..i].iter().collect();
            out.push(Tok::Num(n.parse().map_err(|_| format!("cannot read {n}"))?));
        } else if ch == '"' || ch == '\'' {
            let mut v = String::new();
            i += 1;
            loop {
                let Some(&x) = c.get(i) else { return Err("a string is never closed".into()) };
                if x == ch {
                    i += 1;
                    break;
                }
                if x == '\\' {
                    let e = *c.get(i + 1).ok_or("a string ends inside an escape")?;
                    v.push(match e { 'n' => '\n', 't' => '\t', 'r' => '\r', other => other });
                    i += 2;
                } else {
                    v.push(x);
                    i += 1;
                }
            }
            out.push(Tok::Str(v));
        } else if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Name(c[start..i].iter().collect()));
        } else {
            let two: String = c[i..(i + 2).min(c.len())].iter().collect();
            let op = OPS.iter().find(|o| o.len() == 2 && **o == two).or_else(|| OPS.iter().find(|o| o.len() == 1 && o.starts_with(ch)));
            match op {
                Some(o) if *o != "\u{0}" => {
                    out.push(Tok::Op(o));
                    i += o.len();
                }
                _ => return Err(format!("cannot read {:?}", c[i..(i + 20).min(c.len())].iter().collect::<String>())),
            }
        }
    }
    out.push(Tok::End);
    Ok(out)
}

#[derive(Debug)]
pub enum Node {
    Lit(V),
    Var(String),
    List(Vec<Node>),
    Map(Vec<(Node, Node)>),
    Get(Box<Node>, String),
    Index(Box<Node>, Box<Node>),
    Cond(Box<Node>, Box<Node>, Box<Node>),
    Not(Box<Node>),
    Neg(Box<Node>),
    Bin(&'static str, Box<Node>, Box<Node>),
    Call(String, Vec<Node>),
}

fn level(op: &str) -> Option<u8> {
    Some(match op {
        "||" => 1,
        "&&" => 2,
        "==" | "!=" | "<" | "<=" | ">" | ">=" | "in" => 3,
        "+" | "-" => 4,
        "*" | "/" | "%" => 5,
        _ => return None,
    })
}

struct Parser {
    t: Vec<Tok>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.t[self.i]
    }
    fn next(&mut self) -> Tok {
        self.i += 1;
        self.t[self.i - 1].clone()
    }
    fn expect(&mut self, op: &str) -> Result<(), String> {
        match self.next() {
            Tok::Op(o) if o == op => Ok(()),
            other => Err(format!("expected {op}, found {other:?}")),
        }
    }
    fn is(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }
    fn ternary(&mut self) -> Result<Node, String> {
        let cond = self.binary(1)?;
        if self.is("?") {
            self.next();
            let a = self.ternary()?;
            self.expect(":")?;
            let b = self.ternary()?;
            return Ok(Node::Cond(Box::new(cond), Box::new(a), Box::new(b)));
        }
        Ok(cond)
    }
    fn binary(&mut self, min: u8) -> Result<Node, String> {
        let mut left = self.unary()?;
        loop {
            let op: &'static str = match self.peek() {
                Tok::Op(o) => o,
                Tok::Name(n) if n == "in" => "in",
                _ => return Ok(left),
            };
            match level(op) {
                Some(l) if l >= min => {
                    self.next();
                    let right = self.binary(l + 1)?;
                    left = Node::Bin(op, Box::new(left), Box::new(right));
                }
                _ => return Ok(left),
            }
        }
    }
    fn unary(&mut self) -> Result<Node, String> {
        if self.is("!") {
            self.next();
            return Ok(Node::Not(Box::new(self.unary()?)));
        }
        if self.is("-") {
            self.next();
            return Ok(Node::Neg(Box::new(self.unary()?)));
        }
        let p = self.primary()?;
        self.postfix(p)
    }
    fn args(&mut self) -> Result<Vec<Node>, String> {
        self.expect("(")?;
        let mut out = Vec::new();
        while !self.is(")") {
            out.push(self.ternary()?);
            if self.is(",") {
                self.next();
            }
        }
        self.expect(")")?;
        Ok(out)
    }
    fn postfix(&mut self, mut node: Node) -> Result<Node, String> {
        loop {
            if self.is(".") {
                self.next();
                let Tok::Name(name) = self.next() else { return Err("expected a name after .".into()) };
                node = if self.is("(") {
                    let mut a = vec![node];
                    a.extend(self.args()?);
                    Node::Call(name, a)
                } else {
                    Node::Get(Box::new(node), name)
                };
            } else if self.is("[") {
                self.next();
                let key = self.ternary()?;
                self.expect("]")?;
                node = Node::Index(Box::new(node), Box::new(key));
            } else {
                return Ok(node);
            }
        }
    }
    fn primary(&mut self) -> Result<Node, String> {
        match self.next() {
            Tok::Num(n) => Ok(Node::Lit(V::Int(n))),
            Tok::Str(x) => Ok(Node::Lit(s(&x))),
            Tok::Name(n) => Ok(match n.as_str() {
                "true" => Node::Lit(V::Bool(true)),
                "false" => Node::Lit(V::Bool(false)),
                "null" => Node::Lit(V::Null),
                _ if self.is("(") => Node::Call(n, self.args()?),
                _ => Node::Var(n),
            }),
            Tok::Op("(") => {
                let n = self.ternary()?;
                self.expect(")")?;
                Ok(n)
            }
            Tok::Op("[") => {
                let mut items = Vec::new();
                while !self.is("]") {
                    items.push(self.ternary()?);
                    if self.is(",") {
                        self.next();
                    }
                }
                self.expect("]")?;
                Ok(Node::List(items))
            }
            Tok::Op("{") => {
                let mut pairs = Vec::new();
                while !self.is("}") {
                    let k = self.ternary()?;
                    self.expect(":")?;
                    pairs.push((k, self.ternary()?));
                    if self.is(",") {
                        self.next();
                    }
                }
                self.expect("}")?;
                Ok(Node::Map(pairs))
            }
            other => Err(format!("unexpected {other:?}")),
        }
    }
}

pub fn parse(text: &str) -> Result<Node, String> {
    let mut p = Parser { t: tokens(text)?, i: 0 };
    let n = p.ternary()?;
    match p.peek() {
        Tok::End => Ok(n),
        other => Err(format!("unexpected {other:?} after the expression")),
    }
}

// ---------- what an expression asks for, before anything evaluates it ----------

/// The values each function takes. `has` takes a field selection, and a comprehension takes a list, a name
/// and an expression.
const TAKES: [(&str, usize); 24] = [
    ("artifacts", 1), ("as_list", 1), ("blank_inside", 1), ("count", 2), ("distinct", 1), ("duplicates", 1), ("flatten", 1), ("get", 2),
    ("identity_name", 1), ("identity_namespace", 1), ("join", 2), ("keys", 1), ("lookup", 4), ("matches", 2), ("names_in", 1), ("reachable", 2),
    ("readable", 1), ("references", 2), ("size", 1), ("sorted", 1), ("starts_with", 2), ("string", 1), ("upper", 1), ("values", 1),
];

const COMPREHENSIONS: [&str; 4] = ["all", "exists", "filter", "map"];

/// The expressions a node holds, in order. The name a comprehension binds is none of them.
fn within(n: &Node) -> Vec<&Node> {
    match n {
        Node::Lit(_) | Node::Var(_) => Vec::new(),
        Node::List(items) => items.iter().collect(),
        Node::Map(pairs) => pairs.iter().flat_map(|(k, v)| [k, v]).collect(),
        Node::Get(x, _) | Node::Not(x) | Node::Neg(x) => vec![x],
        Node::Index(a, b) | Node::Bin(_, a, b) => vec![a, b],
        Node::Cond(a, b, c) => vec![a, b, c],
        Node::Call(name, args) if binds(name, args).is_some() => vec![&args[0], &args[2]],
        Node::Call(_, args) => args.iter().collect(),
    }
}

/// The name a comprehension gives each item of its list.
fn binds<'a>(name: &str, args: &'a [Node]) -> Option<&'a str> {
    match args {
        [_, Node::Var(x), _] if COMPREHENSIONS.contains(&name) => Some(x),
        _ => None,
    }
}

/// Why the evaluator cannot run an expression, whatever its names hold: a function nobody defines, one
/// with too few or too many values, or a pattern outside the subset.
fn unready(n: &Node) -> Result<(), String> {
    if let Node::Call(name, args) = n {
        match (name.as_str(), args.as_slice()) {
            ("has", [Node::Get(..)]) => {}
            ("has", _) => return Err("has() takes a field selection".into()),
            (x, _) if COMPREHENSIONS.contains(&x) => {
                binds(x, args).ok_or_else(|| format!("{x}() takes a list, a name and an expression"))?;
            }
            (x, _) => match TAKES.iter().find(|(f, _)| *f == x) {
                None => return Err(format!("unknown function {x}")),
                Some((_, takes)) if *takes != args.len() => return Err(format!("{x}() takes {takes} values, and gets {}", args.len())),
                Some(_) => {}
            },
        }
        if let ("matches", Some(Node::Lit(V::Str(p)))) = (name.as_str(), args.get(1)) {
            pattern(p)?;
        }
    }
    within(n).into_iter().try_for_each(unready)
}

/// The names an expression takes from outside, each one once, in `found`.
fn names<'a>(n: &'a Node, bound: &mut Vec<&'a str>, found: &mut std::collections::BTreeSet<&'a str>) {
    if let Node::Var(x) = n {
        if !bound.contains(&x.as_str()) {
            found.insert(x);
        }
    }
    if let Node::Call(name, args) = n {
        if let Some(x) = binds(name, args) {
            names(&args[0], bound, found);
            bound.push(x);
            names(&args[2], bound, found);
            bound.pop();
            return;
        }
    }
    within(n).into_iter().for_each(|x| names(x, bound, found));
}

// ---------- evaluating an expression ----------

/// What a condition can read, besides its own names.
pub struct Ctx {
    pub steps: Cell<u64>,
    pub admitted: V,
    pub globals: Vec<(String, V)>,
    pub by_kind: RefCell<HashMap<String, V>>,
}

impl Ctx {
    /// A context with these global names and this admitted set, and a fresh step count.
    pub fn new(globals: Vec<(String, V)>, admitted: V) -> Ctx {
        Ctx { steps: Cell::new(0), admitted, globals, by_kind: RefCell::new(HashMap::new()) }
    }
}

/// The names an expression has bound, newest first. Binding a name shares the rest of the list.
pub enum Env {
    Nil,
    Bind(String, V, Rc<Env>),
}

pub fn bind(env: &Rc<Env>, name: &str, value: V) -> Rc<Env> {
    Rc::new(Env::Bind(name.to_string(), value, env.clone()))
}

fn look(env: &Rc<Env>, ctx: &Ctx, name: &str) -> Option<V> {
    let mut at: &Env = env;
    while let Env::Bind(n, v, rest) = at {
        if n == name {
            return Some(v.clone());
        }
        at = rest;
    }
    ctx.globals.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
}

pub fn truth(v: V) -> Result<bool, String> {
    match v {
        V::Bool(b) => Ok(b),
        other => Err(format!("expected true or false, found {}", short(&other, 40))),
    }
}

pub fn get_path(v: &V, path: &str) -> V {
    let mut at = v.clone();
    for step in path.split('.') {
        at = match &at {
            V::Map(m) => match field(m, step) {
                Some(x) => x.clone(),
                None => return V::Null,
            },
            _ => return V::Null,
        };
    }
    at
}

pub fn list(v: &V, what: &str) -> Result<Rc<Vec<V>>, String> {
    match v {
        V::List(l) => Ok(l.clone()),
        other => Err(format!("{what} needs a list, found {}", short(other, 40))),
    }
}

fn st(v: &V, what: &str) -> Result<Rc<str>, String> {
    match v {
        V::Str(x) => Ok(x.clone()),
        other => Err(format!("{what} needs a string, found {}", short(other, 40))),
    }
}

fn sorted_by_text(mut items: Vec<V>) -> Vec<V> {
    items.sort_by_key(text_of);
    items
}

fn references(decl: &V, skip: &V) -> Vec<V> {
    let skip: Vec<String> = match skip {
        V::List(l) => l.iter().map(text_of).collect(),
        _ => Vec::new(),
    };
    let mut found: Vec<String> = Vec::new();
    fn walk(v: &V, found: &mut Vec<String>) {
        match v {
            V::Str(x) if is_identity(x) => {
                if !found.iter().any(|f| f.as_str() == &**x) {
                    found.push(x.to_string());
                }
            }
            V::List(l) => l.iter().for_each(|x| walk(x, found)),
            V::Map(m) => m.iter().for_each(|(_, x)| walk(x, found)),
            _ => {}
        }
    }
    match decl {
        V::Map(m) => m.iter().filter(|(k, _)| !skip.contains(k)).for_each(|(_, x)| walk(x, &mut found)),
        other => walk(other, &mut found),
    }
    found.sort();
    found.into_iter().map(|x| s(&x)).collect()
}

/// The most steps one evaluation may run.
pub const BUDGET: u64 = 1_000_000;

// The pattern subset of `matches`. A pattern is a search, as in RE2: it matches anywhere in the
// text unless `^` and `$` anchor it. It holds literal characters, `.`, classes `[...]` with ranges
// and `[^...]`, and the quantifiers `*`, `+` and `?`. Every pattern it accepts is valid RE2 with the
// same meaning. Any other syntax is a fault.

#[derive(Debug)]
enum Atom {
    Any,
    Char(char),
    Class(bool, Vec<(char, char)>),
}

const SPECIAL: &[char] = &['\\', '(', ')', '|', '{', '}'];

fn pattern(p: &str) -> Result<(bool, bool, Vec<(Atom, char)>), String> {
    let anchored_start = p.starts_with('^');
    let anchored_end = p.ends_with('$') && !p.ends_with("\\$");
    let chars: Vec<char> = p.chars().collect();
    let body = &chars[usize::from(anchored_start)..chars.len() - usize::from(anchored_end)];
    let shown = repr_str(p);
    let (mut items, mut i) = (Vec::new(), 0);
    while i < body.len() {
        let c = body[i];
        if SPECIAL.contains(&c) || c == '^' || c == '$' {
            return Err(format!("the pattern {shown} uses {}, which the pattern subset leaves out", repr_str(&c.to_string())));
        }
        if "*+?".contains(c) {
            return Err(format!("the pattern {shown} has a quantifier with nothing before it"));
        }
        let atom = if c == '[' {
            let j = (i + 2..body.len()).find(|&j| body[j] == ']').ok_or(format!("the pattern {shown} leaves a class open"))?;
            let mut inner = &body[i + 1..j];
            let negate = inner.first() == Some(&'^');
            if negate {
                inner = &inner[1..];
            }
            let (mut ranges, mut k) = (Vec::new(), 0);
            while k < inner.len() {
                if SPECIAL.contains(&inner[k]) || inner[k] == '[' {
                    return Err(format!("the pattern {shown} uses {} in a class, which the subset leaves out", repr_str(&inner[k].to_string())));
                }
                if k + 2 < inner.len() && inner[k + 1] == '-' {
                    ranges.push((inner[k], inner[k + 2]));
                    k += 3;
                } else {
                    ranges.push((inner[k], inner[k]));
                    k += 1;
                }
            }
            i = j + 1;
            Atom::Class(negate, ranges)
        } else if c == '.' {
            i += 1;
            Atom::Any
        } else {
            i += 1;
            Atom::Char(c)
        };
        let mut quant = ' ';
        if i < body.len() && "*+?".contains(body[i]) {
            quant = body[i];
            i += 1;
        }
        items.push((atom, quant));
    }
    Ok((anchored_start, anchored_end, items))
}

fn one(atom: &Atom, ch: char) -> bool {
    match atom {
        Atom::Any => ch != '\n',
        Atom::Char(c) => ch == *c,
        Atom::Class(negate, ranges) => ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi) != *negate,
    }
}

fn match_at(items: &[(Atom, char)], k: usize, text: &[char], pos: usize, anchored_end: bool) -> bool {
    let Some((atom, quant)) = items.get(k) else {
        return pos == text.len() || !anchored_end;
    };
    match quant {
        ' ' => pos < text.len() && one(atom, text[pos]) && match_at(items, k + 1, text, pos + 1, anchored_end),
        '?' => (pos < text.len() && one(atom, text[pos]) && match_at(items, k + 1, text, pos + 1, anchored_end))
            || match_at(items, k + 1, text, pos, anchored_end),
        _ => {
            let mut end = pos;
            while end < text.len() && one(atom, text[end]) {
                end += 1;
            }
            let low = pos + usize::from(*quant == '+');
            (low..=end).rev().any(|stop| match_at(items, k + 1, text, stop, anchored_end))
        }
    }
}

fn matches(text: &V, p: &V) -> Result<bool, String> {
    let V::Str(text) = text else {
        return Err(format!("matches() needs text, found {}", short(text, 40)));
    };
    let V::Str(p) = p else {
        return Err(format!("matches() needs a text pattern, found {}", short(p, 40)));
    };
    let (anchored_start, anchored_end, items) = pattern(p)?;
    let text: Vec<char> = text.chars().collect();
    let last = if anchored_start { 0 } else { text.len() };
    Ok((0..=last).any(|s| match_at(&items, 0, &text, s, anchored_end)))
}

fn call(name: &str, a: &[V], ctx: &Ctx) -> Result<V, String> {
    let arg = |i: usize| a.get(i).cloned().ok_or_else(|| format!("{name}() takes more arguments"));
    Ok(match name {
        "size" => V::Int(match &arg(0)? {
            V::List(l) => l.len(),
            V::Map(m) => m.len(),
            V::Str(x) => x.chars().count(),
            other => return Err(format!("size() cannot measure {}", short(other, 40))),
        } as i64),
        "string" => s(&text_of(&arg(0)?)),
        "get" => get_path(&arg(0)?, &st(&arg(1)?, "get()")?),
        "lookup" => {
            let (items, key, value, f) = (arg(0)?, st(&arg(1)?, "lookup()")?, arg(2)?, st(&arg(3)?, "lookup()")?);
            let mut found = V::Null;
            if let V::List(l) = items {
                for e in l.iter() {
                    if let V::Map(m) = e {
                        if field(m, &key).cloned().unwrap_or(V::Null) == value {
                            found = field(m, &f).cloned().unwrap_or(V::Null);
                        }
                    }
                }
            }
            found
        }
        "keys" => V::List(Rc::new(match &arg(0)? { V::Map(m) => m.iter().map(|(k, _)| s(k)).collect(), _ => Vec::new() })),
        "values" => V::List(Rc::new(match &arg(0)? { V::Map(m) => m.iter().map(|(_, v)| v.clone()).collect(), _ => Vec::new() })),
        "as_list" => match arg(0)? { l @ V::List(_) => l, _ => V::List(Rc::new(Vec::new())) },
        "join" => {
            let sep = st(&arg(1)?, "join()")?;
            s(&list(&arg(0)?, "join()")?.iter().map(text_of).collect::<Vec<_>>().join(&sep))
        }
        "sorted" => V::List(Rc::new(sorted_by_text(list(&arg(0)?, "sorted()")?.to_vec()))),
        "distinct" => {
            let mut out: Vec<V> = Vec::new();
            for x in list(&arg(0)?, "distinct()")?.iter() {
                if !out.contains(x) {
                    out.push(x.clone());
                }
            }
            V::List(Rc::new(out))
        }
        "duplicates" => {
            let items = list(&arg(0)?, "duplicates()")?;
            let mut out: Vec<V> = Vec::new();
            for x in items.iter() {
                if items.iter().filter(|y| *y == x).count() > 1 && !out.contains(x) {
                    out.push(x.clone());
                }
            }
            V::List(Rc::new(sorted_by_text(out)))
        }
        "reachable" => {
            let edges = list(&arg(0)?, "reachable()")?;
            let mut out: Vec<V> = Vec::new();
            for x in list(&arg(1)?, "reachable()")?.iter() {
                if !out.contains(x) {
                    out.push(x.clone());
                }
            }
            let mut i = 0;
            while i < out.len() {
                for e in edges.iter() {
                    let pair = list(e, "reachable()")?;
                    if pair.len() != 2 {
                        return Err("reachable() needs a list of [from, to] pairs".into());
                    }
                    if pair[0] == out[i] && !out.contains(&pair[1]) {
                        out.push(pair[1].clone());
                    }
                }
                i += 1;
            }
            V::List(Rc::new(out))
        }
        "count" => {
            let v = arg(1)?;
            V::Int(list(&arg(0)?, "count()")?.iter().filter(|x| **x == v).count() as i64)
        }
        "flatten" => V::List(Rc::new(list(&arg(0)?, "flatten()")?.iter().flat_map(|x| match x {
            V::List(l) => l.to_vec(),
            other => vec![other.clone()],
        }).collect())),
        "upper" => s(&st(&arg(0)?, "upper()")?.to_uppercase()),
        "matches" => V::Bool(matches(&arg(0)?, &arg(1)?)?),
        "starts_with" => V::Bool(match (&arg(0)?, &arg(1)?) {
            (V::Str(x), V::Str(p)) => x.starts_with(&**p),
            (V::Str(_), other) => return Err(format!("starts_with() needs a string prefix, found {}", short(other, 40))),
            _ => false,
        }),
        // whether white space stands between two other characters: what stands at either end is no part of it
        "blank_inside" => V::Bool(st(&arg(0)?, "blank_inside()")?.trim().chars().any(char::is_whitespace)),
        // whether this evaluator can run a text as an expression, and the names the text takes from outside
        "readable" => V::Bool(parse(&st(&arg(0)?, "readable()")?).and_then(|n| unready(&n)).is_ok()),
        "names_in" => {
            let (n, mut found) = (parse(&st(&arg(0)?, "names_in()")?)?, Default::default());
            names(&n, &mut Vec::new(), &mut found);
            V::List(Rc::new(found.into_iter().map(s).collect()))
        }
        "identity_namespace" => {
            let i = st(&arg(0)?, "identity_namespace()")?;
            s(i.split_once("::").map(|(n, _)| n).ok_or("identity_namespace() needs an identity")?)
        }
        "identity_name" => {
            let i = st(&arg(0)?, "identity_name()")?;
            let after = i.split_once("::").map(|(_, n)| n).ok_or("identity_name() needs an identity")?;
            s(after.split_once('_').map(|(_, r)| r).ok_or("identity_name() needs a code")?)
        }
        "references" => V::List(Rc::new(references(&arg(0)?, &arg(1)?))),
        "artifacts" => {
            let kind = st(&arg(0)?, "artifacts()")?;
            if let Some(v) = ctx.by_kind.borrow().get(&*kind) {
                return Ok(v.clone());
            }
            let found = match &ctx.admitted {
                V::Map(m) => m.iter().filter(|(_, b)| get_path(b, "envelope.kind") == s(&kind)).map(|(_, b)| b.clone()).collect(),
                _ => Vec::new(),
            };
            let v = V::List(Rc::new(found));
            ctx.by_kind.borrow_mut().insert(kind.to_string(), v.clone());
            v
        }
        other => return Err(format!("unknown function {other}")),
    })
}

pub fn eval(n: &Node, sc: &Rc<Env>, ctx: &Ctx) -> Result<V, String> {
    ctx.steps.set(ctx.steps.get() + 1);
    if ctx.steps.get() > BUDGET {
        return Err(format!("the evaluation ran past its budget of {BUDGET} steps"));
    }
    Ok(match n {
        Node::Lit(v) => v.clone(),
        Node::Var(x) => look(sc, ctx, x).ok_or_else(|| format!("unknown name {x}"))?,
        Node::List(items) => V::List(Rc::new(items.iter().map(|x| eval(x, sc, ctx)).collect::<Result<_, _>>()?)),
        Node::Map(pairs) => {
            let mut m = Vec::new();
            for (k, v) in pairs {
                let key = text_of(&eval(k, sc, ctx)?);
                m.push((key, eval(v, sc, ctx)?));
            }
            V::Map(Rc::new(m))
        }
        Node::Get(base, f) => match eval(base, sc, ctx)? {
            V::Map(m) => field(&m, f).cloned().ok_or_else(|| format!("no field {f} in {}", short(&V::Map(m.clone()), 60)))?,
            other => return Err(format!("no field {f} in {}", short(&other, 60))),
        },
        Node::Index(base, key) => {
            let (b, k) = (eval(base, sc, ctx)?, eval(key, sc, ctx)?);
            match (&b, &k) {
                (V::List(l), V::Int(i)) if *i >= 0 && (*i as usize) < l.len() => l[*i as usize].clone(),
                (V::Map(m), V::Str(x)) if field(m, x).is_some() => field(m, x).unwrap().clone(),
                _ => return Err(format!("no entry {}", text_of(&k))),
            }
        }
        Node::Cond(c, a, b) => {
            if truth(eval(c, sc, ctx)?)? { eval(a, sc, ctx)? } else { eval(b, sc, ctx)? }
        }
        Node::Not(x) => V::Bool(!truth(eval(x, sc, ctx)?)?),
        Node::Neg(x) => match eval(x, sc, ctx)? {
            V::Int(i) => V::Int(-i),
            other => return Err(format!("- cannot negate {}", short(&other, 30))),
        },
        Node::Bin("&&", a, b) => V::Bool(truth(eval(a, sc, ctx)?)? && truth(eval(b, sc, ctx)?)?),
        Node::Bin("||", a, b) => V::Bool(truth(eval(a, sc, ctx)?)? || truth(eval(b, sc, ctx)?)?),
        Node::Bin(op, a, b) => {
            let (x, y) = (eval(a, sc, ctx)?, eval(b, sc, ctx)?);
            match (*op, &x, &y) {
                ("==", _, _) => V::Bool(x == y),
                ("!=", _, _) => V::Bool(x != y),
                ("in", _, V::List(l)) => V::Bool(l.contains(&x)),
                ("in", V::Str(k), V::Map(m)) => V::Bool(field(m, k).is_some()),
                ("in", _, V::Map(_)) => V::Bool(false),
                ("in", _, other) => return Err(format!("in needs a list or a map, found {}", short(other, 40))),
                ("+", V::Int(p), V::Int(q)) => V::Int(p + q),
                ("+", V::Str(p), V::Str(q)) => s(&format!("{p}{q}")),
                ("+", V::List(p), V::List(q)) => V::List(Rc::new(p.iter().chain(q.iter()).cloned().collect())),
                ("-", V::Int(p), V::Int(q)) => V::Int(p - q),
                ("*", V::Int(p), V::Int(q)) => V::Int(p * q),
                ("/", V::Int(p), V::Int(q)) if *q != 0 => V::Int(p.div_euclid(*q)),
                ("%", V::Int(p), V::Int(q)) if *q != 0 => V::Int(p.rem_euclid(*q)),
                ("<", V::Int(p), V::Int(q)) => V::Bool(p < q),
                ("<=", V::Int(p), V::Int(q)) => V::Bool(p <= q),
                (">", V::Int(p), V::Int(q)) => V::Bool(p > q),
                (">=", V::Int(p), V::Int(q)) => V::Bool(p >= q),
                ("<", V::Str(p), V::Str(q)) => V::Bool(p < q),
                ("<=", V::Str(p), V::Str(q)) => V::Bool(p <= q),
                (">", V::Str(p), V::Str(q)) => V::Bool(p > q),
                (">=", V::Str(p), V::Str(q)) => V::Bool(p >= q),
                _ => return Err(format!("{op} cannot combine {} and {}", short(&x, 30), short(&y, 30))),
            }
        }
        Node::Call(name, args) => {
            if name == "has" {
                let Some(Node::Get(base, f)) = args.first() else { return Err("has() takes a field selection".into()) };
                return Ok(V::Bool(matches!(eval(base, sc, ctx)?, V::Map(m) if field(&m, f).is_some())));
            }
            if ["all", "exists", "filter", "map"].contains(&name.as_str()) && args.len() == 3 {
                let items = list(&eval(&args[0], sc, ctx)?, &format!("{name}()"))?;
                let Node::Var(var) = &args[1] else { return Err(format!("{name}() needs a variable name")) };
                let mut results = Vec::with_capacity(items.len());
                for item in items.iter() {
                    results.push((item.clone(), eval(&args[2], &bind(sc, var, item.clone()), ctx)?));
                }
                return Ok(match name.as_str() {
                    "all" => {
                        let mut ok = true;
                        for (_, r) in results {
                            ok &= truth(r)?;
                        }
                        V::Bool(ok)
                    }
                    "exists" => {
                        let mut ok = false;
                        for (_, r) in results {
                            ok |= truth(r)?;
                        }
                        V::Bool(ok)
                    }
                    "filter" => {
                        let mut out = Vec::new();
                        for (item, r) in results {
                            if truth(r)? {
                                out.push(item);
                            }
                        }
                        V::List(Rc::new(out))
                    }
                    _ => V::List(Rc::new(results.into_iter().map(|(_, r)| r).collect())),
                });
            }
            let values = args.iter().map(|x| eval(x, sc, ctx)).collect::<Result<Vec<_>, _>>()?;
            call(name, &values, ctx).map_err(|e| if e.starts_with("unknown function") { e } else { format!("{name}(): {e}") })?
        }
    })
}

// ---------- applying the conditions ----------
