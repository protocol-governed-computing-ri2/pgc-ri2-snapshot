//! The canonical form (SPECIFICATION.md §1) and the digest (SPECIFICATION.md §2).

use sha2::{Digest, Sha256};

use crate::value::{Map, Value};

/// Why a value has no canonical form.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal(pub String);

/// The largest integer every JSON reader reads exactly (2^53 - 1).
const SAFE: i64 = 9_007_199_254_740_991;

/// Words that some YAML reader takes as something other than a word (SPECIFICATION.md §1.3).
fn has_two_readings(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if ["yes", "no", "on", "off", "y", "n", "true", "false", "null", "~", ".inf", "-.inf", "+.inf", ".nan"].contains(&lower.as_str()) {
        return true;
    }
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    // A YAML reader takes a prefixed word as a number only when every character after the prefix
    // is a digit of that base. A digest such as `0b5f…` stays a word.
    let radix = |prefix: &str, digit: fn(char) -> bool| {
        body.strip_prefix(prefix).is_some_and(|r| r.chars().any(digit) && r.chars().all(|c| digit(c) || c == '_'))
    };
    if radix("0x", |c| c.is_ascii_hexdigit()) || radix("0o", |c| ('0'..='7').contains(&c)) || radix("0b", |c| c == '0' || c == '1') {
        return true;
    }
    // A number written any way other than the plain integers the reader already reads.
    let mut digits = 0;
    let mut dot = 0;
    for (i, c) in body.char_indices() {
        match c {
            '0'..='9' => digits += 1,
            '.' => dot += 1,
            'e' | 'E' if digits > 0 => {
                let rest = &body[i + 1..];
                let rest = rest.strip_prefix(['+', '-']).unwrap_or(rest);
                return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) && dot <= 1;
            }
            '_' => {}
            _ => return false,
        }
    }
    digits > 0 && (dot == 1 || s.starts_with('+') || (body.len() > 1 && body.starts_with('0')))
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write(v: &Value, path: &str, guard: bool, out: &mut String) -> Result<(), Refusal> {
    match v {
        Value::Str(s) => {
            if guard && has_two_readings(s) {
                return Err(Refusal(format!("{path}: {s:?} has more than one reading")));
            }
            write_str(s, out);
        }
        Value::Int(i) => {
            if i.abs() > SAFE {
                return Err(Refusal(format!("{path}: {i} is beyond the integers every reader keeps exactly")));
            }
            out.push_str(&i.to_string());
        }
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::List(l) => {
            out.push('[');
            for (n, x) in l.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write(x, &format!("{path}[{n}]"), guard, out)?;
            }
            out.push(']');
        }
        Value::Map(m) => {
            // Keys sort by their UTF-16 code units, as RFC 8785 §3.2.3 requires.
            let mut keys: Vec<&(String, Value)> = m.0.iter().collect();
            keys.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (n, (k, x)) in keys.into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write(x, &format!("{path}.{k}"), guard, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The canonical form of a value: its one byte form (SPECIFICATION.md §1).
pub fn canonical(v: &Value) -> Result<Vec<u8>, Refusal> {
    let mut out = String::new();
    write(v, "$", true, &mut out)?;
    Ok(out.into_bytes())
}

/// The canonical form of a value that never passed through YAML, such as a request or a reply at
/// run time: the same bytes, without the words of §1.3 that YAML reads two ways. Text such as
/// `007` has one reading in JSON. Whole numbers keep their limit (SPECIFICATION.md §1.5).
pub fn canonical_value(v: &Value) -> Result<Vec<u8>, Refusal> {
    let mut out = String::new();
    write(v, "$", false, &mut out)?;
    Ok(out.into_bytes())
}

/// The digest of some bytes: SHA-256, written as 64 lowercase hex characters (SPECIFICATION.md §2).
pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Read bytes that must already be in canonical form. Refuse anything else, so a reader never
/// accepts two byte forms of one value.
pub fn from_canonical(bytes: &[u8]) -> Result<Value, Refusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal("not UTF-8".into()))?;
    let mut p = Parser { t: text, s: text.as_bytes(), i: 0 };
    let v = p.value()?;
    if p.i != p.s.len() {
        return Err(Refusal(format!("bytes after the value at {}", p.i)));
    }
    if canonical(&v)? != bytes {
        return Err(Refusal("the bytes are not the canonical form of what they hold".into()));
    }
    Ok(v)
}

// The parser reads a text `from_canonical` has already checked as UTF-8: `t` is that text, and `s`
// its bytes. Every token outside a string is ASCII, so `i` always sits on a character boundary.
struct Parser<'a> {
    t: &'a str,
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn err<T>(&self, what: &str) -> Result<T, Refusal> {
        Err(Refusal(format!("{what} at byte {}", self.i)))
    }
    fn eat(&mut self, b: u8) -> Result<(), Refusal> {
        if self.s.get(self.i) == Some(&b) {
            self.i += 1;
            Ok(())
        } else {
            self.err(&format!("expected {:?}", b as char))
        }
    }
    fn value(&mut self) -> Result<Value, Refusal> {
        match self.s.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut m = Map::default();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Value::Map(m));
                }
                loop {
                    let k = self.string()?;
                    self.eat(b':')?;
                    let v = self.value()?;
                    if m.contains(&k) {
                        return self.err("a key appears twice");
                    }
                    m.insert(k, v);
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Map(m));
                        }
                        _ => return self.err("expected , or }"),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut l = Vec::new();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Value::List(l));
                }
                loop {
                    l.push(self.value()?);
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::List(l));
                        }
                        _ => return self.err("expected , or ]"),
                    }
                }
            }
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') if self.s[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(Value::Bool(true))
            }
            Some(b'f') if self.s[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(Value::Bool(false))
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.i;
                self.i += 1;
                while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).unwrap();
                text.parse().map(Value::Int).or_else(|_| self.err("a number out of range"))
            }
            _ => self.err("expected a value"),
        }
    }
    fn string(&mut self) -> Result<String, Refusal> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let c = match self.t[self.i..].chars().next() {
                Some(c) => c,
                None => return self.err("an unterminated string"),
            };
            self.i += c.len_utf8();
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = *self.s.get(self.i).ok_or(Refusal("an unterminated escape".into()))?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4).ok_or(Refusal("a short \\u escape".into()))?;
                            let code = u32::from_str_radix(std::str::from_utf8(hex).unwrap_or("x"), 16).map_err(|_| Refusal("a bad \\u escape".into()))?;
                            self.i += 4;
                            out.push(char::from_u32(code).ok_or(Refusal("a bad \\u escape".into()))?);
                        }
                        _ => return self.err("an unknown escape"),
                    }
                }
                c => out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, Value)]) -> Value {
        Value::Map(Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
    }

    #[test]
    fn sorts_keys_and_writes_one_form() {
        let v = m(&[("b", Value::Int(2)), ("a", Value::List(vec![Value::Bool(true), Value::Str("x \"y\"\n".into())]))]);
        assert_eq!(canonical(&v).unwrap(), br#"{"a":[true,"x \"y\"\n"],"b":2}"#);
    }

    #[test]
    fn key_order_never_changes_the_bytes() {
        let a = m(&[("x", Value::Int(1)), ("y", Value::Int(2))]);
        let b = m(&[("y", Value::Int(2)), ("x", Value::Int(1))]);
        assert_eq!(canonical(&a).unwrap(), canonical(&b).unwrap());
    }

    #[test]
    fn refuses_a_word_with_two_readings() {
        for w in ["yes", "No", "on", "null", "~", "1.5", "0x1F", "0b101", "0o17", "+5", "007", "1e3", ".inf"] {
            assert!(canonical(&Value::Str(w.into())).is_err(), "{w} should be refused");
        }
        let digest = "0b5f68ac473281e2e89a41c394803a32789ec13e7eeb71816a12e46e77c5e37c";
        for w in ["none", "platform::PPNP_LOCAL_UNSIGNED", "EX-12", "3b", "6a", "v1", "no_schema", digest, "0xyz", "0b"] {
            assert!(canonical(&Value::Str(w.into())).is_ok(), "{w} should pass");
        }
    }

    #[test]
    fn reads_back_only_canonical_bytes() {
        let v = m(&[("a", Value::Str("é".into())), ("b", Value::List(vec![]))]);
        let bytes = canonical(&v).unwrap();
        assert_eq!(from_canonical(&bytes).unwrap(), v);
        assert!(from_canonical(br#"{"b":[],"a":"x"}"#).is_err());
        assert!(from_canonical(br#"{"a": "x"}"#).is_err());
    }

    #[test]
    fn digest_is_lowercase_sha256() {
        assert_eq!(digest(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
}
