//! Core data models and zero-dependency RFC 8259 JSON parser/serializer for `ironclad-doctor`.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Return current UNIX timestamp in whole seconds (0 if clock precedes epoch).
pub fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// Zero-dependency JSON engine (`JsonValue`, `ToJson`, `parse_json`)
// ============================================================================

/// Error returned when parsing JSON text fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub pos: usize,
    pub message: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON parse error at byte {}: {}", self.pos, self.message)
    }
}

impl std::error::Error for JsonError {}

/// Dynamically typed JSON value with deterministic object key ordering.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Construct a JSON object from `(&str, JsonValue)` pairs in deterministic order.
    pub fn obj(pairs: Vec<(&str, JsonValue)>) -> Self {
        JsonValue::Object(
            pairs
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    /// Construct a JSON string value.
    pub fn str(s: impl Into<String>) -> Self {
        JsonValue::Str(s.into())
    }

    /// Look up a key on a JSON object (last key wins if duplicates exist).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Float(f) => Some(*f),
            JsonValue::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Parse a JSON document string into a `JsonValue`.
    pub fn parse(input: &str) -> Result<Self, JsonError> {
        parse_json(input)
    }

    /// Serialize to compact single-line JSON (safe for JSONL).
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out);
        out
    }

    /// Serialize to 2-space indented pretty JSON.
    pub fn to_json_pretty(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_compact(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Int(i) => out.push_str(&i.to_string()),
            JsonValue::Float(f) => {
                if f.is_finite() {
                    let s = format!("{f}");
                    out.push_str(&s);
                    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                        out.push_str(".0");
                    }
                } else {
                    out.push_str("null");
                }
            }
            JsonValue::Str(s) => write_json_escaped(s, out),
            JsonValue::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_compact(out);
                }
                out.push(']');
            }
            JsonValue::Object(entries) => {
                out.push('{');
                for (idx, (k, v)) in entries.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_json_escaped(k, out);
                    out.push(':');
                    v.write_compact(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            JsonValue::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                let child_indent = indent + 2;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(",\n");
                    }
                    push_spaces(out, child_indent);
                    item.write_pretty(out, child_indent);
                }
                out.push('\n');
                push_spaces(out, indent);
                out.push(']');
            }
            JsonValue::Object(entries) => {
                if entries.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let child_indent = indent + 2;
                for (idx, (k, v)) in entries.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(",\n");
                    }
                    push_spaces(out, child_indent);
                    write_json_escaped(k, out);
                    out.push_str(": ");
                    v.write_pretty(out, child_indent);
                }
                out.push('\n');
                push_spaces(out, indent);
                out.push('}');
            }
            _ => self.write_compact(out),
        }
    }
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

fn write_json_escaped(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Trait implemented by domain types that serialize to `JsonValue`.
pub trait ToJson {
    fn to_json(&self) -> JsonValue;

    fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }

    fn to_json_pretty(&self) -> String {
        self.to_json().to_json_pretty()
    }
}

impl ToJson for JsonValue {
    fn to_json(&self) -> JsonValue {
        self.clone()
    }
}

impl ToJson for bool {
    fn to_json(&self) -> JsonValue {
        JsonValue::Bool(*self)
    }
}

impl ToJson for i32 {
    fn to_json(&self) -> JsonValue {
        JsonValue::Int(i64::from(*self))
    }
}

impl ToJson for i64 {
    fn to_json(&self) -> JsonValue {
        JsonValue::Int(*self)
    }
}

impl ToJson for u8 {
    fn to_json(&self) -> JsonValue {
        JsonValue::Int(i64::from(*self))
    }
}

impl ToJson for u16 {
    fn to_json(&self) -> JsonValue {
        JsonValue::Int(i64::from(*self))
    }
}

impl ToJson for u32 {
    fn to_json(&self) -> JsonValue {
        JsonValue::Int(i64::from(*self))
    }
}

impl ToJson for u64 {
    fn to_json(&self) -> JsonValue {
        if *self <= i64::MAX as u64 {
            JsonValue::Int(*self as i64)
        } else {
            JsonValue::Float(*self as f64)
        }
    }
}

impl ToJson for usize {
    fn to_json(&self) -> JsonValue {
        (*self as u64).to_json()
    }
}

impl ToJson for f64 {
    fn to_json(&self) -> JsonValue {
        if self.is_finite() {
            JsonValue::Float(*self)
        } else {
            JsonValue::Null
        }
    }
}

impl ToJson for str {
    fn to_json(&self) -> JsonValue {
        JsonValue::Str(self.to_string())
    }
}

impl ToJson for &str {
    fn to_json(&self) -> JsonValue {
        JsonValue::Str((*self).to_string())
    }
}

impl ToJson for String {
    fn to_json(&self) -> JsonValue {
        JsonValue::Str(self.clone())
    }
}

impl<T: ToJson> ToJson for Option<T> {
    fn to_json(&self) -> JsonValue {
        match self {
            Some(v) => v.to_json(),
            None => JsonValue::Null,
        }
    }
}

impl<T: ToJson> ToJson for Vec<T> {
    fn to_json(&self) -> JsonValue {
        JsonValue::Array(self.iter().map(ToJson::to_json).collect())
    }
}

impl<T: ToJson> ToJson for [T] {
    fn to_json(&self) -> JsonValue {
        JsonValue::Array(self.iter().map(ToJson::to_json).collect())
    }
}

impl<T: ToJson> ToJson for BTreeMap<String, T> {
    fn to_json(&self) -> JsonValue {
        JsonValue::Object(
            self.iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect(),
        )
    }
}

const MAX_JSON_DEPTH: usize = 64;

/// Parse an RFC 8259 JSON string into `JsonValue`.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let mut parser = JsonParser::new(input);
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(JsonError {
            pos: parser.pos,
            message: format!(
                "unexpected trailing character '{}'",
                parser.peek_char().unwrap_or('?')
            ),
        });
    }
    Ok(val)
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> JsonError {
        JsonError {
            pos: self.pos,
            message: msg.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_char(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("maximum JSON nesting depth exceeded"));
        }
        self.skip_ws();
        let b = self.peek().ok_or_else(|| self.err("unexpected end of input"))?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.err(format!(
                "unexpected token '{}'",
                self.peek_char().unwrap_or('?')
            ))),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err(format!(
                "expected '{}'",
                String::from_utf8_lossy(lit)
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(self.err("unpaired high UTF-16 surrogate"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid low UTF-16 surrogate"));
                                }
                                let combined = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| self.err("invalid unicode scalar"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err("unpaired low UTF-16 surrogate"));
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| self.err("invalid unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("invalid escape character")),
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("unescaped control character in string"));
                }
                _ => {
                    let ch = self
                        .peek_char()
                        .ok_or_else(|| self.err("invalid UTF-8 sequence"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("incomplete \\uXXXX escape"));
        }
        let raw = &self.bytes[self.pos..self.pos + 4];
        if !raw.iter().all(u8::is_ascii_hexdigit) {
            return Err(self.err("invalid hex digits in \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(raw)
            .map_err(|_| self.err("invalid hex digits in \\uXXXX escape"))?;
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| self.err("invalid hex digits in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let slice = &self.src[start..self.pos];
        if !is_float {
            if let Ok(i) = slice.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| JsonError {
                pos: start,
                message: format!("invalid float '{slice}'"),
            })?;
        if !f.is_finite() {
            return Err(JsonError {
                pos: start,
                message: format!("non-finite number '{slice}'"),
            });
        }
        Ok(JsonValue::Float(f))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

// ============================================================================
// Core Diagnostic Enums
// ============================================================================

/// Diagnostic domain covered by `ironclad-doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Domain {
    Net,
    Storage,
    System,
    Hardware,
    Serial,
    Offline,
}

impl Domain {
    pub const ALL: [Domain; 6] = [
        Domain::Net,
        Domain::Storage,
        Domain::System,
        Domain::Hardware,
        Domain::Serial,
        Domain::Offline,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Net => "net",
            Domain::Storage => "storage",
            Domain::System => "system",
            Domain::Hardware => "hardware",
            Domain::Serial => "serial",
            Domain::Offline => "offline",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Domain::Net => "Network",
            Domain::Storage => "Storage & SMB",
            Domain::System => "System",
            Domain::Hardware => "Hardware & Power",
            Domain::Serial => "Serial & Field",
            Domain::Offline => "Offline AI & Stack",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "net" | "network" | "wifi" | "dns" | "wan" => Some(Domain::Net),
            "storage" | "disk" | "smb" | "fs" | "mount" => Some(Domain::Storage),
            "system" | "sys" | "systemd" | "os" | "kernel" => Some(Domain::System),
            "hardware" | "hw" | "thermal" | "power" | "battery" => Some(Domain::Hardware),
            "serial" | "field" | "tty" | "usb" => Some(Domain::Serial),
            "offline" | "ai" | "ollama" | "kiwix" | "local" => Some(Domain::Offline),
            _ => None,
        }
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ToJson for Domain {
    fn to_json(&self) -> JsonValue {
        JsonValue::str(self.as_str())
    }
}

/// Operating situation inferred from telemetry or overridden via `--situation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Situation {
    HomeLan,
    MobileBattery,
    OfflineAirgapped,
    TailscaleRemote,
    FieldSerial,
    HighLoadAi,
}

impl Situation {
    pub fn as_str(self) -> &'static str {
        match self {
            Situation::HomeLan => "home",
            Situation::MobileBattery => "mobile",
            Situation::OfflineAirgapped => "offline",
            Situation::TailscaleRemote => "tailscale",
            Situation::FieldSerial => "field",
            Situation::HighLoadAi => "ai",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Situation::HomeLan => "Home LAN (AC / Deco Mesh)",
            Situation::MobileBattery => "Mobile on Battery",
            Situation::OfflineAirgapped => "Offline / Air-Gapped",
            Situation::TailscaleRemote => "Tailscale Remote",
            Situation::FieldSerial => "Field Serial / Hardware Bench",
            Situation::HighLoadAi => "High-Load Local AI",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "home" | "home-lan" | "homelan" | "lan" => Some(Situation::HomeLan),
            "mobile" | "battery" | "mobile-battery" => Some(Situation::MobileBattery),
            "offline" | "airgapped" | "air-gapped" | "offline-airgapped" => {
                Some(Situation::OfflineAirgapped)
            }
            "tailscale" | "remote" | "tailscale-remote" | "vpn" => Some(Situation::TailscaleRemote),
            "field" | "serial" | "field-serial" => Some(Situation::FieldSerial),
            "ai" | "high-load" | "highload" | "high-load-ai" | "ollama" => {
                Some(Situation::HighLoadAi)
            }
            _ => None,
        }
    }
}

impl fmt::Display for Situation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ToJson for Situation {
    fn to_json(&self) -> JsonValue {
        JsonValue::str(self.as_str())
    }
}

/// Finding / drift severity ordered from healthiest (`Ok`) to worst (`Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    Ok,
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Ok => "ok",
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
            Severity::Critical => "critical",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Severity::Ok => 0,
            Severity::Info => 1,
            Severity::Warning => 2,
            Severity::Error => 3,
            Severity::Critical => 4,
        }
    }

    pub fn is_problem(self) -> bool {
        matches!(self, Severity::Warning | Severity::Error | Severity::Critical)
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ok" => Some(Severity::Ok),
            "info" => Some(Severity::Info),
            "warn" | "warning" => Some(Severity::Warning),
            "err" | "error" => Some(Severity::Error),
            "crit" | "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ToJson for Severity {
    fn to_json(&self) -> JsonValue {
        JsonValue::str(self.as_str())
    }
}

/// Safety classification governing whether a remediation step may auto-run,
/// requires explicit confirmation, is manual guidance only, or is hard-locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SafetyTier {
    ReadOnlyProbe,
    AutoSafe,
    ConfirmLocal,
    ConfirmRevertable,
    ConfirmSudo,
    ManualOnly,
    BlockedLocked,
}

impl SafetyTier {
    pub fn as_str(self) -> &'static str {
        match self {
            SafetyTier::ReadOnlyProbe => "read_only_probe",
            SafetyTier::AutoSafe => "auto_safe",
            SafetyTier::ConfirmLocal => "confirm_local",
            SafetyTier::ConfirmRevertable => "confirm_revertable",
            SafetyTier::ConfirmSudo => "confirm_sudo",
            SafetyTier::ManualOnly => "manual_only",
            SafetyTier::BlockedLocked => "blocked_locked",
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            SafetyTier::ReadOnlyProbe => "[READ-ONLY]",
            SafetyTier::AutoSafe => "[AUTO-SAFE]",
            SafetyTier::ConfirmLocal => "[CONFIRM]",
            SafetyTier::ConfirmRevertable => "[REVERTABLE]",
            SafetyTier::ConfirmSudo => "[SUDO]",
            SafetyTier::ManualOnly => "[MANUAL]",
            SafetyTier::BlockedLocked => "[LOCKED]",
        }
    }

    pub fn allows_auto_safe(self) -> bool {
        matches!(self, SafetyTier::ReadOnlyProbe | SafetyTier::AutoSafe)
    }

    pub fn requires_confirmation(self) -> bool {
        matches!(
            self,
            SafetyTier::ConfirmLocal | SafetyTier::ConfirmRevertable | SafetyTier::ConfirmSudo
        )
    }

    pub fn is_executable(self) -> bool {
        !matches!(self, SafetyTier::ManualOnly | SafetyTier::BlockedLocked)
    }
}

impl fmt::Display for SafetyTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ToJson for SafetyTier {
    fn to_json(&self) -> JsonValue {
        JsonValue::str(self.as_str())
    }
}

// ============================================================================
// Domain Telemetry Facts (`Snapshot` and 6 `*Facts` structs)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InterfaceKind {
    Wifi,
    Ethernet,
    Loopback,
    Vpn,
    #[default]
    Unknown,
}

impl InterfaceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            InterfaceKind::Wifi => "wifi",
            InterfaceKind::Ethernet => "ethernet",
            InterfaceKind::Loopback => "loopback",
            InterfaceKind::Vpn => "vpn",
            InterfaceKind::Unknown => "unknown",
        }
    }
}

impl fmt::Display for InterfaceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ToJson for InterfaceKind {
    fn to_json(&self) -> JsonValue {
        JsonValue::str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct InterfaceSummary {
    pub name: String,
    pub kind: InterfaceKind,
    pub state: String,
    pub ipv4s: Vec<String>,
    pub ipv6s: Vec<String>,
}

impl ToJson for InterfaceSummary {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("name", self.name.to_json()),
            ("kind", self.kind.to_json()),
            ("state", self.state.to_json()),
            ("ipv4s", self.ipv4s.to_json()),
            ("ipv6s", self.ipv6s.to_json()),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MeshCandidate {
    pub bssid: String,
    pub node_name: Option<String>,
    pub signal_dbm: Option<i32>,
    pub signal_pct: Option<u8>,
    pub freq_mhz: Option<u32>,
}

impl ToJson for MeshCandidate {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("bssid", self.bssid.to_json()),
            ("node_name", self.node_name.to_json()),
            ("signal_dbm", self.signal_dbm.to_json()),
            ("signal_pct", self.signal_pct.to_json()),
            ("freq_mhz", self.freq_mhz.to_json()),
        ])
    }
}

/// Network domain telemetry collected by `probes::net`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NetFacts {
    pub iface: Option<String>,
    pub iface_type: InterfaceKind,
    pub iface_operstate: Option<String>,
    pub all_interfaces: Vec<InterfaceSummary>,

    pub rfkill_soft_blocked: bool,
    pub rfkill_hard_blocked: bool,

    pub nm_running: bool,
    pub nm_state: String,
    pub nm_connectivity: String,
    pub nm_wifi_hw: bool,
    pub nm_wifi_enabled: bool,
    /// Active NetworkManager connection profile NAME (never substitute SSID).
    pub active_connection: Option<String>,
    pub active_connection_type: Option<String>,

    pub ipv4_addr: Option<String>,
    pub is_link_local: bool,
    pub default_gateway: Option<String>,
    pub default_route_iface: Option<String>,
    pub route_to_wan_dev: Option<String>,
    pub route_to_wan_via: Option<String>,
    pub vpn_active: bool,
    pub vpn_name: Option<String>,

    pub gateway_ping_ok: Option<bool>,
    pub gateway_latency_ms: Option<f64>,
    pub gateway_loss_pct: Option<f64>,
    pub gateway_arp_state: Option<String>,
    pub gateway_mac: Option<String>,

    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub wifi_signal_dbm: Option<i32>,
    pub wifi_signal_pct: Option<u8>,
    pub wifi_freq_mhz: Option<u32>,
    pub wifi_power_save: Option<bool>,
    pub mesh_node_name: Option<String>,
    pub better_bssid: Option<MeshCandidate>,

    pub wan_icmp_ok: Option<bool>,
    pub wan_icmp_latency_ms: Option<f64>,
    pub wan_icmp_loss_pct: Option<f64>,
    pub wan_https_ok: Option<bool>,
    pub captive_portal_suspected: bool,

    pub dns_servers: Vec<String>,
    pub dns_stub_ok: Option<bool>,
    pub dns_direct_ok: Option<bool>,
    pub dns_latency_ms: Option<f64>,
    pub tailscale_magic_dns: bool,
    pub tailscale_connected: bool,
    pub tailscale_exit_node: Option<String>,

    pub ipv6_present: bool,
    pub ipv6_ok: Option<bool>,
}

impl NetFacts {
    /// Multi-signal WAN reachability: filtered ICMP alone does NOT mean internet is down.
    pub fn internet_ok(&self) -> bool {
        self.wan_https_ok == Some(true)
            || self.dns_direct_ok == Some(true)
            || self.wan_icmp_ok == Some(true)
    }

    pub fn is_wifi(&self) -> bool {
        self.iface_type == InterfaceKind::Wifi
    }

    pub fn is_ethernet(&self) -> bool {
        self.iface_type == InterfaceKind::Ethernet
    }
}

impl ToJson for NetFacts {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("iface", self.iface.to_json()),
            ("iface_type", self.iface_type.to_json()),
            ("iface_operstate", self.iface_operstate.to_json()),
            ("all_interfaces", self.all_interfaces.to_json()),
            ("rfkill_soft_blocked", self.rfkill_soft_blocked.to_json()),
            ("rfkill_hard_blocked", self.rfkill_hard_blocked.to_json()),
            ("nm_running", self.nm_running.to_json()),
            ("nm_state", self.nm_state.to_json()),
            ("nm_connectivity", self.nm_connectivity.to_json()),
            ("nm_wifi_hw", self.nm_wifi_hw.to_json()),
            ("nm_wifi_enabled", self.nm_wifi_enabled.to_json()),
            ("active_connection", self.active_connection.to_json()),
            (
                "active_connection_type",
                self.active_connection_type.to_json(),
            ),
            ("ipv4_addr", self.ipv4_addr.to_json()),
            ("is_link_local", self.is_link_local.to_json()),
            ("default_gateway", self.default_gateway.to_json()),
            ("default_route_iface", self.default_route_iface.to_json()),
            ("route_to_wan_dev", self.route_to_wan_dev.to_json()),
            ("route_to_wan_via", self.route_to_wan_via.to_json()),
            ("vpn_active", self.vpn_active.to_json()),
            ("vpn_name", self.vpn_name.to_json()),
            ("gateway_ping_ok", self.gateway_ping_ok.to_json()),
            ("gateway_latency_ms", self.gateway_latency_ms.to_json()),
            ("gateway_loss_pct", self.gateway_loss_pct.to_json()),
            ("gateway_arp_state", self.gateway_arp_state.to_json()),
            ("gateway_mac", self.gateway_mac.to_json()),
            ("ssid", self.ssid.to_json()),
            ("bssid", self.bssid.to_json()),
            ("wifi_signal_dbm", self.wifi_signal_dbm.to_json()),
            ("wifi_signal_pct", self.wifi_signal_pct.to_json()),
            ("wifi_freq_mhz", self.wifi_freq_mhz.to_json()),
            ("wifi_power_save", self.wifi_power_save.to_json()),
            ("mesh_node_name", self.mesh_node_name.to_json()),
            ("better_bssid", self.better_bssid.to_json()),
            ("wan_icmp_ok", self.wan_icmp_ok.to_json()),
            ("wan_icmp_latency_ms", self.wan_icmp_latency_ms.to_json()),
            ("wan_icmp_loss_pct", self.wan_icmp_loss_pct.to_json()),
            ("wan_https_ok", self.wan_https_ok.to_json()),
            (
                "captive_portal_suspected",
                self.captive_portal_suspected.to_json(),
            ),
            ("dns_servers", self.dns_servers.to_json()),
            ("dns_stub_ok", self.dns_stub_ok.to_json()),
            ("dns_direct_ok", self.dns_direct_ok.to_json()),
            ("dns_latency_ms", self.dns_latency_ms.to_json()),
            ("tailscale_magic_dns", self.tailscale_magic_dns.to_json()),
            ("tailscale_connected", self.tailscale_connected.to_json()),
            ("tailscale_exit_node", self.tailscale_exit_node.to_json()),
            ("ipv6_present", self.ipv6_present.to_json()),
            ("ipv6_ok", self.ipv6_ok.to_json()),
            ("internet_ok", self.internet_ok().to_json()),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MountUsage {
    pub mount_point: String,
    pub device: String,
    pub fs_type: String,
    pub total_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
    pub used_pct: f64,
    pub inodes_used_pct: Option<f64>,
    pub read_only: bool,
}

impl ToJson for MountUsage {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("mount_point", self.mount_point.to_json()),
            ("device", self.device.to_json()),
            ("fs_type", self.fs_type.to_json()),
            ("total_kb", self.total_kb.to_json()),
            ("used_kb", self.used_kb.to_json()),
            ("avail_kb", self.avail_kb.to_json()),
            ("used_pct", self.used_pct.to_json()),
            ("inodes_used_pct", self.inodes_used_pct.to_json()),
            ("read_only", self.read_only.to_json()),
        ])
    }
}

/// Storage and SMB (`~/AI-Shared`) telemetry collected by `probes::storage`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StorageFacts {
    pub mounts: Vec<MountUsage>,
    pub root_used_pct: Option<f64>,
    pub home_used_pct: Option<f64>,
    pub max_inode_pct: Option<f64>,
    pub read_only_mounts: Vec<String>,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub swap_used_pct: f64,
    pub journal_disk_mb: Option<u64>,
    pub home_cache_mb: Option<u64>,

    pub smb_mount_path: String,
    pub smb_remote: Option<String>,
    pub smb_mounted: bool,
    pub smb_responsive: Option<bool>,
    pub smb_timed_out: bool,
    pub smb_latency_ms: Option<u64>,
    pub smb_over_tailscale: bool,
    pub smb_heavy_caches_detected: Vec<String>,
}

impl ToJson for StorageFacts {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("mounts", self.mounts.to_json()),
            ("root_used_pct", self.root_used_pct.to_json()),
            ("home_used_pct", self.home_used_pct.to_json()),
            ("max_inode_pct", self.max_inode_pct.to_json()),
            ("read_only_mounts", self.read_only_mounts.to_json()),
            ("swap_total_mb", self.swap_total_mb.to_json()),
            ("swap_used_mb", self.swap_used_mb.to_json()),
            ("swap_used_pct", self.swap_used_pct.to_json()),
            ("journal_disk_mb", self.journal_disk_mb.to_json()),
            ("home_cache_mb", self.home_cache_mb.to_json()),
            ("smb_mount_path", self.smb_mount_path.to_json()),
            ("smb_remote", self.smb_remote.to_json()),
            ("smb_mounted", self.smb_mounted.to_json()),
            ("smb_responsive", self.smb_responsive.to_json()),
            ("smb_timed_out", self.smb_timed_out.to_json()),
            ("smb_latency_ms", self.smb_latency_ms.to_json()),
            ("smb_over_tailscale", self.smb_over_tailscale.to_json()),
            (
                "smb_heavy_caches_detected",
                self.smb_heavy_caches_detected.to_json(),
            ),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub stat: String,
    pub comm: String,
}

impl ToJson for ProcessInfo {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("pid", self.pid.to_json()),
            ("cpu_pct", self.cpu_pct.to_json()),
            ("mem_pct", self.mem_pct.to_json()),
            ("stat", self.stat.to_json()),
            ("comm", self.comm.to_json()),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct KernelErrorEvent {
    pub category: String,
    pub count: u32,
    pub sample: String,
}

impl ToJson for KernelErrorEvent {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("category", self.category.to_json()),
            ("count", self.count.to_json()),
            ("sample", self.sample.to_json()),
        ])
    }
}

/// System/OS telemetry collected by `probes::system`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SystemFacts {
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
    pub cpu_cores: u32,
    pub mem_total_mb: u64,
    pub mem_avail_mb: u64,
    pub mem_used_pct: f64,
    pub psi_cpu_some_avg10: Option<f64>,
    pub psi_mem_some_avg10: Option<f64>,
    pub psi_io_some_avg10: Option<f64>,
    pub failed_units: Vec<String>,
    pub zombie_count: u32,
    pub top_procs: Vec<ProcessInfo>,
    pub kernel_errors: Vec<KernelErrorEvent>,
    pub reboot_required: bool,
    pub uptime_secs: Option<u64>,
}

impl ToJson for SystemFacts {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("load_avg_1m", self.load_avg_1m.to_json()),
            ("load_avg_5m", self.load_avg_5m.to_json()),
            ("load_avg_15m", self.load_avg_15m.to_json()),
            ("cpu_cores", self.cpu_cores.to_json()),
            ("mem_total_mb", self.mem_total_mb.to_json()),
            ("mem_avail_mb", self.mem_avail_mb.to_json()),
            ("mem_used_pct", self.mem_used_pct.to_json()),
            ("psi_cpu_some_avg10", self.psi_cpu_some_avg10.to_json()),
            ("psi_mem_some_avg10", self.psi_mem_some_avg10.to_json()),
            ("psi_io_some_avg10", self.psi_io_some_avg10.to_json()),
            ("failed_units", self.failed_units.to_json()),
            ("zombie_count", self.zombie_count.to_json()),
            ("top_procs", self.top_procs.to_json()),
            ("kernel_errors", self.kernel_errors.to_json()),
            ("reboot_required", self.reboot_required.to_json()),
            ("uptime_secs", self.uptime_secs.to_json()),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThermalZone {
    pub name: String,
    pub temp_c: f64,
}

impl ToJson for ThermalZone {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("name", self.name.to_json()),
            ("temp_c", self.temp_c.to_json()),
        ])
    }
}

/// Read-only status of a Thermal/Power Lock protected unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThermalLockStatus {
    pub unit: String,
    pub state: String,
    pub expected_active: bool,
    pub locked: bool,
}

impl ThermalLockStatus {
    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let unit = v
            .get("unit")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "missing thermal_lock.unit".to_string())?
            .to_string();
        let state = v
            .get("state")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown")
            .to_string();
        let expected_active = v
            .get("expected_active")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let locked = v.get("locked").and_then(JsonValue::as_bool).unwrap_or(true);
        Ok(Self {
            unit,
            state,
            expected_active,
            locked,
        })
    }
}

impl ToJson for ThermalLockStatus {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("unit", self.unit.to_json()),
            ("state", self.state.to_json()),
            ("expected_active", self.expected_active.to_json()),
            ("locked", self.locked.to_json()),
        ])
    }
}

/// Hardware, thermal, battery, and Thermal/Power Lock telemetry collected by `probes::hardware`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HardwareFacts {
    pub thermal_zones: Vec<ThermalZone>,
    pub cpu_temp_c: Option<f64>,
    pub thermal_throttling: bool,
    pub on_ac_power: Option<bool>,
    pub battery_present: bool,
    pub battery_status: Option<String>,
    pub battery_pct: Option<u8>,
    pub battery_health_pct: Option<u8>,
    pub cpu_governor: Option<String>,
    pub thermal_locks: Vec<ThermalLockStatus>,
}

impl ToJson for HardwareFacts {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("thermal_zones", self.thermal_zones.to_json()),
            ("cpu_temp_c", self.cpu_temp_c.to_json()),
            ("thermal_throttling", self.thermal_throttling.to_json()),
            ("on_ac_power", self.on_ac_power.to_json()),
            ("battery_present", self.battery_present.to_json()),
            ("battery_status", self.battery_status.to_json()),
            ("battery_pct", self.battery_pct.to_json()),
            ("battery_health_pct", self.battery_health_pct.to_json()),
            ("cpu_governor", self.cpu_governor.to_json()),
            ("thermal_locks", self.thermal_locks.to_json()),
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SerialDevice {
    pub path: String,
    pub readable: bool,
    pub writable: bool,
    pub group: Option<String>,
}

impl ToJson for SerialDevice {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("path", self.path.to_json()),
            ("readable", self.readable.to_json()),
            ("writable", self.writable.to_json()),
            ("group", self.group.to_json()),
        ])
    }
}

/// Serial / field bench telemetry collected by `probes::serial`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SerialFacts {
    pub devices: Vec<SerialDevice>,
    pub user_groups: Vec<String>,
    pub in_dialout: bool,
    pub in_plugdev: bool,
    pub modem_manager_active: bool,
    pub usb_serial_errors: Vec<String>,
}

impl ToJson for SerialFacts {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("devices", self.devices.to_json()),
            ("user_groups", self.user_groups.to_json()),
            ("in_dialout", self.in_dialout.to_json()),
            ("in_plugdev", self.in_plugdev.to_json()),
            ("modem_manager_active", self.modem_manager_active.to_json()),
            ("usb_serial_errors", self.usb_serial_errors.to_json()),
        ])
    }
}

/// Offline AI and local utility stack telemetry collected by `probes::offline`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OfflineFacts {
    pub ollama_installed: bool,
    pub ollama_running: bool,
    pub ollama_responsive: Option<bool>,
    pub ollama_loaded_models: Vec<String>,
    pub ollama_mem_mb: Option<u64>,
    pub kiwix_installed: bool,
    pub kiwix_running: bool,
    pub kiwix_zim_count: u32,
    pub tailscale_installed: bool,
    pub tailscaled_active: bool,
    pub netdoctor_present: bool,
    pub netdoctor_open_fault: Option<String>,
    pub wifi_walkmap_installed: bool,
    pub offline_ask_installed: bool,
}

impl ToJson for OfflineFacts {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("ollama_installed", self.ollama_installed.to_json()),
            ("ollama_running", self.ollama_running.to_json()),
            ("ollama_responsive", self.ollama_responsive.to_json()),
            ("ollama_loaded_models", self.ollama_loaded_models.to_json()),
            ("ollama_mem_mb", self.ollama_mem_mb.to_json()),
            ("kiwix_installed", self.kiwix_installed.to_json()),
            ("kiwix_running", self.kiwix_running.to_json()),
            ("kiwix_zim_count", self.kiwix_zim_count.to_json()),
            ("tailscale_installed", self.tailscale_installed.to_json()),
            ("tailscaled_active", self.tailscaled_active.to_json()),
            ("netdoctor_present", self.netdoctor_present.to_json()),
            ("netdoctor_open_fault", self.netdoctor_open_fault.to_json()),
            (
                "wifi_walkmap_installed",
                self.wifi_walkmap_installed.to_json(),
            ),
            ("offline_ask_installed", self.offline_ask_installed.to_json()),
        ])
    }
}

/// Unified point-in-time system telemetry across all 6 domains.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    pub timestamp_epoch: u64,
    pub probe_ms: u64,
    pub net: NetFacts,
    pub storage: StorageFacts,
    pub system: SystemFacts,
    pub hardware: HardwareFacts,
    pub serial: SerialFacts,
    pub offline: OfflineFacts,
    pub probe_errors: Vec<String>,
}

impl ToJson for Snapshot {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("timestamp_epoch", self.timestamp_epoch.to_json()),
            ("probe_ms", self.probe_ms.to_json()),
            ("net", self.net.to_json()),
            ("storage", self.storage.to_json()),
            ("system", self.system.to_json()),
            ("hardware", self.hardware.to_json()),
            ("serial", self.serial.to_json()),
            ("offline", self.offline.to_json()),
            ("probe_errors", self.probe_errors.to_json()),
        ])
    }
}

// ============================================================================
// Diagnostic Findings, Strategies, Optimizations, Solver & Baseline Models
// ============================================================================

/// A single remediation or optimization step with explicit safety metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Strategy {
    pub id: String,
    pub title: String,
    pub rationale: String,
    pub tier: SafetyTier,
    /// Structured argv to execute (must be `None` for `ManualOnly` / `BlockedLocked`).
    pub cmd: Option<Vec<String>>,
    /// Optional rollback command string. Any strategy with `revert.is_some()` MUST NEVER be `AutoSafe`.
    pub revert: Option<String>,
    /// True if command or revert requires elevated privileges. MUST NEVER be `AutoSafe`.
    pub requires_sudo: bool,
    pub verify_domain: Domain,
    pub estimated_secs: u16,
}

impl Strategy {
    /// Render `cmd` as a shell-readable string for display/audit logs.
    pub fn display_cmd(&self) -> Option<String> {
        self.cmd.as_ref().map(|argv| {
            argv.iter()
                .map(|arg| {
                    if arg.is_empty()
                        || arg
                            .chars()
                            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '$' | '&' | '|' | ';'))
                    {
                        format!("'{}'", arg.replace('\'', "'\\''"))
                    } else {
                        arg.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
    }

    /// Quick invariant check: true only if tier is `AutoSafe`, non-sudo, non-revertable, and has a command.
    pub fn is_auto_safe_eligible(&self) -> bool {
        self.tier == SafetyTier::AutoSafe
            && !self.requires_sudo
            && self.revert.is_none()
            && self.cmd.as_ref().is_some_and(|c| !c.is_empty())
    }
}

impl ToJson for Strategy {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", self.id.to_json()),
            ("title", self.title.to_json()),
            ("rationale", self.rationale.to_json()),
            ("tier", self.tier.to_json()),
            ("tier_badge", self.tier.badge().to_json()),
            ("cmd", self.cmd.to_json()),
            ("display_cmd", self.display_cmd().to_json()),
            ("revert", self.revert.to_json()),
            ("requires_sudo", self.requires_sudo.to_json()),
            ("verify_domain", self.verify_domain.to_json()),
            ("estimated_secs", self.estimated_secs.to_json()),
        ])
    }
}

/// A deterministic diagnostic finding produced by `engine::rules` and linked by `engine::dag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub domain: Domain,
    pub severity: Severity,
    pub title: String,
    pub culprit: String,
    pub evidence: Vec<String>,
    /// Downstream finding IDs suppressed by this root cause.
    pub causes: Vec<String>,
    pub strategies: Vec<Strategy>,
    /// Root-cause finding ID that suppressed this downstream symptom, if any.
    pub suppressed_by: Option<String>,
}

impl ToJson for Finding {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", self.id.to_json()),
            ("domain", self.domain.to_json()),
            ("severity", self.severity.to_json()),
            ("title", self.title.to_json()),
            ("culprit", self.culprit.to_json()),
            ("evidence", self.evidence.to_json()),
            ("causes", self.causes.to_json()),
            ("strategies", self.strategies.to_json()),
            ("suppressed_by", self.suppressed_by.to_json()),
        ])
    }
}

/// Proactive situational optimization recommendation produced by `advisor::optimize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Optimization {
    pub id: String,
    pub domain: Domain,
    pub title: String,
    pub impact: String,
    pub rationale: String,
    pub applicable_situations: Vec<Situation>,
    pub strategy: Option<Strategy>,
}

impl ToJson for Optimization {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("id", self.id.to_json()),
            ("domain", self.domain.to_json()),
            ("title", self.title.to_json()),
            ("impact", self.impact.to_json()),
            ("rationale", self.rationale.to_json()),
            ("applicable_situations", self.applicable_situations.to_json()),
            ("strategy", self.strategy.to_json()),
        ])
    }
}

/// Complete report emitted by a scan/diagnosis pass.
#[derive(Debug, Clone, PartialEq)]
pub struct DiagnosisReport {
    pub situation: Situation,
    pub situation_reasons: Vec<String>,
    pub findings: Vec<Finding>,
    pub suppressed_findings: Vec<Finding>,
    pub optimizations: Vec<Optimization>,
    pub snapshot: Snapshot,
    pub elapsed_ms: u64,
}

impl ToJson for DiagnosisReport {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("situation", self.situation.to_json()),
            ("situation_label", self.situation.label().to_json()),
            ("situation_reasons", self.situation_reasons.to_json()),
            ("findings", self.findings.to_json()),
            ("suppressed_findings", self.suppressed_findings.to_json()),
            ("optimizations", self.optimizations.to_json()),
            ("snapshot", self.snapshot.to_json()),
            ("elapsed_ms", self.elapsed_ms.to_json()),
        ])
    }
}

/// Result of a single strategy execution attempt inside the closed-loop solver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixOutcome {
    Fixed,
    Unchanged,
    RegressedReverted,
    RegressedRevertFailed,
    SkippedPolicy,
    SkippedUser,
    BlockedSafety,
    DryRun,
    ExecFailed,
    ManualRequired,
}

impl FixOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            FixOutcome::Fixed => "fixed",
            FixOutcome::Unchanged => "unchanged",
            FixOutcome::RegressedReverted => "regressed_reverted",
            FixOutcome::RegressedRevertFailed => "regressed_revert_failed",
            FixOutcome::SkippedPolicy => "skipped_policy",
            FixOutcome::SkippedUser => "skipped_user",
            FixOutcome::BlockedSafety => "blocked_safety",
            FixOutcome::DryRun => "dry_run",
            FixOutcome::ExecFailed => "exec_failed",
            FixOutcome::ManualRequired => "manual_required",
        }
    }
}

impl fmt::Display for FixOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ToJson for FixOutcome {
    fn to_json(&self) -> JsonValue {
        JsonValue::str(self.as_str())
    }
}

/// Record of one strategy attempt during closed-loop remediation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixAttempt {
    pub finding_id: String,
    pub strategy_id: String,
    pub strategy_title: String,
    pub tier: SafetyTier,
    pub command: Option<String>,
    pub outcome: FixOutcome,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub reverted: bool,
    pub note: String,
}

impl ToJson for FixAttempt {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("finding_id", self.finding_id.to_json()),
            ("strategy_id", self.strategy_id.to_json()),
            ("strategy_title", self.strategy_title.to_json()),
            ("tier", self.tier.to_json()),
            ("command", self.command.to_json()),
            ("outcome", self.outcome.to_json()),
            ("stdout", self.stdout.to_json()),
            ("stderr", self.stderr.to_json()),
            ("exit_code", self.exit_code.to_json()),
            ("elapsed_ms", self.elapsed_ms.to_json()),
            ("reverted", self.reverted.to_json()),
            ("note", self.note.to_json()),
        ])
    }
}

/// Aggregate result of solving a single finding across one or more escalating strategies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixSummary {
    pub finding_id: String,
    pub finding_title: String,
    pub domain: Domain,
    pub resolved: bool,
    pub resolved_by: Option<String>,
    pub rolled_back: bool,
    pub attempts: Vec<FixAttempt>,
    pub remaining_findings: Vec<String>,
}

impl ToJson for FixSummary {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("finding_id", self.finding_id.to_json()),
            ("finding_title", self.finding_title.to_json()),
            ("domain", self.domain.to_json()),
            ("resolved", self.resolved.to_json()),
            ("resolved_by", self.resolved_by.to_json()),
            ("rolled_back", self.rolled_back.to_json()),
            ("attempts", self.attempts.to_json()),
            ("remaining_findings", self.remaining_findings.to_json()),
        ])
    }
}

/// Deterministic offline route produced by `engine::router::route_problem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    pub query: String,
    pub domains: Vec<Domain>,
    pub boosted_finding_ids: Vec<String>,
    pub suggested_situation: Option<Situation>,
    pub matched_keywords: Vec<String>,
    pub confidence: u8,
    pub rationale: String,
    /// False when no known problem keyword matched (the scan is a general one).
    pub understood: bool,
    /// Things the user mentioned that ironclad-doctor has no probes for (e.g. "Bluetooth").
    pub unsupported_topics: Vec<String>,
}

impl RoutePlan {
    /// Plain-English warning that the scan can't answer (part of) the question, if any.
    pub fn coverage_warning(&self) -> Option<String> {
        if !self.unsupported_topics.is_empty() {
            Some(format!(
                "ironclad-doctor has no checks for {}. Nothing below can confirm or rule that out.",
                self.unsupported_topics.join(", ")
            ))
        } else if !self.understood {
            Some(
                "That problem wasn't recognized, so this is only a general scan. \
                 \"No faults\" does not mean your problem is solved."
                    .to_string(),
            )
        } else {
            None
        }
    }
}

impl ToJson for RoutePlan {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("query", self.query.to_json()),
            ("domains", self.domains.to_json()),
            ("boosted_finding_ids", self.boosted_finding_ids.to_json()),
            ("suggested_situation", self.suggested_situation.to_json()),
            ("matched_keywords", self.matched_keywords.to_json()),
            ("confidence", self.confidence.to_json()),
            ("rationale", self.rationale.to_json()),
            ("understood", self.understood.to_json()),
            ("unsupported_topics", self.unsupported_topics.to_json()),
            ("coverage_warning", self.coverage_warning().to_json()),
        ])
    }
}

/// Saved healthy baseline persisted in `baseline.json` for drift tracking.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Baseline {
    pub version: u32,
    pub saved_at_epoch: u64,
    pub hostname: String,
    pub iface: Option<String>,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub dns_servers: Vec<String>,
    pub root_used_pct: Option<f64>,
    pub home_used_pct: Option<f64>,
    pub failed_units: Vec<String>,
    pub thermal_locks: Vec<ThermalLockStatus>,
    pub smb_mounted: bool,
    pub smb_responsive: Option<bool>,
    pub cpu_governor: Option<String>,
    pub tailscaled_active: bool,
    pub ollama_running: bool,
}

impl Baseline {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn from_snapshot(snap: &Snapshot, hostname: impl Into<String>) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            saved_at_epoch: if snap.timestamp_epoch > 0 {
                snap.timestamp_epoch
            } else {
                current_epoch_secs()
            },
            hostname: hostname.into(),
            iface: snap.net.iface.clone(),
            gateway_ip: snap.net.default_gateway.clone(),
            gateway_mac: snap.net.gateway_mac.clone(),
            dns_servers: snap.net.dns_servers.clone(),
            root_used_pct: snap.storage.root_used_pct,
            home_used_pct: snap.storage.home_used_pct,
            failed_units: snap.system.failed_units.clone(),
            thermal_locks: snap.hardware.thermal_locks.clone(),
            smb_mounted: snap.storage.smb_mounted,
            smb_responsive: snap.storage.smb_responsive,
            cpu_governor: snap.hardware.cpu_governor.clone(),
            tailscaled_active: snap.offline.tailscaled_active,
            ollama_running: snap.offline.ollama_running,
        }
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        if !matches!(v, JsonValue::Object(_)) {
            return Err("baseline root must be a JSON object".to_string());
        }
        let version = v
            .get("version")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "baseline missing numeric 'version'".to_string())?
            as u32;
        let saved_at_epoch = v
            .get("saved_at_epoch")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "baseline missing numeric 'saved_at_epoch'".to_string())?;
        let hostname = v
            .get("hostname")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown")
            .to_string();
        let dns_servers = json_str_vec(v.get("dns_servers"));
        let failed_units = json_str_vec(v.get("failed_units"));
        let mut thermal_locks = Vec::new();
        if let Some(arr) = v.get("thermal_locks").and_then(JsonValue::as_array) {
            for item in arr {
                thermal_locks.push(ThermalLockStatus::from_json(item)?);
            }
        }
        Ok(Self {
            version,
            saved_at_epoch,
            hostname,
            iface: json_opt_str(v.get("iface")),
            gateway_ip: json_opt_str(v.get("gateway_ip")),
            gateway_mac: json_opt_str(v.get("gateway_mac")),
            dns_servers,
            root_used_pct: v.get("root_used_pct").and_then(JsonValue::as_f64),
            home_used_pct: v.get("home_used_pct").and_then(JsonValue::as_f64),
            failed_units,
            thermal_locks,
            smb_mounted: v
                .get("smb_mounted")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            smb_responsive: v.get("smb_responsive").and_then(JsonValue::as_bool),
            cpu_governor: json_opt_str(v.get("cpu_governor")),
            tailscaled_active: v
                .get("tailscaled_active")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            ollama_running: v
                .get("ollama_running")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        })
    }
}

impl ToJson for Baseline {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("version", self.version.to_json()),
            ("saved_at_epoch", self.saved_at_epoch.to_json()),
            ("hostname", self.hostname.to_json()),
            ("iface", self.iface.to_json()),
            ("gateway_ip", self.gateway_ip.to_json()),
            ("gateway_mac", self.gateway_mac.to_json()),
            ("dns_servers", self.dns_servers.to_json()),
            ("root_used_pct", self.root_used_pct.to_json()),
            ("home_used_pct", self.home_used_pct.to_json()),
            ("failed_units", self.failed_units.to_json()),
            ("thermal_locks", self.thermal_locks.to_json()),
            ("smb_mounted", self.smb_mounted.to_json()),
            ("smb_responsive", self.smb_responsive.to_json()),
            ("cpu_governor", self.cpu_governor.to_json()),
            ("tailscaled_active", self.tailscaled_active.to_json()),
            ("ollama_running", self.ollama_running.to_json()),
        ])
    }
}

/// Structured difference detected between `Baseline` and live `Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftItem {
    pub domain: Domain,
    pub field: String,
    pub severity: Severity,
    pub baseline_value: String,
    pub current_value: String,
    pub detail: String,
}

impl ToJson for DriftItem {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("domain", self.domain.to_json()),
            ("field", self.field.to_json()),
            ("severity", self.severity.to_json()),
            ("baseline_value", self.baseline_value.to_json()),
            ("current_value", self.current_value.to_json()),
            ("detail", self.detail.to_json()),
        ])
    }
}

/// One JSONL record persisted in `history.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub timestamp_epoch: u64,
    pub action: String,
    pub situation: Option<String>,
    pub finding_id: Option<String>,
    pub strategy_id: Option<String>,
    pub outcome: String,
    pub reverted: bool,
    pub note: String,
}

impl HistoryEntry {
    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        if !matches!(v, JsonValue::Object(_)) {
            return Err("history entry must be a JSON object".to_string());
        }
        let timestamp_epoch = v
            .get("timestamp_epoch")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "history entry missing 'timestamp_epoch'".to_string())?;
        let action = v
            .get("action")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "history entry missing 'action'".to_string())?
            .to_string();
        let outcome = v
            .get("outcome")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown")
            .to_string();
        Ok(Self {
            timestamp_epoch,
            action,
            situation: json_opt_str(v.get("situation")),
            finding_id: json_opt_str(v.get("finding_id")),
            strategy_id: json_opt_str(v.get("strategy_id")),
            outcome,
            reverted: v
                .get("reverted")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            note: v
                .get("note")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }
}

impl ToJson for HistoryEntry {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("timestamp_epoch", self.timestamp_epoch.to_json()),
            ("action", self.action.to_json()),
            ("situation", self.situation.to_json()),
            ("finding_id", self.finding_id.to_json()),
            ("strategy_id", self.strategy_id.to_json()),
            ("outcome", self.outcome.to_json()),
            ("reverted", self.reverted.to_json()),
            ("note", self.note.to_json()),
        ])
    }
}

fn json_opt_str(v: Option<&JsonValue>) -> Option<String> {
    v.and_then(JsonValue::as_str).map(ToString::to_string)
}

fn json_str_vec(v: Option<&JsonValue>) -> Vec<String> {
    v.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip_primitives_and_escapes() {
        let val = JsonValue::obj(vec![
            ("null", JsonValue::Null),
            ("ok", JsonValue::Bool(true)),
            ("neg", JsonValue::Int(-42)),
            ("ratio", JsonValue::Float(12.75)),
            ("text", JsonValue::str("line1\n\"quoted\"\\tab\t\u{0007}✓")),
            (
                "arr",
                JsonValue::Array(vec![JsonValue::Int(1), JsonValue::str("two")]),
            ),
        ]);
        let compact = val.to_json_string();
        let parsed = parse_json(&compact).expect("compact JSON must parse");
        assert_eq!(parsed, val);

        let pretty = val.to_json_pretty();
        let parsed_pretty = parse_json(&pretty).expect("pretty JSON must parse");
        assert_eq!(parsed_pretty, val);
    }

    #[test]
    fn json_unicode_surrogate_pair_and_scientific_notation() {
        let src = r#"{"emoji":"\uD83D\uDE80","sci":1.5e3,"neg_exp":-2.5E-2,"zero":0}"#;
        let parsed = parse_json(src).expect("valid JSON");
        assert_eq!(parsed.get("emoji").and_then(JsonValue::as_str), Some("🚀"));
        assert_eq!(parsed.get("sci").and_then(JsonValue::as_f64), Some(1500.0));
        assert_eq!(
            parsed.get("neg_exp").and_then(JsonValue::as_f64),
            Some(-0.025)
        );
        assert_eq!(parsed.get("zero").and_then(JsonValue::as_i64), Some(0));
    }

    #[test]
    fn json_rejects_malformed_and_excessive_nesting() {
        assert!(parse_json("").is_err());
        assert!(parse_json("{\"a\":1} trailing").is_err());
        assert!(parse_json("{\"a\":}").is_err());
        assert!(parse_json("\"unterminated").is_err());
        assert!(parse_json("{\"bad\":\"\\uD800\"}").is_err());
        assert!(parse_json("\"\\ua\u{1F600}\"").is_err());
        assert!(parse_json("\"\\u\u{1F600}\"").is_err());

        let deep = "[".repeat(80) + &"]".repeat(80);
        assert!(parse_json(&deep).is_err());
    }

    #[test]
    fn non_finite_float_serializes_as_valid_null() {
        let v = f64::NAN.to_json();
        assert_eq!(v, JsonValue::Null);
        let j = JsonValue::Float(f64::INFINITY).to_json_string();
        assert_eq!(j, "null");
        assert_eq!(parse_json(&j).unwrap(), JsonValue::Null);
    }

    #[test]
    fn baseline_and_history_roundtrip() {
        let mut snap = Snapshot {
            timestamp_epoch: 1_700_000_000,
            probe_ms: 320,
            ..Default::default()
        };
        snap.net.iface = Some("wlp2s0".into());
        snap.net.default_gateway = Some("192.168.68.1".into());
        snap.net.gateway_mac = Some("aa:bb:cc:dd:ee:ff".into());
        snap.net.dns_servers = vec!["1.1.1.1".into(), "9.9.9.9".into()];
        snap.storage.root_used_pct = Some(42.5);
        snap.storage.smb_mounted = true;
        snap.storage.smb_responsive = Some(true);
        snap.hardware.thermal_locks.push(ThermalLockStatus {
            unit: "dell-fan-override".into(),
            state: "active".into(),
            expected_active: true,
            locked: true,
        });

        let baseline = Baseline::from_snapshot(&snap, "IRONCLAD-01");
        let parsed_val = parse_json(&baseline.to_json_pretty()).unwrap();
        let roundtripped = Baseline::from_json(&parsed_val).unwrap();
        assert_eq!(roundtripped, baseline);

        let entry = HistoryEntry {
            timestamp_epoch: 1_700_000_123,
            action: "fix".into(),
            situation: Some("home".into()),
            finding_id: Some("dns_stuck".into()),
            strategy_id: Some("flush_caches".into()),
            outcome: "fixed".into(),
            reverted: false,
            note: "cleared in 1 attempt".into(),
        };
        let line = entry.to_json_string();
        assert!(!line.contains('\n'));
        let parsed_entry = HistoryEntry::from_json(&parse_json(&line).unwrap()).unwrap();
        assert_eq!(parsed_entry, entry);
    }

    #[test]
    fn net_facts_internet_ok_is_multi_signal() {
        let mut net = NetFacts::default();
        assert!(!net.internet_ok());
        net.wan_icmp_ok = Some(false);
        net.wan_https_ok = Some(true);
        assert!(net.internet_ok(), "filtered ICMP with working HTTPS is still online");
    }

    #[test]
    fn severity_ordering_increases_toward_critical() {
        assert!(Severity::Critical > Severity::Error);
        assert!(Severity::Error > Severity::Warning);
        assert!(Severity::Warning > Severity::Info);
        assert!(Severity::Info > Severity::Ok);
        assert!(Severity::Warning.is_problem());
        assert!(!Severity::Info.is_problem());
    }
}
