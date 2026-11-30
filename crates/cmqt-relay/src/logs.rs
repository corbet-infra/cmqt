//! OTLP logs to newline-delimited JSON for VictoriaLogs' `/insert/jsonline`, collected into
//! batches of at most `LOG_BATCH_RAW_MAX` raw bytes, each compressed as one zstd frame. A frame is
//! larger than a datagram, so it travels as fragments (`wire::VERSION_LOG_FRAGMENT`).
//!
//! One record is one line: `_time`, `_msg`, `severity`, the resource and record attributes as flat
//! string fields, `scope`, `trace_id`, `span_id` (see `docs/relay-datagram.md`).

use crate::metrics::Counters;
use crate::otlp_logs::{AnyValue, KeyValue, LogRecord, LogsRequest};
use std::collections::HashSet;
use std::fmt::Write;

/// Largest JSON line of one record, the terminating newline included.
pub const LOG_RECORD_MAX: usize = 16 * 1024;
/// Largest batch before compression; a line never splits across batches.
pub const LOG_BATCH_RAW_MAX: usize = 64 * 1024;
const LEVEL: i32 = 3;
const TRUNCATED: &str = "truncated";

const SEVERITY: [&str; 24] = [
    "TRACE", "TRACE2", "TRACE3", "TRACE4", "DEBUG", "DEBUG2", "DEBUG3", "DEBUG4", "INFO", "INFO2",
    "INFO3", "INFO4", "WARN", "WARN2", "WARN3", "WARN4", "ERROR", "ERROR2", "ERROR3", "ERROR4",
    "FATAL", "FATAL2", "FATAL3", "FATAL4",
];

/// The standard OTLP short name of a severity number (1 to 24).
pub fn severity_name(n: i32) -> Option<&'static str> {
    (1..=24).contains(&n).then(|| SEVERITY[(n - 1) as usize])
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Tally {
    /// Records converted to a line (the truncated ones included).
    pub records: u64,
    /// Records whose `_msg` was cut so the line fits `LOG_RECORD_MAX`.
    pub truncated: u64,
    /// Records dropped: the line exceeds `LOG_RECORD_MAX` even with an empty `_msg`.
    pub oversize: u64,
    pub batches: u64,
}

/// Append `s` as the inside of a JSON string, adding at most `limit` bytes and never cutting a
/// character or an escape. `false`: `s` did not fit and was cut.
fn esc(out: &mut String, s: &str, limit: usize) -> bool {
    let b = s.as_bytes();
    let (mut i, mut left) = (0, limit);
    while i < b.len() {
        let j = b[i..]
            .iter()
            .position(|&c| c == b'"' || c == b'\\' || c < 0x20)
            .map_or(b.len(), |p| i + p);
        if j > i {
            if j - i > left {
                let mut cut = i + left;
                while !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.push_str(&s[i..cut]);
                return false;
            }
            out.push_str(&s[i..j]);
            left -= j - i;
            i = j;
            continue;
        }
        let short = match b[i] {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            _ => "",
        };
        let n = if short.is_empty() { 6 } else { 2 };
        if n > left {
            return false;
        }
        if short.is_empty() {
            let _ = write!(out, "\\u{:04x}", b[i]);
        } else {
            out.push_str(short);
        }
        left -= n;
        i += 1;
    }
    true
}

fn hex(out: &mut String, b: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for x in b {
        out.push(DIGITS[(x >> 4) as usize] as char);
        out.push(DIGITS[(x & 15) as usize] as char);
    }
}

/// A value as compact JSON: what an array or a key-value list is rendered as.
fn json(v: &AnyValue, out: &mut String) {
    if let Some(s) = &v.string_value {
        out.push('"');
        esc(out, s, usize::MAX);
        out.push('"');
    } else if let Some(b) = v.bool_value {
        out.push_str(if b { "true" } else { "false" });
    } else if let Some(i) = v.int_value {
        let _ = write!(out, "{i}");
    } else if let Some(d) = v.double_value {
        if d.is_finite() {
            let _ = write!(out, "{d}");
        } else {
            out.push_str("null");
        }
    } else if let Some(a) = &v.array_value {
        out.push('[');
        for (i, x) in a.values.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            json(x, out);
        }
        out.push(']');
    } else if let Some(l) = &v.kvlist_value {
        out.push('{');
        for (i, kv) in l.values.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            esc(out, &kv.key, usize::MAX);
            out.push_str("\":");
            match &kv.value {
                Some(x) => json(x, out),
                None => out.push_str("null"),
            }
        }
        out.push('}');
    } else if let Some(b) = &v.bytes_value {
        out.push('"');
        hex(out, b);
        out.push('"');
    } else {
        out.push_str("null");
    }
}

/// A value as the flat text of a field: a string as it is (borrowed), a scalar printed, bytes as
/// hex, an array or key-value list as compact JSON text; no value is the empty string.
fn text<'a>(v: Option<&'a AnyValue>, scratch: &'a mut String) -> &'a str {
    let Some(v) = v else { return "" };
    if let Some(s) = &v.string_value {
        return s;
    }
    scratch.clear();
    if let Some(b) = v.bool_value {
        let _ = write!(scratch, "{b}");
    } else if let Some(i) = v.int_value {
        let _ = write!(scratch, "{i}");
    } else if let Some(d) = v.double_value {
        let _ = write!(scratch, "{d}");
    } else if v.array_value.is_some() || v.kvlist_value.is_some() {
        json(v, scratch);
    } else if let Some(b) = &v.bytes_value {
        hex(scratch, b);
    }
    scratch
}

/// Field names VictoriaLogs gives a meaning of its own (the empty name is its `_msg`).
fn reserved(key: &str) -> bool {
    matches!(key, "" | "_time" | "_msg" | "_stream")
}

/// `,"key":"value"`.
fn field(out: &mut String, key: &str, val: &str) {
    out.push_str(",\"");
    esc(out, key, usize::MAX);
    out.push_str("\":\"");
    esc(out, val, usize::MAX);
    out.push('"');
}

/// `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` (days to civil date after Howard Hinnant).
fn rfc3339(ns: u64, out: &mut String) {
    let (secs, nanos) = (ns / 1_000_000_000, ns % 1_000_000_000);
    let (days, sod) = (secs / 86_400, secs % 86_400);
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let _ = write!(
        out,
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    );
}

#[derive(Debug, PartialEq, Eq)]
enum Rendered {
    Line,
    Truncated,
    Oversize,
}

/// Renders records into `line`; the buffers and sets are reused from record to record.
struct Renderer<'a> {
    received_ns: u64,
    line: String,
    /// Everything after `_msg`, up to and including `}` and the newline.
    rest: String,
    body: String,
    scratch: String,
    /// A renamed key while it is being made unique.
    renamed: String,
    /// The current resource's attributes as text, one entry per key (the last one counts).
    resource: Vec<(&'a str, String)>,
    resource_keys: HashSet<&'a str>,
    /// The current record's attribute keys, and which attribute is the last of its key.
    record_keys: HashSet<&'a str>,
    last_of_key: Vec<bool>,
}

impl<'a> Renderer<'a> {
    fn new(received_ns: u64) -> Self {
        Renderer {
            received_ns,
            line: String::new(),
            rest: String::new(),
            body: String::new(),
            scratch: String::new(),
            renamed: String::new(),
            resource: Vec::new(),
            resource_keys: HashSet::new(),
            record_keys: HashSet::new(),
            last_of_key: Vec::new(),
        }
    }

    fn set_resource(&mut self, attrs: &'a [KeyValue]) {
        self.resource.clear();
        self.resource_keys.clear();
        // Backwards, so the last of two equal keys is the one seen first; then back in order.
        for kv in attrs.iter().rev() {
            if self.resource_keys.insert(&kv.key) {
                let v = text(kv.value.as_ref(), &mut self.scratch).to_string();
                self.resource.push((&kv.key, v));
            }
        }
        self.resource.reverse();
    }

    /// The fields after `_msg`. A record attribute wins over a resource attribute of the same key,
    /// and the last of two equal keys counts. A key VictoriaLogs reserves, and one named like a
    /// field this line itself carries (`severity`, `scope`, `trace_id`, `span_id`, `truncated`),
    /// gets the prefix `attr_`, repeated until no other attribute of the line has that name: a
    /// line never has one key twice.
    fn rest(&mut self, r: &'a LogRecord, scope: &str, truncating: bool) {
        let Self {
            rest: out,
            scratch,
            renamed,
            resource,
            resource_keys,
            record_keys,
            last_of_key,
            ..
        } = self;
        out.clear();
        record_keys.clear();
        last_of_key.clear();
        last_of_key.resize(r.attributes.len(), false);
        for (i, kv) in r.attributes.iter().enumerate().rev() {
            last_of_key[i] = record_keys.insert(&kv.key);
        }
        let severity = if r.severity_text.is_empty() {
            severity_name(r.severity_number)
        } else {
            Some(r.severity_text.as_str())
        };
        let own = [
            (severity.is_some(), "severity"),
            (!scope.is_empty(), "scope"),
            (!r.trace_id.is_empty(), "trace_id"),
            (!r.span_id.is_empty(), "span_id"),
            (truncating, TRUNCATED),
        ];
        // The name a key is written under. A renamed key cannot meet another renamed one (they
        // differ after the prefixes) nor a field of the line; only an attribute's own name.
        let name = |k: &'a str, renamed: &mut String| -> bool {
            if !reserved(k) && !own.iter().any(|(on, name)| *on && *name == k) {
                return false;
            }
            renamed.clear();
            renamed.push_str("attr_");
            renamed.push_str(k);
            while record_keys.contains(renamed.as_str()) || resource_keys.contains(renamed.as_str())
            {
                renamed.insert_str(0, "attr_");
            }
            true
        };
        if let Some(s) = severity {
            field(out, "severity", s);
        }
        for (k, v) in resource.iter() {
            if !record_keys.contains(k) {
                let key = if name(k, renamed) {
                    renamed.as_str()
                } else {
                    k
                };
                field(out, key, v);
            }
        }
        for (kv, last) in r.attributes.iter().zip(last_of_key.iter()) {
            if *last {
                let key = if name(&kv.key, renamed) {
                    renamed.as_str()
                } else {
                    kv.key.as_str()
                };
                field(out, key, text(kv.value.as_ref(), scratch));
            }
        }
        if !scope.is_empty() {
            field(out, "scope", scope);
        }
        for (name, id) in [("trace_id", &r.trace_id), ("span_id", &r.span_id)] {
            if !id.is_empty() {
                let _ = write!(out, ",\"{name}\":\"");
                hex(out, id);
                out.push('"');
            }
        }
        if truncating {
            field(out, TRUNCATED, "1");
        }
        out.push_str("}\n");
    }

    /// One record into `self.line` (newline included).
    fn render(&mut self, r: &'a LogRecord, scope: &str) -> Rendered {
        let ns = match (r.time_unix_nano, r.observed_time_unix_nano) {
            (0, 0) => self.received_ns,
            (0, o) => o,
            (t, _) => t,
        };
        self.rest(r, scope, false);
        self.line.clear();
        self.line.push_str("{\"_time\":\"");
        rfc3339(ns, &mut self.line);
        self.line.push_str("\",\"_msg\":\"");
        let head = self.line.len();
        let mut body = std::mem::take(&mut self.body);
        let msg = text(r.body.as_ref(), &mut body);
        // The closing quote of `_msg` is the 1.
        let fixed = head + 1 + self.rest.len();
        let mut out = Rendered::Line;
        if fixed > LOG_RECORD_MAX || !esc(&mut self.line, msg, LOG_RECORD_MAX - fixed) {
            self.rest(r, scope, true);
            let fixed = head + 1 + self.rest.len();
            if fixed > LOG_RECORD_MAX {
                out = Rendered::Oversize;
            } else {
                self.line.truncate(head);
                esc(&mut self.line, msg, LOG_RECORD_MAX - fixed);
                out = Rendered::Truncated;
            }
        }
        self.line.push('"');
        self.line.push_str(&self.rest);
        self.body = body;
        out
    }
}

/// Convert a request and hand every full raw batch (whole lines, at most `LOG_BATCH_RAW_MAX`
/// bytes) to `sink`. `received_ns` stands in for a record without any time.
fn batches(req: &LogsRequest, received_ns: u64, sink: &mut dyn FnMut(&[u8])) -> Tally {
    let mut t = Tally::default();
    let mut r = Renderer::new(received_ns);
    let mut raw: Vec<u8> = Vec::new();
    for rl in &req.resource_logs {
        r.set_resource(rl.resource.as_ref().map_or(&[][..], |x| &x.attributes));
        for sl in &rl.scope_logs {
            let scope = sl.scope.as_ref().map_or("", |s| s.name.as_str());
            for rec in &sl.log_records {
                let o = r.render(rec, scope);
                if o == Rendered::Oversize {
                    t.oversize += 1;
                    continue;
                }
                t.records += 1;
                t.truncated += u64::from(o == Rendered::Truncated);
                if !raw.is_empty() && raw.len() + r.line.len() > LOG_BATCH_RAW_MAX {
                    sink(&raw);
                    t.batches += 1;
                    raw.clear();
                }
                raw.extend_from_slice(r.line.as_bytes());
            }
        }
    }
    if !raw.is_empty() {
        sink(&raw);
        t.batches += 1;
    }
    t
}

/// A request as compressed batches: one zstd frame (level 3, no dictionary) per batch.
pub fn convert(req: &LogsRequest, received_ns: u64) -> (Vec<Vec<u8>>, Tally) {
    let mut frames = Vec::new();
    let mut failed = 0;
    let mut t = batches(
        req,
        received_ns,
        &mut |raw| match zstd::bulk::compress(raw, LEVEL) {
            Ok(f) => frames.push(f),
            Err(_) => failed += 1,
        },
    );
    t.batches -= failed;
    (frames, t)
}

/// One request body to compressed batches, counted.
pub fn prepare(body: &[u8], received_ns: u64, c: &Counters) -> Result<Vec<Vec<u8>>, String> {
    let req = crate::otlp_logs::decode(body)?;
    let (frames, t) = convert(&req, received_ns);
    c.add("cmqt_flush_log_records_total", t.records);
    c.add("cmqt_flush_log_truncated_records_total", t.truncated);
    c.add("cmqt_flush_log_oversize_records_total", t.oversize);
    c.add("cmqt_flush_log_batches_total", t.batches);
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otlp_logs::{ResourceLogs, Scope, ScopeLogs, decode};
    use serde_json::Value;

    fn s(v: &str) -> Option<AnyValue> {
        Some(AnyValue {
            string_value: Some(v.into()),
            ..Default::default()
        })
    }
    fn kv(k: &str, v: Option<AnyValue>) -> KeyValue {
        KeyValue {
            key: k.into(),
            value: v,
        }
    }
    fn request(resource: Vec<KeyValue>, scope: &str, records: Vec<LogRecord>) -> LogsRequest {
        LogsRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(crate::otlp_logs::Resource {
                    attributes: resource,
                }),
                scope_logs: vec![ScopeLogs {
                    scope: Some(Scope { name: scope.into() }),
                    log_records: records,
                }],
            }],
        }
    }
    /// The raw batches of a request and its tally.
    fn raw(req: &LogsRequest, received_ns: u64) -> (Vec<Vec<u8>>, Tally) {
        let mut out = Vec::new();
        let t = batches(req, received_ns, &mut |b| out.push(b.to_vec()));
        (out, t)
    }
    /// The lines of a request, each parsed as JSON.
    fn lines(req: &LogsRequest, received_ns: u64) -> Vec<Value> {
        raw(req, received_ns)
            .0
            .concat()
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect()
    }

    // Protobuf by hand, with the field numbers of opentelemetry-proto, so the test does not lean
    // on the tags declared in `otlp_logs`.
    fn varint(mut n: u64, o: &mut Vec<u8>) {
        while n >= 0x80 {
            o.push(n as u8 | 0x80);
            n >>= 7;
        }
        o.push(n as u8);
    }
    fn len(field: u32, body: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        varint(u64::from(field << 3 | 2), &mut o);
        varint(body.len() as u64, &mut o);
        o.extend_from_slice(body);
        o
    }
    fn fixed64(field: u32, v: u64) -> Vec<u8> {
        let mut o = Vec::new();
        varint(u64::from(field << 3 | 1), &mut o);
        o.extend_from_slice(&v.to_le_bytes());
        o
    }
    fn int(field: u32, v: u64) -> Vec<u8> {
        let mut o = Vec::new();
        varint(u64::from(field << 3), &mut o);
        varint(v, &mut o);
        o
    }
    fn pkv(key: &str, any: &[u8]) -> Vec<u8> {
        [len(1, key.as_bytes()), len(2, any)].concat()
    }

    #[test]
    fn decodes_protobuf_with_nested_values() {
        // body: {"event":"login","codes":[1,true,2.5],"raw":<bytes 00 ff>}
        let array = [
            len(1, &int(3, 1)),
            len(1, &int(2, 1)),
            len(
                1,
                &[vec![4 << 3 | 1], 2.5f64.to_le_bytes().to_vec()].concat(),
            ),
        ]
        .concat();
        let kvlist = [
            len(1, &pkv("event", &len(1, b"login"))),
            len(1, &pkv("codes", &len(5, &array))),
            len(1, &pkv("raw", &len(7, &[0x00, 0xff]))),
        ]
        .concat();
        let record = [
            fixed64(1, 1_700_000_000_123_456_789),
            int(2, 17),
            len(3, b"err"),
            len(5, &len(6, &kvlist)),
            len(6, &pkv("unit", &len(1, b"sshd.service"))),
            len(6, &pkv("pid", &int(3, 4242))),
            int(7, 3), // dropped_attributes_count: not modelled, skipped
            len(9, &[0xab; 16]),
            len(10, &[0xcd; 8]),
            fixed64(11, 5),
        ]
        .concat();
        let scope_logs = [len(1, &len(1, b"journald")), len(2, &record)].concat();
        let resource = len(1, &pkv("host.name", &len(1, b"srv")));
        let body = len(1, &[len(1, &resource), len(2, &scope_logs)].concat());

        let req = decode(&body).unwrap();
        let r = &req.resource_logs[0].scope_logs[0].log_records[0];
        assert_eq!(r.time_unix_nano, 1_700_000_000_123_456_789);
        assert_eq!(r.observed_time_unix_nano, 5);
        assert_eq!((r.severity_number, r.severity_text.as_str()), (17, "err"));
        assert_eq!((r.trace_id.len(), r.span_id.len()), (16, 8));
        assert_eq!(
            lines(&req, 0),
            vec![serde_json::json!({
                "_time": "2023-11-14T22:13:20.123456789Z",
                "_msg": r#"{"event":"login","codes":[1,true,2.5],"raw":"00ff"}"#,
                "severity": "err",
                "host.name": "srv",
                "unit": "sshd.service",
                "pid": "4242",
                "scope": "journald",
                "trace_id": "ab".repeat(16),
                "span_id": "cd".repeat(8),
            })]
        );
    }

    #[test]
    fn decodes_json_with_nested_values() {
        let body = br#" {"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"srv"}}]},
          "scopeLogs":[{"scope":{"name":"app","version":"1"},"logRecords":[
            {"timeUnixNano":"1700000000000000001","observedTimeUnixNano":1700000000000000002,
             "severityNumber":9,"body":{"arrayValue":{"values":[
                 {"stringValue":"a\"b"},{"intValue":"-7"},{"doubleValue":0.5},{"boolValue":false},
                 {"kvlistValue":{"values":[{"key":"k","value":{"bytesValue":"AP8="}},{"key":"none"}]}}]}},
             "attributes":[{"key":"n","value":{"intValue":3}},{"key":"list","value":{"arrayValue":{"values":[{"intValue":"1"},{"intValue":"2"}]}}}],
             "traceId":"5B8EFFF798038103D269B633813FC60C","spanId":"eee19b7ec3c1b174","flags":1},
            {"severityNumber":"SEVERITY_NUMBER_WARN2","body":{"stringValue":"plain"}}
          ]}]}]}"#;
        let req = decode(body).unwrap();
        let l = lines(&req, 1_700_000_000_000_000_003);
        assert_eq!(
            l[0],
            serde_json::json!({
                "_time": "2023-11-14T22:13:20.000000001Z",
                "_msg": r#"["a\"b",-7,0.5,false,{"k":"00ff","none":null}]"#,
                "severity": "INFO",
                "host.name": "srv",
                "n": "3",
                "list": "[1,2]",
                "scope": "app",
                "trace_id": "5b8efff798038103d269b633813fc60c",
                "span_id": "eee19b7ec3c1b174",
            })
        );
        assert_eq!(
            l[1],
            serde_json::json!({
                "_time": "2023-11-14T22:13:20.000000003Z",
                "_msg": "plain",
                "severity": "WARN2",
                "host.name": "srv",
                "scope": "app",
            })
        );
        assert!(
            decode(br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"traceId":"xyz"}]}]}]}"#)
                .is_err()
        );
        assert!(decode(b"\x0a\x05abc").is_err());
    }

    #[test]
    fn time_falls_back_to_observed_then_to_the_receive_time() {
        let rec = |t, o| LogRecord {
            time_unix_nano: t,
            observed_time_unix_nano: o,
            ..Default::default()
        };
        let l = lines(
            &request(
                vec![],
                "",
                vec![
                    rec(1_000_000_000, 2_000_000_000),
                    rec(0, 2_000_000_000),
                    rec(0, 0),
                ],
            ),
            // 2024-02-29T23:59:59.999999999Z: a leap day, the last nanosecond of it.
            1_709_251_199_999_999_999,
        );
        let times: Vec<_> = l.iter().map(|v| v["_time"].as_str().unwrap()).collect();
        assert_eq!(
            times,
            [
                "1970-01-01T00:00:01.000000000Z",
                "1970-01-01T00:00:02.000000000Z",
                "2024-02-29T23:59:59.999999999Z"
            ]
        );
        // An empty body is an empty message, and the record is kept; no severity, scope or ids.
        assert_eq!(l[2], serde_json::json!({"_time": times[2], "_msg": ""}));
    }

    #[test]
    fn key_clash_reserved_names_and_severity() {
        let rec = LogRecord {
            time_unix_nano: 1,
            severity_number: 13,
            body: s("hello\n\t\u{1}\\"),
            attributes: vec![
                kv("unit", s("from-record")),
                kv("_msg", s("m")),
                kv("_time", s("t")),
                kv("_stream", s("st")),
                kv("", s("empty key")),
                kv("twice", s("first")),
                kv("twice", s("last")),
                kv(
                    "flag",
                    Some(AnyValue {
                        bool_value: Some(true),
                        ..Default::default()
                    }),
                ),
                kv(
                    "ratio",
                    Some(AnyValue {
                        double_value: Some(1.5),
                        ..Default::default()
                    }),
                ),
                kv("nothing", None),
                kv("severity", s("an attribute")),
                kv("scope", s("another")),
                kv("trace_id", s("kept: the record has no trace id")),
                kv("truncated", s("kept: nothing was cut")),
            ],
            ..Default::default()
        };
        let res = vec![
            kv("unit", s("from-resource")),
            kv("host.name", s("a")),
            kv("host.name", s("b")),
        ];
        let line = raw(&request(res, "sc", vec![rec.clone()]), 0).0.concat();
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "_time": "1970-01-01T00:00:00.000000001Z",
                "_msg": "hello\n\t\u{1}\\",
                "severity": "WARN",
                "host.name": "b",
                "unit": "from-record",
                "attr__msg": "m",
                "attr__time": "t",
                "attr__stream": "st",
                "attr_": "empty key",
                "twice": "last",
                "flag": "true",
                "ratio": "1.5",
                "nothing": "",
                "attr_severity": "an attribute",
                "attr_scope": "another",
                "trace_id": "kept: the record has no trace id",
                "truncated": "kept: nothing was cut",
                "scope": "sc",
            })
        );
        // No key twice (a JSON parser would hide it): count the keys in the text.
        let text = String::from_utf8(line).unwrap();
        assert_eq!(text.matches("\":\"").count(), v.as_object().unwrap().len());
        assert!(text.starts_with(r#"{"_time":"1970-01-01T00:00:00.000000001Z","_msg":"hello\n\t\u0001\\","severity":"WARN","#));
        // severity_text wins over the number; an unknown number gives no field.
        let l = lines(
            &request(
                vec![],
                "",
                vec![
                    LogRecord {
                        severity_number: 9,
                        severity_text: "notice".into(),
                        ..rec.clone()
                    },
                    LogRecord {
                        severity_number: 99,
                        attributes: vec![],
                        ..rec
                    },
                ],
            ),
            0,
        );
        assert_eq!(l[0]["severity"], "notice");
        assert!(l[1].get("severity").is_none());
    }

    #[test]
    fn a_renamed_key_never_meets_an_attribute_of_that_name() {
        let rec = LogRecord {
            time_unix_nano: 1,
            severity_number: 9,
            attributes: vec![
                kv("attr_severity", s("already there")),
                kv("severity", s("renamed twice")),
                kv("", s("empty key")),
                kv("attr_", s("named attr_")),
                kv("attr__msg", s("record has it")),
            ],
            ..Default::default()
        };
        // The resource holds the single-prefix names of two more reserved keys.
        let res = vec![
            kv("_msg", s("from resource")),
            kv("_stream", s("st")),
            kv("attr__stream", s("resource has it")),
            kv("attr_attr__stream", s("and this")),
        ];
        let line = raw(&request(res, "", vec![rec]), 0).0.concat();
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "_time": "1970-01-01T00:00:00.000000001Z",
                "_msg": "",
                "severity": "INFO",
                "attr_attr__msg": "from resource",
                "attr_attr_attr__stream": "st",
                "attr__stream": "resource has it",
                "attr_attr__stream": "and this",
                "attr_severity": "already there",
                "attr_attr_severity": "renamed twice",
                "attr_attr_": "empty key",
                "attr_": "named attr_",
                "attr__msg": "record has it",
            })
        );
        let text = String::from_utf8(line).unwrap();
        assert_eq!(text.matches("\":\"").count(), v.as_object().unwrap().len());
    }

    #[test]
    fn a_long_message_is_cut_at_a_character_boundary() {
        // Three-byte characters, and a tail of characters that need escaping.
        for body in [
            "€".repeat(10_000),
            "x".repeat(16_300) + &"\n\"".repeat(200),
            "a".repeat(40_000),
        ] {
            let rec = LogRecord {
                time_unix_nano: 1,
                body: s(&body),
                attributes: vec![kv("unit", s("u")), kv("truncated", s("mine"))],
                ..Default::default()
            };
            let (b, t) = raw(&request(vec![], "", vec![rec]), 0);
            assert_eq!((t.records, t.truncated, t.oversize), (1, 1, 0));
            let line = &b[0];
            assert!(line.len() <= LOG_RECORD_MAX, "{}", line.len());
            // As long as it may be: less than one character (or escape) short of the limit.
            assert!(line.len() > LOG_RECORD_MAX - 6, "{}", line.len());
            let v: Value = serde_json::from_slice(line).unwrap();
            let msg = v["_msg"].as_str().unwrap();
            assert!(body.starts_with(msg) && msg.len() > 5_000);
            assert_eq!(v["truncated"], "1");
            assert_eq!(v["attr_truncated"], "mine");
            assert_eq!(v["unit"], "u");
        }
        // A line of exactly the limit is not cut; one byte more is.
        let fits = |n: usize| {
            let rec = LogRecord {
                time_unix_nano: 1,
                body: s(&"a".repeat(n)),
                ..Default::default()
            };
            let (b, t) = raw(&request(vec![], "", vec![rec]), 0);
            (b[0].len(), t.truncated)
        };
        let overhead = fits(0).0;
        assert_eq!(fits(LOG_RECORD_MAX - overhead), (LOG_RECORD_MAX, 0));
        assert_eq!(fits(LOG_RECORD_MAX - overhead + 1).1, 1);
    }

    #[test]
    fn a_record_too_large_without_its_message_is_dropped_and_counted() {
        let rec = LogRecord {
            body: s("small"),
            attributes: vec![kv("blob", s(&"b".repeat(LOG_RECORD_MAX)))],
            ..Default::default()
        };
        let ok = LogRecord {
            body: s("fine"),
            ..Default::default()
        };
        let (b, t) = raw(&request(vec![], "", vec![rec, ok]), 1);
        assert_eq!(
            (t.records, t.truncated, t.oversize, t.batches),
            (1, 0, 1, 1)
        );
        assert_eq!(lines_of(&b), 1);
    }

    fn lines_of(batches: &[Vec<u8>]) -> usize {
        batches
            .iter()
            .map(|b| b.iter().filter(|c| **c == b'\n').count())
            .sum()
    }

    #[test]
    fn batches_split_at_64_kib_and_never_inside_a_line() {
        // Lines of exactly `len` bytes each (newline included).
        let records = |n: usize, len: usize| {
            let rec = |m: usize| LogRecord {
                time_unix_nano: 1,
                body: s(&"a".repeat(m)),
                ..Default::default()
            };
            let overhead = raw(&request(vec![], "", vec![rec(0)]), 0).0[0].len();
            request(vec![], "", (0..n).map(|_| rec(len - overhead)).collect())
        };
        // 64 lines of 1024 bytes are exactly 64 KiB: one batch.
        let (b, t) = raw(&records(64, 1024), 0);
        assert_eq!((b.len(), b[0].len(), t.batches), (1, LOG_BATCH_RAW_MAX, 1));
        // One line more opens a second batch.
        let (b, t) = raw(&records(65, 1024), 0);
        assert_eq!(
            b.iter().map(Vec::len).collect::<Vec<_>>(),
            [LOG_BATCH_RAW_MAX, 1024]
        );
        assert_eq!(t.batches, 2);
        // One byte more per line: the 64th does not fit, the batch closes at 63 whole lines.
        let (b, t) = raw(&records(200, 1025), 0);
        assert_eq!(
            b.iter().map(Vec::len).collect::<Vec<_>>(),
            [63 * 1025, 63 * 1025, 63 * 1025, 11 * 1025]
        );
        assert_eq!((t.records, t.batches), (200, 4));
        assert!(
            b.iter()
                .all(|x| x.ends_with(b"\n") && x.len() <= LOG_BATCH_RAW_MAX)
        );
        // The compressed batches are the same bytes, one frame each.
        let req = records(200, 1025);
        let (frames, t) = convert(&req, 0);
        assert_eq!(t.batches, 4);
        let back: Vec<_> = frames
            .iter()
            .map(|f| zstd::bulk::decompress(f, crate::wire::MAX_DECOMPRESSED).unwrap())
            .collect();
        assert_eq!(back, b);
        assert!(convert(&LogsRequest::default(), 0).0.is_empty());
    }
}
