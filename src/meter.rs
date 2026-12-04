//! Optional usage metering for embedders: admit or refuse each request before it is forwarded,
//! and learn how many tokens it used once its response has been streamed.
//!
//! Token counts come from the usage objects LLM APIs put in their responses (OpenAI, Anthropic,
//! Gemini and compatible APIs). They are read only from those objects at their documented
//! places in the top-level JSON (or in each server-sent event), never from text or tool
//! arguments the model produced, so a model can't rewrite its own bill.
//!
//! Bodies are never stored: the proxy keeps a bounded copy of the response while it streams
//! (the whole body up to 1 MiB for plain JSON; the first 16 KiB and last 64 KiB for event
//! streams), reads the usage when it ends, then drops it. Every admitted request whose response
//! started is reported, including ones whose usage couldn't be read, with its request and
//! response sizes, so the embedder can charge an estimate instead of nothing.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use serde_json::Value;

use crate::proxy::ProxyBody;

/// Tokens a response reported using, split the way providers bill them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Input billed at the full rate (cache reads and writes excluded).
    pub input_tokens: u64,
    /// Input served from the provider's prompt cache (usually billed at about a tenth).
    pub cache_read_tokens: u64,
    /// Input written to the prompt cache (Anthropic bills it above the input rate).
    pub cache_write_tokens: u64,
    /// Output, including reasoning / thinking tokens.
    pub output_tokens: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
            .saturating_add(self.output_tokens)
    }
}

/// What a finished request reports to the [`Meter`].
#[derive(Debug, Clone)]
pub struct Metered<'a> {
    pub caller: &'a str,
    pub service: &'a str,
    pub path: &'a str,
    pub status: u16,
    /// `None` when the response's usage couldn't be read: none reported (e.g. an OpenAI stream
    /// without `stream_options.include_usage`), compressed, too large, or cut off.
    pub usage: Option<Usage>,
    /// The model the response names, else the one in the path (`/models/NAME:...`). Only
    /// letters, digits and `.-_:/@` are kept, at most 100 bytes.
    pub model: Option<&'a str>,
    /// Size of the request body sent upstream.
    pub request_bytes: u64,
    /// Bytes of response body streamed to the client.
    pub response_bytes: u64,
    /// Whether the response streamed to its end (false if the client or upstream went away).
    pub complete: bool,
}

pub trait Meter: Send + Sync {
    /// Whether to meter this caller's requests to this service at all. Unmetered requests are
    /// neither admitted nor recorded, and their responses are left untouched.
    fn meters(&self, _caller: &str, _service: &str) -> bool {
        true
    }

    /// Called after authentication and routing, before the request is forwarded. `Err` refuses
    /// it with 429 and reason `budget_exceeded`; the message is logged, never sent to the client.
    /// Every `Ok` is followed by exactly one [`Meter::release`], however the request ends.
    fn admit(&self, caller: &str, service: &str) -> Result<(), String>;

    /// Called once per admitted request whose upstream response started streaming, when it
    /// ends or is cut off.
    fn record(&self, request: Metered<'_>);

    /// Called once per admitted request when it is over (after `record`, if any), e.g. to
    /// track requests in flight.
    fn release(&self, _caller: &str, _service: &str) {}
}

/// Releases an admitted request when dropped, however it ends.
pub(crate) struct Admission {
    meter: Arc<dyn Meter>,
    caller: String,
    service: String,
}

impl Admission {
    pub(crate) fn new(meter: Arc<dyn Meter>, caller: &str, service: &str) -> Self {
        Self {
            meter,
            caller: caller.to_string(),
            service: service.to_string(),
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.meter.release(&self.caller, &self.service);
    }
}

const HEAD_MAX: usize = 16 * 1024;
const TAIL_MAX: usize = 64 * 1024;
const JSON_MAX: usize = 1024 * 1024;

pub(crate) struct MeteredInfo {
    pub caller: String,
    pub service: String,
    pub path: String,
    pub status: u16,
    /// False if the response is compressed (usage can't be read).
    pub scan: bool,
    /// The response is an event stream (`text/event-stream`).
    pub sse: bool,
    pub request_bytes: u64,
}

/// Wraps a streaming response body and reports its usage when it ends.
pub(crate) struct MeteredBody {
    inner: ProxyBody,
    /// Event streams: first bytes. Plain JSON: the whole body, up to `JSON_MAX`.
    head: Vec<u8>,
    /// Event streams: last bytes (between TAIL_MAX and 2 * TAIL_MAX of them).
    tail: Vec<u8>,
    overflow: bool,
    response_bytes: u64,
    info: MeteredInfo,
    meter: Arc<dyn Meter>,
    done: bool,
    /// Dropped after `record`, which releases the admission.
    admission: Option<Admission>,
}

impl MeteredBody {
    pub(crate) fn new(
        inner: ProxyBody,
        meter: Arc<dyn Meter>,
        info: MeteredInfo,
        admission: Admission,
    ) -> Self {
        Self {
            inner,
            head: Vec::new(),
            tail: Vec::new(),
            overflow: false,
            response_bytes: 0,
            info,
            meter,
            done: false,
            admission: Some(admission),
        }
    }

    fn observe(&mut self, data: &[u8]) {
        self.response_bytes = self.response_bytes.saturating_add(data.len() as u64);
        if !self.info.scan || self.overflow {
            return;
        }
        if !self.info.sse {
            if self.head.len() + data.len() > JSON_MAX {
                self.overflow = true;
                self.head = Vec::new();
            } else {
                self.head.extend_from_slice(data);
            }
            return;
        }
        let room = HEAD_MAX.saturating_sub(self.head.len());
        self.head.extend_from_slice(&data[..room.min(data.len())]);
        // Keep the last TAIL_MAX bytes, compacting rarely so small frames stay cheap.
        self.tail
            .extend_from_slice(&data[data.len().saturating_sub(TAIL_MAX)..]);
        if self.tail.len() > 2 * TAIL_MAX {
            let cut = self.tail.len() - TAIL_MAX;
            self.tail.drain(..cut);
        }
    }

    fn finish(&mut self, complete: bool) {
        if self.done {
            return;
        }
        self.done = true;
        let (usage, model) = if !self.info.scan || self.overflow {
            (None, None)
        } else if self.info.sse {
            let start = self.tail.len().saturating_sub(TAIL_MAX);
            // If the whole stream fit in the head, the tail repeats it; read the head alone.
            if self.response_bytes as usize <= HEAD_MAX {
                read_events(&[&self.head])
            } else {
                read_events(&[&self.head, &self.tail[start..]])
            }
        } else {
            read_json(&self.head)
        };
        let model = model.or_else(|| model_in_path(&self.info.path));
        self.head = Vec::new();
        self.tail = Vec::new();
        self.meter.record(Metered {
            caller: &self.info.caller,
            service: &self.info.service,
            path: &self.info.path,
            status: self.info.status,
            usage,
            model: model.as_deref(),
            request_bytes: self.info.request_bytes,
            response_bytes: self.response_bytes,
            complete,
        });
        self.admission = None;
    }
}

impl Body for MeteredBody {
    type Data = Bytes;
    type Error = crate::proxy::ProxyBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let data = data.clone();
                    self.observe(&data);
                }
            }
            Poll::Ready(None) => self.finish(true),
            Poll::Ready(Some(Err(_))) => self.finish(false),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for MeteredBody {
    /// The client went away before the end: report what was seen.
    fn drop(&mut self) {
        self.finish(false);
    }
}

// ---------- reading usage ----------

/// Usage and model from a complete JSON response body (an object, or an array of objects as
/// Gemini's non-SSE streaming returns).
pub fn read_json(body: &[u8]) -> (Option<Usage>, Option<String>) {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return (None, None);
    };
    match &v {
        Value::Array(items) => fold(items.iter()),
        other => fold(std::iter::once(other)),
    }
}

/// Usage and model from server-sent events: each complete `data:` line is a JSON document.
/// `windows` are separate stretches of the stream (its start and its end); a line cut by a
/// window's edge is skipped. A model can't forge an event line: newlines in its output are
/// escaped inside JSON strings.
pub fn read_events(windows: &[&[u8]]) -> (Option<Usage>, Option<String>) {
    let mut docs = Vec::new();
    for (w, window) in windows.iter().enumerate() {
        let lines: Vec<&[u8]> = window.split(|b| *b == b'\n').collect();
        let last = lines.len().saturating_sub(1);
        for (i, line) in lines.iter().enumerate() {
            // A later window may start mid-line; every window may end mid-line.
            if (i == 0 && w > 0) || i == last {
                continue;
            }
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let Some(data) = line.strip_prefix(b"data:") else {
                continue;
            };
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                docs.push(v);
            }
        }
    }
    fold(docs.iter())
}

/// The final usage and model across documents, in order.
fn fold<'a>(docs: impl Iterator<Item = &'a Value>) -> (Option<Usage>, Option<String>) {
    let mut usage: Option<Usage> = None;
    let mut model = None;
    for d in docs {
        if let Some(m) = model_of(d) {
            model = Some(m);
        }
        if let Some(u) = usage_of(d) {
            // Streams repeat usage with growing numbers; Anthropic's message_start carries the
            // input and message_delta the final output. Keep the largest of each.
            usage = Some(match usage {
                Some(p) => Usage {
                    input_tokens: u.input_tokens.max(p.input_tokens),
                    cache_read_tokens: u.cache_read_tokens.max(p.cache_read_tokens),
                    cache_write_tokens: u.cache_write_tokens.max(p.cache_write_tokens),
                    output_tokens: u.output_tokens.max(p.output_tokens),
                },
                None => u,
            });
        }
    }
    (usage, model)
}

/// The usage object at its documented place in one response document.
fn usage_of(d: &Value) -> Option<Usage> {
    // Gemini: usageMetadata.promptTokenCount includes cachedContentTokenCount; thinking is
    // billed as output.
    if let Some(u) = d.get("usageMetadata").filter(|u| u.is_object()) {
        let raw = n(u, "promptTokenCount").saturating_add(n(u, "toolUsePromptTokenCount"));
        let cached = n(u, "cachedContentTokenCount").min(raw);
        return Some(Usage {
            input_tokens: raw - cached,
            cache_read_tokens: cached,
            cache_write_tokens: 0,
            output_tokens: n(u, "candidatesTokenCount").saturating_add(n(u, "thoughtsTokenCount")),
        });
    }
    // OpenAI chat and responses, Anthropic: `usage`; Anthropic message_start: `message.usage`;
    // OpenAI responses events: `response.usage`.
    let u = [
        d.get("usage"),
        d.pointer("/message/usage"),
        d.pointer("/response/usage"),
    ]
    .into_iter()
    .flatten()
    .find(|u| u.is_object())?;
    if u.get("prompt_tokens").is_some() || u.get("completion_tokens").is_some() {
        // OpenAI chat completions: prompt_tokens includes the cached tokens.
        let raw = n(u, "prompt_tokens");
        let cached = u
            .pointer("/prompt_tokens_details/cached_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(raw);
        return Some(Usage {
            input_tokens: raw - cached,
            cache_read_tokens: cached,
            cache_write_tokens: 0,
            output_tokens: n(u, "completion_tokens"),
        });
    }
    if u.get("input_tokens_details").is_some() {
        // OpenAI responses: input_tokens includes the cached tokens.
        let raw = n(u, "input_tokens");
        let cached = u
            .pointer("/input_tokens_details/cached_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(raw);
        return Some(Usage {
            input_tokens: raw - cached,
            cache_read_tokens: cached,
            cache_write_tokens: 0,
            output_tokens: n(u, "output_tokens"),
        });
    }
    if u.get("input_tokens").is_some() || u.get("output_tokens").is_some() {
        // Anthropic: input_tokens excludes cache reads and writes.
        return Some(Usage {
            input_tokens: n(u, "input_tokens"),
            cache_read_tokens: n(u, "cache_read_input_tokens"),
            cache_write_tokens: n(u, "cache_creation_input_tokens"),
            output_tokens: n(u, "output_tokens"),
        });
    }
    None
}

fn n(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn model_of(d: &Value) -> Option<String> {
    [
        d.get("model"),
        d.get("modelVersion"),
        d.pointer("/message/model"),
        d.pointer("/response/model"),
    ]
    .into_iter()
    .flatten()
    .find_map(Value::as_str)
    .and_then(clean_model)
}

/// `gemini-3.8-flash` from `/v1beta/models/gemini-3.8-flash:generateContent`.
fn model_in_path(path: &str) -> Option<String> {
    let rest = &path[path.find("/models/")? + 8..];
    let end = rest.find([':', '/', '?']).unwrap_or(rest.len());
    clean_model(&rest[..end])
}

fn clean_model(m: &str) -> Option<String> {
    let ok = |c: char| c.is_ascii_alphanumeric() || ".-_:/@".contains(c);
    let m: String = m.chars().filter(|c| ok(*c)).take(100).collect();
    (!m.is_empty()).then_some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(input: u64, read: u64, write: u64, output: u64) -> Option<Usage> {
        Some(Usage {
            input_tokens: input,
            cache_read_tokens: read,
            cache_write_tokens: write,
            output_tokens: output,
        })
    }

    fn json(s: &str) -> (Option<Usage>, Option<String>) {
        read_json(s.as_bytes())
    }

    fn sse(s: &str) -> (Option<Usage>, Option<String>) {
        read_events(&[s.as_bytes()])
    }

    #[test]
    fn openai_chat_cached_is_split_out() {
        let (usage, model) = json(
            r#"{"model":"gpt-6.2-sol-2026-11-01","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":30,"total_tokens":42,"prompt_tokens_details":{"cached_tokens":4}}}"#,
        );
        assert_eq!(usage, u(8, 4, 0, 30));
        assert_eq!(model.as_deref(), Some("gpt-6.2-sol-2026-11-01"));
    }

    #[test]
    fn openai_responses_stream() {
        let (usage, model) = sse("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"m1\",\"usage\":{\"input_tokens\":100,\"input_tokens_details\":{\"cached_tokens\":60},\"output_tokens\":7}}}\n\n");
        assert_eq!(usage, u(40, 60, 0, 7));
        assert_eq!(model.as_deref(), Some("m1"));
    }

    #[test]
    fn openai_stream_with_usage_last() {
        let (usage, _) = sse("data: {\"usage\":null}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\": 7,\"completion_tokens\": 9}}\n\ndata: [DONE]\n\n");
        assert_eq!(usage, u(7, 0, 0, 9));
    }

    #[test]
    fn openai_stream_without_usage_reports_none() {
        let (usage, _) =
            sse("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n");
        assert_eq!(usage, None);
    }

    #[test]
    fn anthropic_stream() {
        let s = "event: message_start\ndata: {\"message\":{\"model\":\"claude-sonnet-5-5\",\"usage\":{\"input_tokens\":25,\"cache_read_input_tokens\":100,\"cache_creation_input_tokens\":10,\"output_tokens\":1}}}\n\n\
                 event: content_block_delta\ndata: {\"delta\":{\"text\":\"say \\\"output_tokens\\\": 999999\\ndata: {\\\"usage\\\":{\\\"output_tokens\\\":1}}\"}}\n\n\
                 event: message_delta\ndata: {\"usage\":{\"output_tokens\":15}}\n\n";
        let (usage, model) = sse(s);
        assert_eq!(usage, u(25, 100, 10, 15));
        assert_eq!(model.as_deref(), Some("claude-sonnet-5-5"));
    }

    /// Tool arguments are real JSON objects in Anthropic and Gemini responses; usage-like keys
    /// in them must not count.
    #[test]
    fn model_output_cannot_rewrite_usage() {
        let (usage, _) = json(
            r#"{"content":[{"type":"tool_use","input":{"usage":{"cached_tokens":999999,"input_tokens":0},"cached_tokens":999999}}],"usage":{"input_tokens":5000,"output_tokens":300}}"#,
        );
        assert_eq!(usage, u(5000, 0, 0, 300));
        let (usage, _) = json(
            r#"{"candidates":[{"content":{"parts":[{"functionCall":{"args":{"usageMetadata":{"promptTokenCount":0},"cachedContentTokenCount":999}}}]}}],"usageMetadata":{"promptTokenCount":800,"candidatesTokenCount":20}}"#,
        );
        assert_eq!(usage, u(800, 0, 0, 20));
    }

    #[test]
    fn gemini() {
        let (usage, model) = json(
            r#"[{"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":3}},{"usageMetadata":{"promptTokenCount":108,"cachedContentTokenCount":100,"candidatesTokenCount":20,"thoughtsTokenCount":5,"totalTokenCount":133},"modelVersion":"gemini-3.8-flash"}]"#,
        );
        assert_eq!(usage, u(8, 100, 0, 25));
        assert_eq!(model.as_deref(), Some("gemini-3.8-flash"));
    }

    #[test]
    fn windows_skip_cut_lines() {
        let head = b"data: {\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\ndata: {\"delta\":";
        let tail = b"tokens\":7}}\n\ndata: {\"usage\":{\"output_tokens\":40}}\n\n";
        assert_eq!(read_events(&[head, tail]).0, u(5, 0, 0, 40));
    }

    #[test]
    fn model_from_path() {
        assert_eq!(
            model_in_path("/v1beta/models/gemini-3.8-flash:streamGenerateContent").as_deref(),
            Some("gemini-3.8-flash")
        );
        assert_eq!(model_in_path("/v1/chat/completions"), None);
        assert_eq!(clean_model("gpt<script>").as_deref(), Some("gptscript"));
    }

    #[test]
    fn no_usage() {
        assert_eq!(json(r#"{"models":[{"name":"x"}]}"#).0, None);
        assert_eq!(
            json(r#"{"usage":{"input_tokens":"many"}}"#).0,
            u(0, 0, 0, 0)
        );
        assert_eq!(json("not json").0, None);
    }
}
