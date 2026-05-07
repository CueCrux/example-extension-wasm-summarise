//! Phase B WASM extension example: extractive summariser.
//!
//! Tool: `ext.summarise.prefix(prefix: string, top_sentences?: u32)`
//!
//! Reads every fact under the given entity prefix via the host's
//! `crux::query_facts` ABI, computes a frequency-based extractive
//! summary across all `value` strings, then writes the summary back to
//! the fact store under `summarise::{prefix}` key=`summary`.
//!
//! No LLM, no IO outside the host ABI. Designed to be the canonical
//! "real-world WASM contribution" template: forkable, single tool,
//! end-to-end example of the host calls a community module needs.

#![allow(clippy::missing_safety_doc)]

use serde::{Deserialize, Serialize};

// ── Host ABI imports (mirrors `corecruxd::wasm_host::register_host_abi`) ─

#[link(wasm_import_module = "crux")]
extern "C" {
    fn log(level_ptr: *const u8, level_len: i32, msg_ptr: *const u8, msg_len: i32);
    fn now_unix_ms() -> u64;
    #[allow(dead_code)]
    fn current_passport_json(ptr: *mut u8, cap: i32) -> i32;
    fn read_fact(
        entity_ptr: *const u8,
        entity_len: i32,
        key_ptr: *const u8,
        key_len: i32,
        resp_ptr: *mut u8,
        resp_cap: i32,
    ) -> i32;
    fn store_fact(
        entity_ptr: *const u8,
        entity_len: i32,
        key_ptr: *const u8,
        key_len: i32,
        value_ptr: *const u8,
        value_len: i32,
        confidence_thousandths: i32,
        resp_ptr: *mut u8,
        resp_cap: i32,
    ) -> i32;
    fn query_facts(
        prefix_ptr: *const u8,
        prefix_len: i32,
        query_ptr: *const u8,
        query_len: i32,
        top_k: i32,
        resp_ptr: *mut u8,
        resp_cap: i32,
    ) -> i32;
}

// ── Wire envelope (matches the daemon's WasmCallRequest/Response) ────────

#[derive(Debug, Deserialize)]
struct CallRequest {
    #[allow(dead_code)]
    tool: String,
    #[serde(default)]
    args: serde_json::Value,
    #[allow(dead_code)]
    #[serde(default)]
    calling_passport_id: String,
    #[allow(dead_code)]
    #[serde(default)]
    request_id: String,
}

#[derive(Debug, Serialize)]
struct CallResponse {
    result: serde_json::Value,
    fact_writes: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct HostFact {
    fact_id: String,
    entity: String,
    #[allow(dead_code)]
    key: String,
    value: String,
    #[allow(dead_code)]
    confidence: f32,
    #[allow(dead_code)]
    stored_at_unix_ms: u64,
}

// ── Safe wrappers around the unsafe extern host calls ───────────────────

fn host_log(level: &str, msg: &str) {
    unsafe {
        log(
            level.as_ptr(),
            level.len() as i32,
            msg.as_ptr(),
            msg.len() as i32,
        );
    }
}

/// Wrapper around `crux::query_facts`. Returns the parsed `Vec<HostFact>`
/// on success, or `Err(rc)` for any negative return code from the host.
fn host_query(prefix: &str, top_k: i32) -> Result<Vec<HostFact>, i32> {
    let mut buf = vec![0u8; 64 * 1024];
    let n = unsafe {
        query_facts(
            prefix.as_ptr(),
            prefix.len() as i32,
            std::ptr::null(),
            0,
            top_k,
            buf.as_mut_ptr(),
            buf.len() as i32,
        )
    };
    if n < 0 {
        return Err(n);
    }
    buf.truncate(n as usize);
    serde_json::from_slice(&buf).map_err(|_| -12)
}

#[allow(dead_code)]
fn host_read(entity: &str, key: &str) -> Result<HostFact, i32> {
    let mut buf = vec![0u8; 8 * 1024];
    let n = unsafe {
        read_fact(
            entity.as_ptr(),
            entity.len() as i32,
            key.as_ptr(),
            key.len() as i32,
            buf.as_mut_ptr(),
            buf.len() as i32,
        )
    };
    if n < 0 {
        return Err(n);
    }
    buf.truncate(n as usize);
    serde_json::from_slice(&buf).map_err(|_| -12)
}

fn host_store(entity: &str, key: &str, value: &str, confidence: f32) -> Result<HostFact, i32> {
    let mut buf = vec![0u8; 8 * 1024];
    let conf_thousandths = (confidence.clamp(0.0, 1.0) * 1000.0) as i32;
    let n = unsafe {
        store_fact(
            entity.as_ptr(),
            entity.len() as i32,
            key.as_ptr(),
            key.len() as i32,
            value.as_ptr(),
            value.len() as i32,
            conf_thousandths,
            buf.as_mut_ptr(),
            buf.len() as i32,
        )
    };
    if n < 0 {
        return Err(n);
    }
    buf.truncate(n as usize);
    serde_json::from_slice(&buf).map_err(|_| -12)
}

// ── Extractive summariser ────────────────────────────────────────────────

/// Word-frequency-scored sentence picker. Tokenises on whitespace +
/// basic punctuation, scores each sentence by sum of its word
/// frequencies (ignoring single-char tokens), and returns the top-N
/// sentences in original order.
fn summarise(values: &[String], top_n: usize) -> String {
    // 1. Collect sentences across all values.
    let sentences: Vec<&str> = values
        .iter()
        .flat_map(|v| v.split(|c: char| c == '.' || c == '!' || c == '?'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if sentences.is_empty() {
        return String::new();
    }

    // 2. Word frequency table.
    let mut freq: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for sentence in &sentences {
        for word in sentence.split_whitespace() {
            let w: String = word
                .chars()
                .filter(|c| c.is_alphanumeric())
                .flat_map(|c| c.to_lowercase())
                .collect();
            if w.len() <= 1 {
                continue;
            }
            *freq.entry(w).or_insert(0) += 1;
        }
    }

    // 3. Score sentences.
    let mut scored: Vec<(usize, u32, &str)> = sentences
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let score: u32 = s
                .split_whitespace()
                .map(|w| {
                    let key: String = w
                        .chars()
                        .filter(|c| c.is_alphanumeric())
                        .flat_map(|c| c.to_lowercase())
                        .collect();
                    *freq.get(&key).unwrap_or(&0)
                })
                .sum();
            (i, score, *s)
        })
        .collect();

    // 4. Pick top-N by score, then sort back by original order.
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut top: Vec<(usize, &str)> = scored.into_iter().take(top_n).map(|(i, _, s)| (i, s)).collect();
    top.sort_by_key(|(i, _)| *i);

    top.iter().map(|(_, s)| (*s).to_string()).collect::<Vec<_>>().join(". ")
}

// ── Entry point ──────────────────────────────────────────────────────────

fn run(req: CallRequest) -> CallResponse {
    let prefix = match req.args.get("prefix").and_then(|v| v.as_str()) {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => {
            return CallResponse {
                result: serde_json::json!({"error": "args.prefix required (must be a non-empty string)"}),
                fact_writes: vec![],
            };
        }
    };
    let top_n = req
        .args
        .get("top_sentences")
        .and_then(|v| v.as_u64())
        .unwrap_or(3) as usize;

    host_log("info", &format!("summarising prefix={prefix} top={top_n}"));

    let facts = match host_query(&prefix, 64) {
        Ok(f) => f,
        Err(rc) => {
            return CallResponse {
                result: serde_json::json!({"error": format!("query_facts failed rc={rc}")}),
                fact_writes: vec![],
            };
        }
    };
    if facts.is_empty() {
        return CallResponse {
            result: serde_json::json!({"summary": "", "fact_count": 0, "note": "no facts under prefix"}),
            fact_writes: vec![],
        };
    }

    let values: Vec<String> = facts.iter().map(|f| f.value.clone()).collect();
    let summary = summarise(&values, top_n);

    // Write the summary back. Target entity is `summarise::{prefix}`,
    // key=summary. The grant must include `summarise::` in
    // allowed_prefixes_write or this call will scope-violate.
    let target_entity = format!("summarise::{}", prefix.trim_end_matches(':'));
    let store_result = host_store(&target_entity, "summary", &summary, 0.9);
    let stored_id = match &store_result {
        Ok(f) => Some(f.fact_id.clone()),
        Err(rc) => {
            host_log("warn", &format!("store_fact failed rc={rc}"));
            None
        }
    };

    let now = unsafe { now_unix_ms() };
    CallResponse {
        result: serde_json::json!({
            "summary": summary,
            "fact_count": facts.len(),
            "stored_under": target_entity,
            "stored_fact_id": stored_id,
            "at_unix_ms": now,
            "top_sentences": top_n,
        }),
        fact_writes: vec![],
    }
}

#[no_mangle]
pub extern "C" fn extension_call(req_ptr: *const u8, req_len: i32, resp_ptr: *mut u8, resp_cap: i32) -> i32 {
    // Note: pointer-null checks are wrong in wasm — offset 0 is a
    // valid linear-memory address. Negative lengths still mean caller
    // bug.
    if req_len < 0 || resp_cap < 0 {
        return -11; // BAD_INPUT
    }
    let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr, req_len as usize) };
    let req: CallRequest = match serde_json::from_slice(req_bytes) {
        Ok(r) => r,
        Err(_) => {
            let err = b"{\"result\":{\"error\":\"invalid request json\"},\"fact_writes\":[]}";
            return write_response(resp_ptr, resp_cap, err);
        }
    };
    let response = run(req);
    let body = match serde_json::to_vec(&response) {
        Ok(b) => b,
        Err(_) => return -12, // SERIALISE_ERR
    };
    write_response(resp_ptr, resp_cap, &body)
}

fn write_response(resp_ptr: *mut u8, resp_cap: i32, body: &[u8]) -> i32 {
    if (body.len() as i32) > resp_cap {
        return -1; // module-level overflow code
    }
    unsafe {
        std::ptr::copy_nonoverlapping(body.as_ptr(), resp_ptr, body.len());
    }
    body.len() as i32
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarise_picks_top_sentences_by_word_frequency() {
        let values = vec![
            "Cats are excellent companions. They purr a lot. Dogs are loyal. The cats also chase laser pointers.".to_string(),
        ];
        let s = summarise(&values, 2);
        // "cats" appears 2x — sentences containing "cats" should win.
        assert!(s.contains("cats"), "expected cats sentence, got: {s}");
    }

    #[test]
    fn summarise_handles_empty_input() {
        assert_eq!(summarise(&[], 3), "");
        assert_eq!(summarise(&["".to_string()], 3), "");
    }
}
