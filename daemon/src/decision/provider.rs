//! Upstream LLM/decision-model provider payload builders, prompts, and probability parsers.

use anyhow::{Result, anyhow};
use serde_json::{Value, json};

use crate::util::sha256_hex;

use super::config::DecisionModelConfig;
use super::protocol::DecisionEvaluateRequest;

pub(super) fn classify_probability(probability: f64, cfg: &DecisionModelConfig) -> String {
    if probability >= cfg.block_threshold {
        "block".into()
    } else if probability >= cfg.log_threshold {
        "log".into()
    } else {
        "allow".into()
    }
}

pub(super) fn build_cache_key(cfg: &DecisionModelConfig, req: &DecisionEvaluateRequest) -> String {
    let key_doc = json!({
        "v": 2,
        "provider": cfg.provider,
        "endpoint": cfg.endpoint,
        "model": cfg.model,
        "req": req,
    });
    let bytes = serde_json::to_vec(&key_doc).unwrap_or_default();
    sha256_hex(&bytes)
}

pub(super) fn hook_prompt(hook: &str) -> &'static str {
    match hook {
        "sql" => {
            "Assess whether this SQL statement contains SQL injection (tautologies, UNION/stacked queries, blind/time-based/error-based injection, or untrusted user input altering SQL semantics) rather than benign application SQL. Return the probability that this request should be blocked."
        }
        "command" => {
            "Assess whether this OS process invocation represents command injection or unauthorized shell/reverse-shell/download-exec behavior derived from untrusted HTTP input rather than benign operational execution. Return the probability that this request should be blocked."
        }
        "deserialization" => {
            "Assess whether this Java deserialization / XMLDecoder / RMI binding context contains gadget-chain exploitation or untrusted polymorphic deserialization rather than benign internal serialization. Return the probability that this request should be blocked."
        }
        "expression" => {
            "Assess whether this SpEL / OGNL / MVEL / EL / Groovy / ScriptEngine expression evaluation contains Remote Code Execution, classloader/ProcessBuilder/Runtime access, or template injection from untrusted input rather than benign application expression logic. Return the probability that this request should be blocked."
        }
        "fileupload" => {
            "Assess whether this multipart file upload contains a webshell, executable script upload (.jsp/.jspx/.php/.war/.class), double-extension bypass, or path traversal in the filename rather than a benign user upload. Return the probability that this request should be blocked."
        }
        "jndi" => {
            "Assess whether this JNDI lookup (LDAP/RMI/DNS/CORBA/IIOP) represents JNDI injection (e.g. Log4Shell / attacker-controlled remote factory lookup) rather than a benign local container resource lookup. Return the probability that this request should be blocked."
        }
        "readfile" => {
            "Assess whether this filesystem read operation represents path traversal or arbitrary sensitive file disclosure (/etc/passwd, SSH keys, cloud credentials, WEB-INF/web.xml, .env) influenced by untrusted input rather than benign application asset loading. Return the probability that this request should be blocked."
        }
        "writefile" => {
            "Assess whether this filesystem write operation represents arbitrary file write, webshell drop, cron/authorized_keys tampering, or path traversal from untrusted input rather than benign application persistence. Return the probability that this request should be blocked."
        }
        "ssrf" => {
            "Assess whether this outbound network request represents Server-Side Request Forgery targeting cloud metadata (169.254.169.254), loopback/internal services, DNS rebinding, or dangerous protocols (file/gopher/dict) controlled by user input rather than a benign upstream API call. Return the probability that this request should be blocked."
        }
        "xxe" => {
            "Assess whether this XML document or entity resolution represents an XML External Entity (XXE) or SSRF/DTD parameter-entity attack rather than benign XML parsing. Return the probability that this request should be blocked."
        }
        "request" => {
            "Assess whether this HTTP request exhibits exploit payloads, framework RCE gadgets, auth-bypass traversal, header/CRLF injection, or webshell traffic rather than normal web application traffic. Return the probability that this request should be blocked."
        }
        _ => {
            "Assess whether this Java runtime security hook context represents an active exploitation attempt from untrusted input rather than benign application behavior. Return the probability that this request should be blocked."
        }
    }
}

pub(super) fn build_jev_payload(cfg: &DecisionModelConfig, req: &DecisionEvaluateRequest) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    let state = json!({
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    });
    json!({
        "model": cfg.model,
        "state": state,
        "questions": {
            "should_block": {
                "type": "noul",
                "instructions": hook_prompt(&hook_norm),
            }
        }
    })
}

pub(super) fn build_openai_decisions_payload(
    cfg: &DecisionModelConfig,
    req: &DecisionEvaluateRequest,
) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    let input_text = serde_json::to_string(&json!({
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    }))
    .unwrap_or_default();
    json!({
        "model": cfg.model,
        "input": input_text,
        "questions": [
            {
                "type": "predicate",
                "name": "should_block",
                "instructions": hook_prompt(&hook_norm),
            }
        ]
    })
}

pub(super) fn build_generic_payload(
    cfg: &DecisionModelConfig,
    req: &DecisionEvaluateRequest,
) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    json!({
        "schema_version": req.schema_version,
        "model": cfg.model,
        "instructions": hook_prompt(&hook_norm),
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    })
}

pub(super) fn build_openai_payload(
    cfg: &DecisionModelConfig,
    req: &DecisionEvaluateRequest,
) -> Value {
    let hook_norm = req.hook.trim().to_ascii_lowercase();
    let system_prompt = format!(
        "You are a calibrated Java RASP runtime security decision model. {} Respond ONLY with a compact JSON object of the form {{\"probability\": <float 0.0..1.0>}}.",
        hook_prompt(&hook_norm)
    );
    let user_content = serde_json::to_string(&json!({
        "hook": hook_norm,
        "operation": req.operation,
        "phase": req.phase,
        "sink_payload": req.sink_payload,
        "suspicious_signals": req.suspicious_signals,
        "request": req.request,
        "request_chain": req.request_chain,
        "call_stack": req.call_stack,
        "deterministic_finding": req.deterministic_finding,
    }))
    .unwrap_or_default();
    json!({
        "model": cfg.model,
        "temperature": 0.0,
        "max_tokens": 64,
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_content }
        ]
    })
}

pub(super) fn parse_jev_probability(val: &Value) -> Result<f64> {
    if let Some(answer) = val.pointer("/answers/should_block") {
        if let Some(p) = answer.get("noul").and_then(Value::as_f64) {
            return Ok(p);
        }
        if let Some(p) = answer.get("probability").and_then(Value::as_f64) {
            return Ok(p);
        }
        if let Some(p) = answer.get("value").and_then(Value::as_f64) {
            return Ok(p);
        }
        if let Some(p) = answer.as_f64() {
            return Ok(p);
        }
    }
    parse_generic_probability(val)
}

pub(super) fn parse_openai_decisions_probability(val: &Value) -> Result<f64> {
    if let Some(answers) = val.get("answers").and_then(Value::as_array) {
        for item in answers {
            if item.get("name").and_then(Value::as_str) == Some("should_block")
                && let Some(p) = item.get("probability").and_then(Value::as_f64)
            {
                return Ok(p);
            }
        }
        if let Some(p) = answers
            .first()
            .and_then(|item| item.get("probability"))
            .and_then(Value::as_f64)
        {
            return Ok(p);
        }
    }
    parse_generic_probability(val)
}

pub(super) fn parse_generic_probability(val: &Value) -> Result<f64> {
    for key in ["probability", "block_probability", "score", "noul"] {
        if let Some(p) = val.get(key).and_then(Value::as_f64) {
            return Ok(p);
        }
    }
    if let Some(p) = val
        .pointer("/answers/should_block/noul")
        .and_then(Value::as_f64)
    {
        return Ok(p);
    }
    Err(anyhow!(
        "missing probability/noul field in decision model response"
    ))
}

pub(super) fn parse_openai_probability(val: &Value) -> Result<f64> {
    let content = val
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!("missing choices[0].message.content in openai_compatible response")
        })?;
    let trimmed = content.trim();
    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        && let Ok(p) = parse_generic_probability(&parsed)
    {
        return Ok(p);
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}'))
        && end > start
        && let Ok(parsed) = serde_json::from_str::<Value>(&trimmed[start..=end])
        && let Ok(p) = parse_generic_probability(&parsed)
    {
        return Ok(p);
    }
    if let Ok(p) = trimmed.parse::<f64>() {
        return Ok(p);
    }
    Err(anyhow!(
        "could not extract probability from openai_compatible response content"
    ))
}
