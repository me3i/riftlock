//! Plain-language CTF & beginner learning metadata extracted from `Finding`
//! evidence. Separates every finding into three distinct concepts:
//!   1. What Riftlock sent (`payload`)
//!   2. What came back that proved it (`evidence`)
//!   3. Why it matters & how to fix it (`meaning`, `impact`, `fix`)
//!
//! Reuses `crate::ui::final_report::plain_details` and `evidence_parts` so
//! explanations stay consistent with HTML and CLI reports.

use riftlock_core::Finding;
use serde_json::Value;

/// Structured beginner/CTF view of a single proof-gated finding.
#[derive(Debug, Clone)]
pub struct LearningCard {
    pub title: String,
    pub cwe: Option<&'static str>,
    pub payload: String,
    pub evidence: String,
    pub meaning: &'static str,
    pub impact: &'static str,
    pub fix: &'static str,
}

impl LearningCard {
    pub fn from_finding(finding: &Finding) -> Self {
        let (variant, body) = crate::ui::final_report::evidence_parts(finding.evidence());
        let (meaning, impact, fix) = crate::ui::final_report::plain_details(&variant);
        let (title, cwe) = human_class(&variant);
        let payload = extract_payload(&variant, &body);
        let evidence = extract_evidence(&body);

        Self {
            title,
            cwe,
            payload,
            evidence,
            meaning,
            impact,
            fix,
        }
    }
}

fn human_class(variant: &str) -> (String, Option<&'static str>) {
    match variant {
        "SqliError" => ("SQL Injection — Error-based".to_owned(), Some("CWE-89")),
        "SqliTimeDelay" => ("SQL Injection — Time-based blind".to_owned(), Some("CWE-89")),
        "SqlInjection" => ("SQL Injection — Verified".to_owned(), Some("CWE-89")),
        "NoSqlInjection" => ("NoSQL Injection".to_owned(), Some("CWE-943")),
        "XssReflection" | "ReflectedXss" => {
            ("Cross-Site Scripting (XSS) — Reflected".to_owned(), Some("CWE-79"))
        }
        "DomXssTaint" => ("Cross-Site Scripting (XSS) — DOM-based".to_owned(), Some("CWE-79")),
        "SstiReflection" => (
            "Server-Side Template Injection (SSTI)".to_owned(),
            Some("CWE-1336"),
        ),
        "LfiRead" => ("Path Traversal / Local File Inclusion (LFI)".to_owned(), Some("CWE-22")),
        "CommandInjection" => ("OS Command Injection".to_owned(), Some("CWE-78")),
        "SsrF" => ("Server-Side Request Forgery (SSRF)".to_owned(), Some("CWE-918")),
        "OpenRedirect" => ("Open Redirect".to_owned(), Some("CWE-601")),
        "CsrfMissingToken" => ("Missing CSRF Protection".to_owned(), Some("CWE-352")),
        "LeakedSecret" => ("Leaked Secret / Credential".to_owned(), Some("CWE-798")),
        "SensitiveDataExposure" => ("Sensitive Data Exposure".to_owned(), Some("CWE-200")),
        "SensitivePathDisclosed" => ("Sensitive Path Disclosed".to_owned(), Some("CWE-538")),
        "SourceDisclosure" => ("Source Code / Config Disclosure".to_owned(), Some("CWE-540")),
        "UnauthenticatedRead" => ("Unauthenticated Data Read".to_owned(), Some("CWE-306")),
        "BrokenAccessControl" => ("Broken Access Control".to_owned(), Some("CWE-284")),
        "AuthBypass" => ("Authentication Bypass".to_owned(), Some("CWE-287")),
        "Idor" | "IdorProof" => (
            "Insecure Direct Object Reference (IDOR / BOLA)".to_owned(),
            Some("CWE-639"),
        ),
        "MassAssignment" => ("Mass Assignment / Over-posting".to_owned(), Some("CWE-915")),
        "PrivilegeEscalation" => ("Privilege Escalation".to_owned(), Some("CWE-269")),
        "WriteProof" => ("Unauthorized Write / Mutation".to_owned(), Some("CWE-862")),
        "HttpSmuggling" => ("HTTP Request Smuggling".to_owned(), Some("CWE-444")),
        "CacheDeception" => ("Web Cache Deception".to_owned(), Some("CWE-525")),
        "JwtVulnerability" => ("JWT Security Vulnerability".to_owned(), Some("CWE-347")),
        "StorageLeak" => ("Public Storage Bucket / File Leak".to_owned(), Some("CWE-732")),
        "CloudExposure" => ("Cloud / Infrastructure Exposure".to_owned(), Some("CWE-16")),
        "GrpcExposed" => ("Exposed gRPC Service / Reflection".to_owned(), Some("CWE-200")),
        "FunctionExposed" => ("Exposed Serverless / RPC Function".to_owned(), Some("CWE-306")),
        "BusinessLogicBypass" => ("Business Logic Bypass".to_owned(), Some("CWE-840")),
        "TechFingerprint" => ("Technology Fingerprint (Info)".to_owned(), None),
        "Chain" => ("Attack Path Chain".to_owned(), None),
        other => (format!("Security Finding — {other}"), None),
    }
}

fn extract_payload(variant: &str, body: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(method) = body.get("method").and_then(Value::as_str) {
        parts.push(format!("Method: {method}"));
    }
    if let Some(param) = body.get("param").and_then(Value::as_str) {
        parts.push(format!("Parameter: {param}"));
    }
    if let Some(payload) = body.get("payload").and_then(Value::as_str) {
        parts.push(format!("Payload: {payload}"));
    }
    if let Some(probe) = body.get("probe").and_then(Value::as_str) {
        parts.push(format!("Probe: {probe}"));
    }
    if let Some(source) = body.get("source").and_then(Value::as_str) {
        parts.push(format!("Source: {source}"));
    }
    if let Some(sink) = body.get("sink").and_then(Value::as_str) {
        parts.push(format!("Sink: {sink}"));
    }
    if let Some(endpoint) = crate::ui::final_report::evidence_reference(body) {
        parts.push(format!("Target: {endpoint}"));
    }

    if parts.is_empty() {
        if variant == "TechFingerprint" || variant == "LeakedSecret" || variant == "SensitiveDataExposure" {
            "Passive observation (no active exploit payload sent).".to_owned()
        } else {
            "Standard scanner probe (see raw evidence fields below).".to_owned()
        }
    } else {
        parts.join("\n")
    }
}

fn extract_evidence(body: &Value) -> String {
    let Some(obj) = body.as_object() else {
        return body.to_string();
    };
    let mut lines = Vec::new();
    for key in [
        "error",
        "snippet",
        "match",
        "matched",
        "marker",
        "dashboard_marker",
        "row_sample",
        "evidence",
        "detail",
        "diff",
        "status",
        "technology",
        "version",
        "key_type",
        "data_type",
        "without_key",
        "with_key",
        "baseline_ms",
        "injected_ms",
        "verdict",
    ] {
        if let Some(val) = obj.get(key) {
            let formatted = match val {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            lines.push(format!("{key}: {formatted}"));
        }
    }
    if lines.is_empty() {
        serde_json::to_string_pretty(body).unwrap_or_else(|_| body.to_string())
    } else {
        lines.join("\n")
    }
}
