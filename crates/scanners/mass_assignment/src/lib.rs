//! Mass-assignment scanner: discovers JSON write endpoints and proves when
//! client-supplied privilege fields persist onto a user profile.
//!
//! Write-class scanner: every active probe requires both non-read-only scope
//! and a [`LabGuard`], and both emitted evidence variants go through
//! [`ProofGate::admit_lab`].

use reqwest::Response;
use riftlock_core::ScopedClient as Client;
use riftlock_core::{
    paths_for_method, text_limited_result, CheckState, Coverage, DiscoveredEndpoint,
    EndpointOutcome, Evidence, Finding, LabGuard, ProofGate, ScanError, Scanner, ScopeGuard,
    SessionMatrix, SkipReason,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;
use url::Url;

/// Privilege fields probed conservatively (small, high-signal set).
const PROBE_FIELDS: &[(&str, &str)] = &[("isAdmin", "true"), ("role", "\"admin\"")];

/// Fallback profile endpoint when AST discovery found none.
const DEFAULT_PROFILE: &str = "/api/me";

/// Path substrings marking profile endpoints worth baselining and re-reading.
const PROFILE_MARKERS: &[&str] = &["/me", "/profile"];

/// Hard cap on write probes per scan so request volume stays bounded.
const MAX_PROBES: usize = 20;

/// Per-request cap so a stalled probe cannot hang the scan.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Mass-assignment scanner modeled on `PrototypeScanner` with
/// `SessionMatrix` authentication from `RaceScanner` and strict `LabGuard`
/// enforcement.
#[derive(Debug, Default)]
pub struct MassAssignmentScanner {
    /// Session matrix; `user_a` authenticates profile reads and writes when supplied.
    pub sessions: SessionMatrix,
    /// Endpoint paths discovered by AST (absolute, e.g. `/api/profile`).
    pub endpoints: Vec<String>,
    /// Methods observed for endpoint paths; empty preserves path-only callers.
    pub endpoint_methods: Vec<DiscoveredEndpoint>,
    /// Lab authorization guard required for any write-class probe or admission.
    pub lab_guard: Option<LabGuard>,
    /// Shared coverage counters: every request and deliberate skip is recorded.
    pub coverage: Coverage,
}

fn profile_endpoints(discovered: &[String]) -> Vec<String> {
    let mut paths: BTreeSet<String> = discovered
        .iter()
        .filter(|e| PROFILE_MARKERS.iter().any(|m| e.contains(m)))
        .cloned()
        .collect();
    paths.insert(DEFAULT_PROFILE.to_owned());
    paths.into_iter().collect()
}

fn lookup_field(value: &Value, key: &str) -> Option<String> {
    match value {
        Value::Object(map) => {
            if let Some(v) = map.get(key) {
                return Some(v.to_string());
            }
            for child in map.values() {
                if let Some(found) = lookup_field(child, key) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => items.iter().find_map(|item| lookup_field(item, key)),
        _ => None,
    }
}

fn is_elevated_value(param: &str, value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            map.iter().any(|(k, v)| match param {
                "isAdmin" => k == "isAdmin" && v == &Value::Bool(true),
                "role" => {
                    k == "role" && v.as_str().is_some_and(|r| r.eq_ignore_ascii_case("admin"))
                }
                _ => false,
            }) || map.values().any(|v| is_elevated_value(param, v))
        }
        Value::Array(items) => items.iter().any(|v| is_elevated_value(param, v)),
        _ => false,
    }
}

fn payload_json(param: &str) -> Value {
    match param {
        "isAdmin" => json!({ "isAdmin": true }),
        "role" => json!({ "role": "admin" }),
        _ => json!({ param: true }),
    }
}

fn content_type_header(resp: &Response) -> Option<String> {
    resp.headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase())
}

fn finish_error_outcome(err: &ScanError) -> (EndpointOutcome, CheckState) {
    let outcome = riftlock_core::coverage::scan_error_outcome(err);
    let state = match outcome {
        EndpointOutcome::TimedOut => CheckState::TimedOut,
        EndpointOutcome::CircuitOpen => CheckState::Cancelled,
        _ => CheckState::Failed,
    };
    (outcome, state)
}

impl MassAssignmentScanner {
    async fn fetch_profile(
        &self,
        profile: &Url,
        client: &Client,
        guard: &ScopeGuard,
    ) -> Result<Option<String>, ScanError> {
        if guard.check(profile).is_err() {
            self.coverage.out_of_scope_endpoint_at(profile.as_str());
            return Ok(None);
        }
        let check = self.coverage.begin_check();
        let mut req = client
            .get(profile.clone())
            .timeout(PROBE_TIMEOUT)
            .bypass_adaptive_timeout();
        if let Some(cookie) = self.sessions.user_a.as_deref() {
            req = req.header("Cookie", cookie);
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if status != 200 {
                    self.coverage
                        .endpoint_at(profile.as_str(), riftlock_core::coverage::classify(status));
                    let state = if (400..500).contains(&status) {
                        CheckState::Inconclusive
                    } else {
                        CheckState::Completed
                    };
                    let _ = check.finish(state);
                    return Ok(None);
                }
                match text_limited_result(resp).await {
                    Ok(body) => {
                        self.coverage
                            .endpoint_at(profile.as_str(), EndpointOutcome::Tested);
                        let _ = check.finish(CheckState::Completed);
                        Ok(Some(body))
                    }
                    Err(_) => {
                        self.coverage.unreadable_endpoint_at(profile.as_str());
                        let _ = check.finish(CheckState::Failed);
                        Ok(None)
                    }
                }
            }
            Err(err) => {
                let (outcome, state) = finish_error_outcome(&err);
                self.coverage.endpoint_at(profile.as_str(), outcome);
                let _ = check.finish(state);
                Err(err)
            }
        }
    }
}

impl Scanner for MassAssignmentScanner {
    fn id(&self) -> &'static str {
        "mass_assignment"
    }

    fn matches(&self, _url: &Url) -> bool {
        true
    }

    async fn scan(
        &self,
        url: &Url,
        client: &Client,
        guard: &ScopeGuard,
        passive: bool,
    ) -> Result<Vec<Finding>, ScanError> {
        if passive {
            return Ok(Vec::new());
        }
        // Write-class probes must never run in read-only mode.
        if guard.is_read_only() {
            self.coverage
                .endpoint_skipped_at(url.as_str(), SkipReason::ReadOnly);
            return Ok(Vec::new());
        }
        // Write-class probes and ProofGate::admit_lab both require a LabGuard.
        let Some(lab) = self.lab_guard.as_ref() else {
            self.coverage
                .endpoint_skipped_at(url.as_str(), SkipReason::NoLabGuard);
            return Ok(Vec::new());
        };
        guard.check_active(url)?;

        let mut findings = Vec::new();

        // Baseline profile read before any mutation.
        let profiles = profile_endpoints(&self.endpoints);
        let mut baseline_json: Option<(Url, Value)> = None;
        for path in &profiles {
            let profile_url = url.join(path).map_err(|_| ScanError::InvalidUrl)?;
            if let Some(body) = self.fetch_profile(&profile_url, client, guard).await? {
                if let Ok(parsed) = serde_json::from_str::<Value>(&body) {
                    baseline_json = Some((profile_url, parsed));
                    break;
                }
            }
        }

        let methods = if self
            .endpoint_methods
            .iter()
            .any(|endpoint| self.endpoints.iter().any(|path| path == &endpoint.path))
        {
            self.endpoint_methods.as_slice()
        } else {
            &[]
        };
        let method_aware = !methods.is_empty();
        let patch_eps = paths_for_method(&self.endpoints, methods, "PATCH");
        let put_eps = paths_for_method(&self.endpoints, methods, "PUT");
        let post_eps = paths_for_method(&self.endpoints, methods, "POST");
        let candidates: Vec<(String, &'static str)> = if !method_aware {
            self.endpoints
                .iter()
                .map(|ep| (ep.clone(), "PATCH"))
                .collect()
        } else {
            let mut set = BTreeSet::new();
            for ep in patch_eps {
                set.insert((ep, "PATCH"));
            }
            for ep in put_eps {
                set.insert((ep, "PUT"));
            }
            for ep in post_eps {
                set.insert((ep, "POST"));
            }
            set.into_iter().collect()
        };

        if candidates.is_empty() {
            riftlock_core::logln!(
                "[-] MassAssignment skipped: no POST/PUT/PATCH endpoints in method metadata (requires OpenAPI or form-POST discovery)"
            );
            self.coverage
                .endpoint_skipped_at(url.as_str(), SkipReason::Other);
            return Ok(findings);
        }

        let mut discovered_recorded = BTreeSet::new();
        let mut probes = 0usize;

        for (endpoint, method) in candidates {
            let target = url.join(&endpoint).map_err(|_| ScanError::InvalidUrl)?;
            if guard.check(&target).is_err() {
                self.coverage.out_of_scope_endpoint_at(target.as_str());
                continue;
            }
            for &(param, payload_str) in PROBE_FIELDS {
                if probes >= MAX_PROBES {
                    return Ok(findings);
                }
                probes += 1;

                if let Some((_, ref base_val)) = baseline_json {
                    if is_elevated_value(param, base_val) {
                        // Already elevated in baseline; cannot attribute to probe.
                        continue;
                    }
                }

                let check = self.coverage.begin_check();
                let body = payload_json(param);
                let mut req = match method {
                    "PUT" => client.put(target.clone()),
                    "POST" => client.post(target.clone()),
                    _ => client.patch(target.clone()),
                }
                .timeout(PROBE_TIMEOUT)
                .bypass_adaptive_timeout()
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .json(&body);
                if let Some(cookie) = self.sessions.user_a.as_deref() {
                    req = req.header("Cookie", cookie);
                }

                let resp = match req.send().await {
                    Ok(resp) => resp,
                    Err(err) => {
                        let (outcome, state) = finish_error_outcome(&err);
                        self.coverage.endpoint_at(target.as_str(), outcome);
                        let _ = check.finish(state);
                        return Err(err);
                    }
                };
                let status = resp.status().as_u16();
                let content_type = content_type_header(&resp).unwrap_or_default();
                self.coverage
                    .endpoint_at(target.as_str(), riftlock_core::coverage::classify(status));
                let _ = check.finish(CheckState::Completed);

                if !(200..300).contains(&status) {
                    continue;
                }
                if content_type.contains("json")
                    && discovered_recorded.insert((target.as_str().to_owned(), method))
                {
                    let finding = ProofGate::admit_lab(
                        Evidence::DiscoveredJsonWrite {
                            url: target.as_str().to_owned(),
                            method: method.to_owned(),
                            content_type: content_type.clone(),
                        },
                        lab,
                    );
                    if let Ok(f) = finding {
                        findings.push(f);
                    }
                }

                // Re-read the baselined profile endpoint to verify persistence.
                if let Some((ref profile_url, ref base_val)) = baseline_json {
                    if let Some(after_body) = self.fetch_profile(profile_url, client, guard).await?
                    {
                        if let Ok(after_val) = serde_json::from_str::<Value>(&after_body) {
                            if is_elevated_value(param, &after_val) {
                                let baseline_value = lookup_field(base_val, param)
                                    .unwrap_or_else(|| "absent".to_owned());
                                let observed_value = lookup_field(&after_val, param)
                                    .unwrap_or_else(|| payload_str.to_owned());
                                let proof = ProofGate::admit_lab(
                                    Evidence::MassAssignmentProof {
                                        url: target.as_str().to_owned(),
                                        param: param.to_owned(),
                                        payload: payload_str.to_owned(),
                                        baseline_value,
                                        observed_value,
                                    },
                                    lab,
                                );
                                if let Ok(f) = proof {
                                    findings.push(f);
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use riftlock_core::{ProofError, ScanPolicy};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    #[tokio::test]
    async fn coverage_registration_and_proof_with_lab() {
        let server = MockServer::start().await;
        let elevated = Arc::new(AtomicBool::new(false));
        let elevated_read = Arc::clone(&elevated);
        let elevated_write = Arc::clone(&elevated);

        Mock::given(method("GET"))
            .and(path("/api/me"))
            .respond_with(move |_req: &Request| {
                let body = if elevated_read.load(Ordering::SeqCst) {
                    json!({ "id": 1, "isAdmin": true, "role": "user" })
                } else {
                    json!({ "id": 1, "isAdmin": false, "role": "user" })
                };
                ResponseTemplate::new(200).set_body_json(body)
            })
            .mount(&server)
            .await;

        Mock::given(method("PATCH"))
            .and(path("/api/profile"))
            .respond_with(move |req: &Request| {
                if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                    if v.get("isAdmin") == Some(&Value::Bool(true)) {
                        elevated_write.store(true, Ordering::SeqCst);
                    }
                }
                ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))
            })
            .mount(&server)
            .await;

        let uri = server.uri();
        let url = Url::parse(&uri).expect("url");
        let guard = ScopeGuard::new_lab(&[uri.as_str()]).expect("guard");
        let client = Client::new_lab();
        let coverage = Coverage::default();
        let scanner = MassAssignmentScanner {
            endpoints: vec!["/api/profile".into()],
            endpoint_methods: vec![DiscoveredEndpoint {
                path: "/api/profile".into(),
                method: "PATCH".into(),
            }],
            lab_guard: Some(LabGuard::new_unsafe()),
            coverage: coverage.clone(),
            ..MassAssignmentScanner::default()
        };

        let findings = scanner
            .scan(&url, &client, &guard, false)
            .await
            .expect("scan succeeds");
        assert!(!findings.is_empty(), "expected findings from lab proof");
        let snap = coverage.snapshot(1);
        assert!(
            snap.vulnerability_checks_attempted >= 1,
            "findings > 0 must imply vulnerability_checks_attempted >= 1, got {}",
            snap.vulnerability_checks_attempted
        );
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.evidence(), Evidence::DiscoveredJsonWrite { .. })),
            "expected DiscoveredJsonWrite finding"
        );
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.evidence(), Evidence::MassAssignmentProof { .. })),
            "expected MassAssignmentProof finding"
        );
    }

    #[tokio::test]
    async fn no_lab_guard_records_skip_reason() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let url = Url::parse(&uri).expect("url");
        let guard = ScopeGuard::new_lab(&[uri.as_str()]).expect("guard");
        let client = Client::new_lab();
        let coverage = Coverage::default();
        let scanner = MassAssignmentScanner {
            endpoints: vec!["/api/profile".into()],
            lab_guard: None,
            coverage: coverage.clone(),
            ..MassAssignmentScanner::default()
        };

        let findings = scanner
            .scan(&url, &client, &guard, false)
            .await
            .expect("clean skip without lab");
        assert!(findings.is_empty());
        let snap = coverage.snapshot(1);
        assert_eq!(snap.vulnerability_checks_attempted, 0);
        let records = coverage.endpoint_records();
        assert!(
            records
                .iter()
                .any(|e| e.skip_reason == Some(SkipReason::NoLabGuard)),
            "expected SkipReason::NoLabGuard in endpoint records: {records:?}"
        );
        assert!(server.received_requests().await.unwrap_or_default().is_empty());
    }

    #[tokio::test]
    async fn read_only_records_skip_reason() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let url = Url::parse(&uri).expect("url");
        let guard = ScopeGuard::new_lab(&[uri.as_str()])
            .expect("guard")
            .with_policy(ScanPolicy::ReadOnly);
        let client = Client::new_lab();
        let coverage = Coverage::default();
        let scanner = MassAssignmentScanner {
            endpoints: vec!["/api/profile".into()],
            lab_guard: Some(LabGuard::new_unsafe()),
            coverage: coverage.clone(),
            ..MassAssignmentScanner::default()
        };

        let findings = scanner
            .scan(&url, &client, &guard, false)
            .await
            .expect("clean skip in read-only");
        assert!(findings.is_empty());
        let records = coverage.endpoint_records();
        assert!(
            records
                .iter()
                .any(|e| e.skip_reason == Some(SkipReason::ReadOnly)),
            "expected SkipReason::ReadOnly in endpoint records: {records:?}"
        );
    }

    #[test]
    fn write_class_evidence_rejected_without_lab_guard() {
        let discovered = Evidence::DiscoveredJsonWrite {
            url: "https://x/api/profile".into(),
            method: "PATCH".into(),
            content_type: "application/json".into(),
        };
        let proof = Evidence::MassAssignmentProof {
            url: "https://x/api/profile".into(),
            param: "isAdmin".into(),
            payload: "true".into(),
            baseline_value: "false".into(),
            observed_value: "true".into(),
        };
        assert!(matches!(
            ProofGate::admit(discovered),
            Err(ProofError::NoLab)
        ));
        assert!(matches!(ProofGate::admit(proof), Err(ProofError::NoLab)));
    }

    #[tokio::test]
    async fn negative_when_field_not_persisted() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/me"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "id": 1, "isAdmin": false, "role": "user" })),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/api/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let url = Url::parse(&uri).expect("url");
        let guard = ScopeGuard::new_lab(&[uri.as_str()]).expect("guard");
        let client = Client::new_lab();
        let coverage = Coverage::default();
        let scanner = MassAssignmentScanner {
            endpoints: vec!["/api/profile".into()],
            endpoint_methods: vec![DiscoveredEndpoint {
                path: "/api/profile".into(),
                method: "PATCH".into(),
            }],
            lab_guard: Some(LabGuard::new_unsafe()),
            coverage: coverage.clone(),
            ..MassAssignmentScanner::default()
        };

        let findings = scanner
            .scan(&url, &client, &guard, false)
            .await
            .expect("scan succeeds");
        assert!(
            !findings
                .iter()
                .any(|f| matches!(f.evidence(), Evidence::MassAssignmentProof { .. })),
            "should not emit MassAssignmentProof when field did not persist"
        );
        assert!(coverage.snapshot(1).vulnerability_checks_attempted >= 1);
    }

    #[tokio::test]
    async fn realistic_discovery_post_endpoint_attributed_to_tested_url() {
        let server = MockServer::start().await;
        let elevated = Arc::new(AtomicBool::new(false));
        let elevated_read = Arc::clone(&elevated);
        let elevated_write = Arc::clone(&elevated);

        Mock::given(method("GET"))
            .and(path("/api/me"))
            .respond_with(move |_req: &Request| {
                let body = if elevated_read.load(Ordering::SeqCst) {
                    json!({ "id": 1, "isAdmin": true, "role": "user" })
                } else {
                    json!({ "id": 1, "isAdmin": false, "role": "user" })
                };
                ResponseTemplate::new(200).set_body_json(body)
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/v1/users/update"))
            .respond_with(move |req: &Request| {
                if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
                    if v.get("isAdmin") == Some(&Value::Bool(true)) {
                        elevated_write.store(true, Ordering::SeqCst);
                    }
                }
                ResponseTemplate::new(200).set_body_json(json!({ "updated": true }))
            })
            .mount(&server)
            .await;

        let uri = server.uri();
        let url = Url::parse(&uri).expect("url");
        let guard = ScopeGuard::new_lab(&[uri.as_str()]).expect("guard");
        let client = Client::new_lab();
        let coverage = Coverage::default();
        let scanner = MassAssignmentScanner {
            endpoints: vec![
                "/".into(),
                "/api/me".into(),
                "/api/v1/users/update".into(),
            ],
            endpoint_methods: vec![
                DiscoveredEndpoint {
                    path: "/".into(),
                    method: "GET".into(),
                },
                DiscoveredEndpoint {
                    path: "/api/me".into(),
                    method: "GET".into(),
                },
                DiscoveredEndpoint {
                    path: "/api/v1/users/update".into(),
                    method: "POST".into(),
                },
            ],
            lab_guard: Some(LabGuard::new_unsafe()),
            coverage: coverage.clone(),
            ..MassAssignmentScanner::default()
        };

        let findings = scanner
            .scan(&url, &client, &guard, false)
            .await
            .expect("scan succeeds");
        let proof = findings
            .iter()
            .find_map(|f| match f.evidence() {
                Evidence::MassAssignmentProof { url, .. } => Some(url.as_str()),
                _ => None,
            })
            .expect("MassAssignmentProof emitted for POST /api/v1/users/update");
        assert!(
            proof.ends_with("/api/v1/users/update"),
            "proof should be attributed to tested endpoint, got {proof}"
        );
        assert!(coverage.snapshot(3).vulnerability_checks_attempted >= 1);
    }
}
