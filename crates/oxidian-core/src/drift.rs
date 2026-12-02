//! Compare finding sets from two inventory reads.
//!
//! Identity is CVE, asset name, port, and protocol. A matching identity whose
//! product, version, or severity changed is reported as changed.

use std::collections::HashMap;

use serde::Serialize;

use crate::model::Finding;

/// Added, removed, and changed finding identities between two runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingDrift {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl FindingDrift {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Stable identity used to line up findings across runs.
pub fn finding_key(finding: &Finding) -> String {
    format!(
        "{}|{}|{}|{}",
        finding.cve_id,
        finding.asset_name,
        finding.port,
        finding.protocol.as_str()
    )
}

fn signature(finding: &Finding) -> String {
    format!(
        "{}|{}|{}",
        finding.product,
        finding.version,
        finding.severity.as_str()
    )
}

fn index(findings: &[Finding]) -> HashMap<String, String> {
    findings
        .iter()
        .map(|finding| (finding_key(finding), signature(finding)))
        .collect()
}

/// Diff `current` against `previous`. Duplicate identities in one slice keep the last row.
pub fn diff_findings(previous: &[Finding], current: &[Finding]) -> FindingDrift {
    let previous = index(previous);
    let current = index(current);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (key, signature) in &current {
        match previous.get(key) {
            None => added.push(key.clone()),
            Some(old) if old != signature => changed.push(key.clone()),
            Some(_) => {}
        }
    }
    for key in previous.keys() {
        if !current.contains_key(key) {
            removed.push(key.clone());
        }
    }
    added.sort();
    removed.sort();
    changed.sort();
    FindingDrift {
        added,
        removed,
        changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, Protocol, Severity};
    use chrono::Utc;
    use uuid::Uuid;

    fn finding(cve: &str, version: &str, port: u16) -> Finding {
        Finding {
            id: Uuid::nil(),
            cve_id: cve.to_owned(),
            asset_name: "www.example.com".to_owned(),
            address: Some("192.0.2.10".parse().unwrap()),
            port,
            protocol: Protocol::Tcp,
            product: "nginx".to_owned(),
            version: version.to_owned(),
            severity: Severity::High,
            kev: true,
            epss: None,
            cvss: Some(9.8),
            rank_score: 1000.0,
            summary: "fixture".to_owned(),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn drift_reports_added_removed_and_changed_rows() {
        let previous = vec![
            finding("CVE-2099-9001", "1.24.0", 443),
            finding("CVE-2099-9002", "1.0.0", 80),
        ];
        let current = vec![
            finding("CVE-2099-9001", "1.25.0", 443),
            finding("CVE-2099-9003", "2.0.0", 8080),
        ];
        let drift = diff_findings(&previous, &current);
        assert_eq!(drift.added, vec!["CVE-2099-9003|www.example.com|8080|tcp"]);
        assert_eq!(drift.removed, vec!["CVE-2099-9002|www.example.com|80|tcp"]);
        assert_eq!(drift.changed, vec!["CVE-2099-9001|www.example.com|443|tcp"]);
        assert!(diff_findings(&current, &current).is_empty());
    }
}
