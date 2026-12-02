//! Inventory report and snapshot diff. Rendering does not open scan sockets.

use std::path::PathBuf;

use oxidian_core::{diff_findings, Finding, FindingDrift, ScopePolicy};
use oxidian_intel::DiskCache;
use serde::Serialize;

use crate::{gate, persist};

const SNAPSHOT: &str = "report-snapshot.json";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ReportFormat {
    #[default]
    Json,
    Text,
}

#[derive(clap::Args, Debug)]
pub struct ReportArgs {
    /// Path to the TOML configuration file.
    #[arg(long)]
    pub config: PathBuf,
    /// Compare the loaded inventory with the previous snapshot.
    #[arg(long)]
    pub diff: bool,
    /// `json` or `text`.
    #[arg(long, value_enum, default_value_t = ReportFormat::Json)]
    pub format: ReportFormat,
}

#[derive(Serialize)]
struct Document<'a> {
    project: &'a str,
    inventory: &'static str,
    findings: &'a [Finding],
    dropped_out_of_scope: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    drift: Option<&'a FindingDrift>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
}

pub async fn run(args: &ReportArgs) -> anyhow::Result<()> {
    let (config, allow) = gate::load(&args.config)?;
    let policy = ScopePolicy::new(allow);
    let loaded = persist::load_findings().await?;
    let inventory_loaded = loaded.is_some();
    let (findings, dropped) = match loaded {
        Some(rows) => select_in_scope(&policy, rows),
        None => (Vec::new(), 0),
    };

    let drift = if args.diff {
        if inventory_loaded {
            let previous = load_snapshot(&config.intel.cache_dir)?;
            Some(diff_findings(&previous, &findings))
        } else {
            None
        }
    } else {
        None
    };

    let note = if inventory_loaded {
        None
    } else if args.diff {
        Some(
            "OXIDIAN_DATABASE_URL is not set; refusing to diff an empty inventory against the saved snapshot",
        )
    } else {
        Some("OXIDIAN_DATABASE_URL is not set; no inventory was read")
    };

    let document = Document {
        project: &config.project.name,
        inventory: if inventory_loaded {
            "loaded"
        } else {
            "not_loaded"
        },
        findings: &findings,
        dropped_out_of_scope: dropped,
        drift: drift.as_ref(),
        note,
    };
    match args.format {
        ReportFormat::Json => println!("{}", serde_json::to_string_pretty(&document)?),
        ReportFormat::Text => print!("{}", render_text(&document)),
    }

    if inventory_loaded {
        store_snapshot(&config.intel.cache_dir, &findings)?;
    }
    Ok(())
}

fn select_in_scope(policy: &ScopePolicy, findings: Vec<Finding>) -> (Vec<Finding>, usize) {
    let before = findings.len();
    let kept = findings
        .into_iter()
        .filter(|finding| finding_in_scope(policy, finding))
        .collect::<Vec<_>>();
    let dropped = before - kept.len();
    (kept, dropped)
}

fn finding_in_scope(policy: &ScopePolicy, finding: &Finding) -> bool {
    let address_ok = match finding.address {
        Some(address) => policy.admits_ip(address),
        None => true,
    };
    address_ok && policy.allowlist().admits(&finding.asset_name)
}

pub fn load_snapshot(cache_dir: impl AsRef<std::path::Path>) -> anyhow::Result<Vec<Finding>> {
    let cache = DiskCache::open(cache_dir.as_ref())?;
    Ok(cache.load_json(SNAPSHOT)?.unwrap_or_default())
}

pub fn store_snapshot(
    cache_dir: impl AsRef<std::path::Path>,
    findings: &[Finding],
) -> anyhow::Result<()> {
    let cache = DiskCache::open(cache_dir.as_ref())?;
    cache.store_json(SNAPSHOT, &findings)?;
    Ok(())
}

fn render_text(document: &Document<'_>) -> String {
    let mut text = format!(
        "project: {}\ninventory: {}\nfindings: {}\ndropped_out_of_scope: {}\n",
        document.project,
        document.inventory,
        document.findings.len(),
        document.dropped_out_of_scope
    );
    for finding in document.findings {
        text.push_str(&format!(
            "{} {} {}/{} {} {} {}\n",
            finding.cve_id,
            finding.asset_name,
            finding.protocol.as_str(),
            finding.port,
            finding.product,
            finding.version,
            finding.severity.as_str()
        ));
    }
    if let Some(drift) = document.drift {
        text.push_str(&format!(
            "drift: +{} -{} ~{}\n",
            drift.added.len(),
            drift.removed.len(),
            drift.changed.len()
        ));
        for key in &drift.added {
            text.push_str(&format!("added: {key}\n"));
        }
        for key in &drift.removed {
            text.push_str(&format!("removed: {key}\n"));
        }
        for key in &drift.changed {
            text.push_str(&format!("changed: {key}\n"));
        }
    }
    if let Some(note) = document.note {
        text.push_str(&format!("note: {note}\n"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use oxidian_core::{Protocol, Severity};
    use uuid::Uuid;

    fn finding(cve: &str, asset: &str, port: u16) -> Finding {
        Finding {
            id: Uuid::nil(),
            cve_id: cve.to_owned(),
            asset_name: asset.to_owned(),
            address: Some("192.0.2.10".parse().unwrap()),
            port,
            protocol: Protocol::Tcp,
            product: "nginx".to_owned(),
            version: "1.24.0".to_owned(),
            severity: Severity::High,
            kev: false,
            epss: None,
            cvss: Some(7.5),
            rank_score: 7.5,
            summary: "fixture".to_owned(),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn snapshot_round_trip_preserves_drift() {
        let dir = std::env::temp_dir().join(format!(
            "oxidian-report-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let previous = vec![finding("CVE-2099-9001", "www.example.com", 443)];
        store_snapshot(&dir, &previous).unwrap();
        let loaded = load_snapshot(&dir).unwrap();
        let current = vec![finding("CVE-2099-9002", "www.example.com", 80)];
        let drift = diff_findings(&loaded, &current);
        assert_eq!(drift.removed.len(), 1);
        assert_eq!(drift.added.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn text_report_lists_drift_keys() {
        let findings = vec![finding("CVE-2099-9001", "www.example.com", 443)];
        let drift = diff_findings(&[], &findings);
        let document = Document {
            project: "lab",
            inventory: "loaded",
            findings: &findings,
            dropped_out_of_scope: 1,
            drift: Some(&drift),
            note: None,
        };
        let text = render_text(&document);
        assert!(text.contains("project: lab"));
        assert!(text.contains("CVE-2099-9001 www.example.com tcp/443 nginx 1.24.0 high"));
        assert!(text.contains("drift: +1 -0 ~0"));
        assert!(text.contains("dropped_out_of_scope: 1"));
    }

    #[test]
    fn out_of_scope_findings_are_dropped() {
        let config =
            oxidian_core::Config::parse(include_str!("../../../examples/lab.toml")).unwrap();
        let policy = config.scope().unwrap();
        let rows = vec![
            finding("CVE-2099-9001", "www.example.com", 443),
            finding("CVE-2099-9002", "evil.test", 443),
        ];
        let (kept, dropped) = select_in_scope(&policy, rows);
        assert_eq!(kept.len(), 1);
        assert_eq!(dropped, 1);
        assert_eq!(kept[0].cve_id, "CVE-2099-9001");
    }
}
