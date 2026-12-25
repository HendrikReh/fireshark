//! Security audit output using the MCP audit engine.

use std::path::Path;

use colored::Colorize;
use fireshark_backend::{VALID_PROFILES, index::Index};

use crate::color::terminal_text;
use crate::json::FindingJson;

pub fn run(
    path: &Path,
    max_packets: usize,
    json: bool,
    profile: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(p) = profile
        && !VALID_PROFILES.contains(&p)
    {
        return Err(format!(
            "unknown audit profile '{p}'; valid profiles: {}",
            VALID_PROFILES.join(", ")
        )
        .into());
    }

    let dir = tempfile::tempdir()?;
    let db = Index::build_with(
        &dir.path().join("audit.sqlite"),
        &[path.to_owned()],
        false,
        Some(max_packets),
        |_, _| {},
    )?;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut total = 0usize;
    if !json {
        outln!("Security Audit");
        outln!("{}", "\u{2500}".repeat(38));
    }
    db.visit_findings(0, profile, |finding| {
        total += 1;
        if json {
            let mut frames = Vec::new();
            for e in &finding.evidence {
                frames.extend(db.frame_numbers(0, &e.packet_indexes)?);
            }
            let evidence_count: usize = finding
                .evidence
                .iter()
                .map(|e| e.packet_indexes.len())
                .sum();
            let f = FindingJson {
                id: finding.id.clone(),
                severity: finding.severity.clone(),
                category: finding.category.clone(),
                title: finding.title.clone(),
                evidence_count,
                frame_numbers: frames,
                escalated: finding.escalated,
                notes: finding.notes.clone(),
            };
            outln!("{}", serde_json::to_string(&f)?);
            return Ok(true);
        }
        outln!();

        let severity_upper = finding.severity.to_uppercase();
        let severity_label = match severity_upper.as_str() {
            "HIGH" => format!("[{}]", severity_upper).red().to_string(),
            "MEDIUM" => format!("[{}]", severity_upper).yellow().to_string(),
            _ => format!("[{}]", severity_upper),
        };

        match severity_upper.as_str() {
            "HIGH" => high_count += 1,
            "MEDIUM" => medium_count += 1,
            "LOW" => low_count += 1,
            other => {
                errln!("warning: unrecognized severity {other:?}, counting as low");
                low_count += 1;
            }
        }

        let escalated_label = if finding.escalated {
            " [ESCALATED]".to_string()
        } else {
            String::new()
        };
        outln!(
            "{severity_label}{escalated_label} {}",
            terminal_text(&finding.title)
        );
        outln!("  {}", terminal_text(&finding.summary));

        if let Some(notes) = &finding.notes {
            outln!("  Notes: {}", terminal_text(notes));
        }

        for evidence in &finding.evidence {
            outln!("  Evidence: {} packets", evidence.packet_indexes.len());
        }
        Ok(true)
    })?;
    if json {
        return Ok(());
    }
    outln!();
    if total == 0 {
        outln!("No findings.");
        return Ok(());
    }
    let mut parts = Vec::new();
    if high_count > 0 {
        parts.push(format!("{high_count} high"));
    }
    if medium_count > 0 {
        parts.push(format!("{medium_count} medium"));
    }
    if low_count > 0 {
        parts.push(format!("{low_count} low"));
    }

    outln!("{} findings ({})", total, parts.join(", "));

    Ok(())
}
