use super::Record;
use anyhow::Result;
use serde_json::json;
use std::io::Write;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Default)]
pub struct Filter {
    pub project: Option<String>,
    pub environment: Option<String>,
    pub actor: Option<String>,
    pub variable: Option<String>,
    pub since: Option<OffsetDateTime>,
    pub until: Option<OffsetDateTime>,
}

impl Filter {
    fn accepts(&self, row: &Record) -> Result<bool> {
        let e = &row.event;
        let instant = OffsetDateTime::parse(&e.timestamp, &Rfc3339)?;
        Ok(self.project.as_ref().is_none_or(|p| p == &e.project_id)
            && self
                .environment
                .as_ref()
                .is_none_or(|env| env == &e.environment)
            && self.actor.as_ref().is_none_or(|a| a == &e.actor_type)
            && self
                .variable
                .as_ref()
                .is_none_or(|v| e.variables.contains(v))
            && self.since.is_none_or(|start| instant >= start)
            && self.until.is_none_or(|end| instant <= end))
    }
}

pub enum Format {
    Text,
    Jsonl,
    Sarif,
}

/// # Errors
/// Propagates invalid timestamps and writer failures.
pub fn export(
    records: &[Record],
    filter: &Filter,
    format: &Format,
    mut out: impl Write,
) -> Result<()> {
    let mut results = Vec::new();
    for row in records {
        if !filter.accepts(row)? {
            continue;
        }
        let e = &row.event;
        match format {
            Format::Text=>writeln!(out,"{} {} {} {} {} {} {}",row.position,e.timestamp,e.project_id,e.environment,e.actor_type,e.operation,e.variables.join(","))?,
            Format::Jsonl=>{serde_json::to_writer(&mut out,row)?; writeln!(out)?;}
            Format::Sarif=>results.push(json!({
                "level":"note","ruleId":"NEXV001",
                "message":{"text":format!("{} requested {} in {}",e.actor_type,e.operation,e.environment)},
                "properties":{"event":row}
            })),
        }
    }
    if matches!(format, Format::Sarif) {
        serde_json::to_writer(
            &mut out,
            &json!({
                "version":"2.1.0",
                "runs":[{"tool":{"driver":{"name":"NEXV","rules":[{"id":"NEXV001","name":"SecretAccess"}]}},
                "results":results}]
            }),
        )?;
        writeln!(out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Event;

    fn sample_records() -> Vec<Record> {
        vec![
            Record {
                position: 1,
                event: Event {
                    timestamp: "2026-12-18T01:00:00Z".into(),
                    project_id: "proj-a".into(),
                    environment: "dev".into(),
                    operation: "set".into(),
                    actor_type: "human".into(),
                    device: "dev-1".into(),
                    pid: 10,
                    parents: vec![],
                    executable: None,
                    variables: vec!["API_KEY".into()],
                },
                prev_hash: "00".repeat(32),
                entry_hash: "11".repeat(32),
                signature: "aa".repeat(64),
            },
            Record {
                position: 2,
                event: Event {
                    timestamp: "2026-12-18T02:00:00Z".into(),
                    project_id: "proj-b".into(),
                    environment: "prod".into(),
                    operation: "run".into(),
                    actor_type: "ai_agent".into(),
                    device: "dev-1".into(),
                    pid: 20,
                    parents: vec![(1, "claude".into())],
                    executable: Some("cargo".into()),
                    variables: vec!["DB_PASS".into()],
                },
                prev_hash: "11".repeat(32),
                entry_hash: "22".repeat(32),
                signature: "bb".repeat(64),
            },
        ]
    }

    #[test]
    fn filter_and_export_formats_produce_expected_outputs() -> Result<()> {
        let records = sample_records();
        let filter = Filter {
            project: Some("proj-b".into()),
            environment: Some("prod".into()),
            actor: Some("ai_agent".into()),
            variable: Some("DB_PASS".into()),
            since: Some(OffsetDateTime::parse("2026-12-18T01:30:00Z", &Rfc3339)?),
            until: Some(OffsetDateTime::parse("2026-12-18T02:30:00Z", &Rfc3339)?),
        };

        let mut text = Vec::new();
        export(&records, &filter, &Format::Text, &mut text)?;
        let text_str = std::str::from_utf8(&text)?;
        assert!(text_str.contains("proj-b prod ai_agent run DB_PASS"));
        assert!(!text_str.contains("proj-a"));

        let mut jsonl = Vec::new();
        export(&records, &filter, &Format::Jsonl, &mut jsonl)?;
        assert_eq!(std::str::from_utf8(&jsonl)?.lines().count(), 1);

        let mut sarif = Vec::new();
        export(&records, &filter, &Format::Sarif, &mut sarif)?;
        let parsed: serde_json::Value = serde_json::from_slice(&sarif)?;
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(
            parsed["runs"][0]["results"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(parsed["runs"][0]["results"][0]["ruleId"], "NEXV001");
        Ok(())
    }
}
