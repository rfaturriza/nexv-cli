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
