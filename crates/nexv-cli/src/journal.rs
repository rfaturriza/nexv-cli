use crate::options::{AuditAction, Output};
use anyhow::Result;
use nexv_audit::{Audit, Filter, Format, export};
use std::io;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

fn timestamp(s: &str) -> Result<OffsetDateTime> {
    Ok(OffsetDateTime::parse(s, &Rfc3339)?)
}

pub fn show(journal: &mut Audit, action: AuditAction) -> Result<()> {
    let (records, checkpoints) = journal.verify_with_checkpoints()?;
    match action {
        AuditAction::Verify => println!(
            "Verified {} signed events ({} hybrid PQ checkpoints)",
            records.len(),
            checkpoints.len()
        ),
        AuditAction::Checkpoint => anyhow::bail!("checkpoint handled directly by CLI"),
        AuditAction::Log {
            project,
            environment,
            actor,
            variable,
            since,
            until,
            format,
        } => {
            let filter = Filter {
                project,
                environment,
                actor,
                variable,
                since: since.as_deref().map(timestamp).transpose()?,
                until: until.as_deref().map(timestamp).transpose()?,
            };
            let format = match format {
                Output::Text => Format::Text,
                Output::Jsonl => Format::Jsonl,
                Output::Sarif => Format::Sarif,
            };
            export(&records, &filter, &format, io::stdout().lock())?;
        }
    }
    Ok(())
}
