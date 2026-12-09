//! Append-only audit log for every tool call: JSONL, summaries only.
//!
//! Mirrors the clash-control-mcp rule: record what happened and how it
//! ended, never full raw payloads and never secrets (the bearer token is
//! never passed to tools, so it cannot appear here).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FIELD: usize = 200;

fn truncate(s: &str) -> String {
    if s.chars().count() <= MAX_FIELD {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX_FIELD).collect();
    out.push('…');
    out
}

#[derive(Debug, serde::Serialize)]
struct AuditEntry {
    ts_unix: u64,
    tool: String,
    args: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

/// Append-only JSONL audit log. Writes are best-effort: a logging failure
/// must never break a tool call, so errors are traced, not propagated.
pub struct AuditLog {
    path: PathBuf,
    file: Mutex<Option<std::fs::File>>,
}

impl AuditLog {
    pub fn new(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            file: Mutex::new(Some(file)),
        })
    }

    pub fn record(&self, tool: &str, args: &str, outcome: &str, detail: Option<&str>) {
        let ts_unix = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => 0,
        };
        let entry = AuditEntry {
            ts_unix,
            tool: tool.to_string(),
            args: truncate(args),
            outcome: truncate(outcome),
            detail: detail.map(truncate),
        };
        let mut line = match serde_json::to_string(&entry) {
            Ok(line) => line,
            Err(_) => return,
        };
        line.push('\n');
        let write_result = {
            let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_mut() {
                Some(file) => file.write_all(line.as_bytes()).and_then(|_| file.flush()),
                None => return,
            }
        };
        if let Err(e) = write_result {
            tracing::warn!(path = %self.path.display(), error = %e, "audit log write failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_jsonl_and_truncates() {
        let dir = std::env::temp_dir().join(format!("mcp-audit-test-{}", uuid::Uuid::new_v4().simple()));
        let path = dir.join("audit.jsonl");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let log = AuditLog::new(&path).expect("open");
        log.record("switch_mode", r#"{"mode":"global"}"#, "ok", None);
        let long = "x".repeat(500);
        log.record("big", &long, "error", Some("boom"));
        drop(log);

        let raw = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<_> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).expect("json");
        assert_eq!(first["tool"], "switch_mode");
        assert_eq!(first["outcome"], "ok");
        let second: serde_json::Value = serde_json::from_str(lines[1]).expect("json");
        assert!(second["args"].as_str().expect("str").chars().count() <= MAX_FIELD + 1);
        std::fs::remove_dir_all(&dir).ok();
    }
}
