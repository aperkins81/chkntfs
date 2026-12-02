//! Best-effort drive health via external `smartctl` (v0.17).
//!
//! No Cargo dependency — if `smartctl` is missing or fails, callers get
//! `None` and continue. Never an error for `info` / `check` / TUI. The
//! distinct reason (binary missing, permission denied, non-zero exit,
//! unparseable JSON) is available via [`probe_detailed`].

use std::path::Path;
use std::process::Command;

/// Why a smartctl probe produced no health data. The failure modes are
/// kept distinct so callers (and tests) can tell "not installed" from
/// "not permitted" from "ran but unusable".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartctlFailure {
    /// `smartctl` binary is not installed (spawn failed with NotFound).
    Missing,
    /// The device could not be opened — permission denied (needs root).
    Permission,
    /// smartctl ran but exited non-zero without usable JSON output.
    Failed,
    /// Output looked like JSON but could not be parsed into [`DriveHealth`].
    Unparseable,
}

impl SmartctlFailure {
    /// User-facing explanation, one per distinct failure mode.
    pub fn as_str(self) -> &'static str {
        match self {
            SmartctlFailure::Missing => "smartctl is not installed",
            SmartctlFailure::Permission => {
                "permission denied reading the device (run as root / sudo)"
            }
            SmartctlFailure::Failed => "smartctl exited non-zero without usable output",
            SmartctlFailure::Unparseable => "smartctl output could not be parsed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overall {
    Good,
    Caution,
    Bad,
    Unknown,
}

impl Overall {
    pub fn as_str(self) -> &'static str {
        match self {
            Overall::Good => "good",
            Overall::Caution => "caution",
            Overall::Bad => "bad",
            Overall::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveHealth {
    pub model: Option<String>,
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub temperature_c: Option<i32>,
    pub overall: Overall,
}

/// Probe `path` with `smartctl -j -H -A <path>`. Returns `None` when the
/// tool is missing, the device is unsupported, or parsing fails — the
/// distinct reason is available via [`probe_detailed`].
pub fn probe(path: &Path) -> Option<DriveHealth> {
    probe_detailed(path).ok()
}

/// As [`probe`], but reports *which* smartctl failure mode occurred
/// instead of collapsing every failure to `None`.
pub fn probe_detailed(path: &Path) -> std::result::Result<DriveHealth, SmartctlFailure> {
    match Command::new("smartctl")
        .args(["-j", "-H", "-A"])
        .arg(path)
        .output()
    {
        Err(e) => Err(classify_spawn_err(&e)),
        Ok(out) => interpret_output(&String::from_utf8_lossy(&out.stdout), out.status.success()),
    }
}

/// Classify a smartctl spawn failure: binary missing (NotFound) vs
/// permission denied vs anything else.
fn classify_spawn_err(e: &std::io::Error) -> SmartctlFailure {
    match e.kind() {
        std::io::ErrorKind::NotFound => SmartctlFailure::Missing,
        std::io::ErrorKind::PermissionDenied => SmartctlFailure::Permission,
        _ => SmartctlFailure::Failed,
    }
}

/// Classify a completed smartctl run (pure, so it is unit-tested without
/// the binary): permission refusals inside the JSON report are detected so
/// a root hint can be shown; a non-zero exit without JSON is `Failed`;
/// JSON-looking output that will not parse is `Unparseable`. Usable JSON
/// is parsed regardless of the exit status (smartctl exits non-zero for
/// many still-readable conditions).
fn interpret_output(
    stdout: &str,
    exit_ok: bool,
) -> std::result::Result<DriveHealth, SmartctlFailure> {
    let text = stdout.trim_start();
    if !text.starts_with('{') {
        return Err(if exit_ok {
            SmartctlFailure::Unparseable
        } else {
            SmartctlFailure::Failed
        });
    }
    if stdout.to_lowercase().contains("permission denied") {
        return Err(SmartctlFailure::Permission);
    }
    parse_smartctl_json(stdout).ok_or(SmartctlFailure::Unparseable)
}

/// Parse a smartctl JSON document into [`DriveHealth`].
pub fn parse_smartctl_json(json: &str) -> Option<DriveHealth> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let model = v
        .pointer("/model_name")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());

    let mut reallocated = None;
    let mut pending = None;
    let mut temperature_c = None;

    if let Some(attrs) = v
        .pointer("/ata_smart_attributes/table")
        .and_then(|x| x.as_array())
    {
        for a in attrs {
            let id = a.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
            let raw = a
                .pointer("/raw/value")
                .and_then(|x| x.as_u64())
                .or_else(|| a.get("raw").and_then(|x| x.as_u64()));
            match id {
                5 => reallocated = raw,
                197 => pending = raw,
                194 => {
                    if let Some(r) = raw {
                        temperature_c = Some(r as i32);
                    }
                }
                _ => {}
            }
        }
    }
    // NVMe-style temperature
    if temperature_c.is_none() {
        temperature_c = v
            .pointer("/temperature/current")
            .and_then(|x| x.as_i64())
            .map(|t| t as i32);
    }

    let passed = v
        .pointer("/smart_status/passed")
        .and_then(|x| x.as_bool());
    let overall = match passed {
        Some(true) => {
            if reallocated.unwrap_or(0) > 0 || pending.unwrap_or(0) > 0 {
                Overall::Caution
            } else {
                Overall::Good
            }
        }
        Some(false) => Overall::Bad,
        None => {
            if pending.unwrap_or(0) > 0 || reallocated.unwrap_or(0) > 100 {
                Overall::Caution
            } else {
                Overall::Unknown
            }
        }
    };

    Some(DriveHealth {
        model,
        reallocated,
        pending,
        temperature_c,
        overall,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "model_name": "Example HDD",
      "smart_status": { "passed": true },
      "ata_smart_attributes": {
        "table": [
          { "id": 5, "name": "Reallocated_Sector_Ct", "raw": { "value": 0 } },
          { "id": 197, "name": "Current_Pending_Sector", "raw": { "value": 2 } },
          { "id": 194, "name": "Temperature_Celsius", "raw": { "value": 37 } }
        ]
      }
    }"#;

    #[test]
    fn parses_canned_smartctl_json() {
        let h = parse_smartctl_json(SAMPLE).expect("parse");
        assert_eq!(h.model.as_deref(), Some("Example HDD"));
        assert_eq!(h.reallocated, Some(0));
        assert_eq!(h.pending, Some(2));
        assert_eq!(h.temperature_c, Some(37));
        assert_eq!(h.overall, Overall::Caution);
    }

    #[test]
    fn failed_smart_status_is_bad() {
        let j = r#"{"smart_status":{"passed":false},"ata_smart_attributes":{"table":[]}}"#;
        let h = parse_smartctl_json(j).unwrap();
        assert_eq!(h.overall, Overall::Bad);
    }

    #[test]
    fn garbage_returns_none() {
        assert!(parse_smartctl_json("not json").is_none());
    }

    #[test]
    fn smartctl_failure_modes_are_distinct() {
        // Binary missing (ENOENT 2) vs spawn permission denied (EACCES 13)
        // vs any other spawn error.
        assert_eq!(
            classify_spawn_err(&std::io::Error::from_raw_os_error(2)),
            SmartctlFailure::Missing
        );
        assert_eq!(
            classify_spawn_err(&std::io::Error::from_raw_os_error(13)),
            SmartctlFailure::Permission
        );
        assert_eq!(
            classify_spawn_err(&std::io::Error::from_raw_os_error(5)),
            SmartctlFailure::Failed
        );
        // Each failure mode has its own user-facing message.
        let msgs = [
            SmartctlFailure::Missing.as_str(),
            SmartctlFailure::Permission.as_str(),
            SmartctlFailure::Failed.as_str(),
            SmartctlFailure::Unparseable.as_str(),
        ];
        assert_eq!(4, msgs.iter().collect::<std::collections::HashSet<_>>().len());
    }

    #[test]
    fn nonzero_exit_without_json_is_failed() {
        assert_eq!(
            interpret_output("smartctl 7.4 (build) — plain text diagnostics", false),
            Err(SmartctlFailure::Failed)
        );
    }

    #[test]
    fn unusable_json_output_is_unparseable() {
        // Zero exit, but no JSON at all.
        assert_eq!(
            interpret_output("not json at all", true),
            Err(SmartctlFailure::Unparseable)
        );
        // JSON-looking but broken.
        assert_eq!(
            interpret_output("{ broken json", true),
            Err(SmartctlFailure::Unparseable)
        );
    }

    #[test]
    fn permission_denied_report_is_permission() {
        // smartctl's own JSON when it cannot open the device (root needed).
        let j = r#"{"smartctl":{"exit_status":2,"messages":[{"string":"Smartctl open device: /dev/sda failed: Permission denied"}]}}"#;
        assert_eq!(interpret_output(j, false), Err(SmartctlFailure::Permission));
    }

    #[test]
    fn usable_json_is_parsed_regardless_of_exit_status() {
        assert_eq!(
            interpret_output(SAMPLE, true).map(|h| h.pending),
            Ok(Some(2))
        );
        // smartctl exits non-zero for many still-readable conditions: the
        // health data must still come through.
        assert_eq!(
            interpret_output(SAMPLE, false).map(|h| h.pending),
            Ok(Some(2))
        );
    }
}
