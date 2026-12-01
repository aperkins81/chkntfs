//! Best-effort drive health via external `smartctl` (v0.17).
//!
//! No Cargo dependency — if `smartctl` is missing or fails, callers get
//! `None` and continue. Never an error for `info` / `check` / TUI.

use std::path::Path;
use std::process::Command;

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
/// tool is missing, the device is unsupported, or parsing fails.
pub fn probe(path: &Path) -> Option<DriveHealth> {
    let output = Command::new("smartctl")
        .args(["-j", "-H", "-A"])
        .arg(path)
        .output()
        .ok()?;
    // smartctl uses non-zero exit for many "still usable" conditions; parse
    // stdout regardless when it looks like JSON.
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stdout.trim_start().starts_with('{') {
        return None;
    }
    parse_smartctl_json(&stdout)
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
}
