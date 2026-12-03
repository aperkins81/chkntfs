//! Resumable recover sessions (v0.12): `session.json` under `--output`.
//!
//! A session records which source and which selection-affecting options a
//! recover run used. On restart with the same source/options the manifest is
//! kept (append mode) and already-recovered files are skipped; any mismatch is
//! a hard error unless the user passes `--force-restart`.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context};
use serde::{Deserialize, Serialize};

use super::extract::RecoverOptions;
use super::manifest::MANIFEST_FILE;

pub const SESSION_FILE: &str = "session.json";
pub const SESSION_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverSession {
    pub version: u32,
    /// Device / image path the session was started against.
    pub source: PathBuf,
    pub source_size: u64,
    /// Canonical string of the selection-affecting options (see
    /// [`fingerprint`]); the output path is deliberately excluded.
    pub options_fingerprint: String,
    /// RFC 3339 UTC timestamps.
    pub started_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub last_phase: Option<String>,
    /// Drive-class label recorded by `chkntfs rescue` (`Stable`/`Degraded`/`Dying`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    /// Next cluster a stopped signature carve should scan. Absent, or `1`,
    /// means start at the beginning. `#[serde(default)]` keeps pre-v0.19
    /// session files loadable without a version bump.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carve_resume_lcn: Option<u64>,
    /// Per-signature file counters aligned with the carve signature table,
    /// captured together with [`Self::carve_resume_lcn`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carve_counters: Vec<u64>,
}

/// How a run relates to any prior session in the output directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStart {
    /// New session; any prior manifest was discarded.
    Fresh,
    /// Continuing a compatible prior session; manifest is kept.
    Resumed,
}

pub fn session_path(dir: &Path) -> PathBuf {
    dir.join(SESSION_FILE)
}

impl RecoverSession {
    pub fn new(source: &Path, source_size: u64, fingerprint: String) -> Self {
        let now = rfc3339_now();
        Self {
            version: SESSION_VERSION,
            source: source.to_path_buf(),
            source_size,
            options_fingerprint: fingerprint,
            started_at: now.clone(),
            updated_at: now,
            last_phase: None,
            probe: None,
            carve_resume_lcn: None,
            carve_counters: Vec::new(),
        }
    }

    /// Load a session file; `Ok(None)` when it does not exist.
    pub fn load(path: &Path) -> anyhow::Result<Option<Self>> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let s: Self = serde_json::from_str(&text).map_err(|e| {
            anyhow!(
                "{} is unreadable ({e}); pass --force-restart to discard it and start over",
                path.display()
            )
        })?;
        Ok(Some(s))
    }

    /// Atomic write (tmp + rename) so a crash never leaves a torn file.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let tmp = path.with_extension("json.tmp");
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    }
}

/// Stable string over the options that change *what* gets recovered.
///
/// Excluded on purpose: `output` (the session lives there), `rescue` and
/// `map` (I/O overlays; a v1 session must still resume), `dry_run`, `resume`,
/// `force_restart`.
pub fn fingerprint(opts: &RecoverOptions) -> String {
    fn opt<T: std::fmt::Display>(v: &Option<T>) -> String {
        v.as_ref().map_or_else(|| "-".to_string(), ToString::to_string)
    }
    let budget = if opts.fragmented {
        opt(&opts.fragmented_budget)
    } else {
        "-".to_string()
    };
    // `auto_fallback` is folded in as the union of modes the run may expand
    // to — concretely, as if `carve` were set (the fallback may enable the
    // contiguous signature carve after its tree pass). Transient fallback
    // state (whether the mft-carve fallback actually fired) is deliberately
    // NOT included, so a resumed --auto-fallback run always matches its own
    // session regardless of what happened at runtime.
    let carve = opts.carve || opts.auto_fallback;
    format!(
        "v1;deleted={};deleted_partial={};deleted_hints={};carve={};fragmented={};\
         fragmented_budget={};mft_carve={};hash={};max_size={};include={}",
        u8::from(opts.deleted),
        u8::from(opts.deleted_partial),
        u8::from(opts.deleted_hints),
        u8::from(carve),
        u8::from(opts.fragmented),
        budget,
        u8::from(opts.mft_carve),
        u8::from(opts.hash),
        opt(&opts.max_size),
        opt(&opts.include),
    )
}

/// Size of an image file or block device in bytes.
fn source_size(path: &Path) -> anyhow::Result<u64> {
    let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(f.seek(SeekFrom::End(0))?)
}

fn discard_manifest(dir: &Path) -> anyhow::Result<()> {
    match fs::remove_file(dir.join(MANIFEST_FILE)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Decide fresh vs resumed, validate a prior session, and (re)write
/// `session.json`. Must run before the manifest is opened.
///
/// `--dry-run` never touches session state.
pub fn begin(source: &Path, opts: &RecoverOptions) -> anyhow::Result<SessionStart> {
    if opts.dry_run {
        return Ok(SessionStart::Fresh);
    }
    fs::create_dir_all(&opts.output)?;
    let size = source_size(source)?;
    let fp = fingerprint(opts);
    let sp = session_path(&opts.output);

    let fresh = || -> anyhow::Result<SessionStart> {
        discard_manifest(&opts.output)?;
        RecoverSession::new(source, size, fp.clone()).save(&sp)?;
        Ok(SessionStart::Fresh)
    };

    if opts.force_restart || !opts.resume {
        return fresh();
    }
    let Some(mut prior) = RecoverSession::load(&sp)? else {
        // No session: a lone legacy manifest has unknown options, so it
        // cannot be trusted for skipping (previous behaviour: truncate).
        return fresh();
    };
    if prior.version != SESSION_VERSION {
        return Err(anyhow!(
            "{} has unsupported version {}; pass --force-restart to start over",
            sp.display(),
            prior.version
        ));
    }
    if prior.options_fingerprint != fp {
        return Err(anyhow!(
            "{} was created with different recover options\n{:<11}: {}\n{:<11}: {}\n\
             re-run with the original flags to resume, or pass --force-restart to discard \
             prior progress",
            sp.display(),
            "  previous",
            prior.options_fingerprint,
            "  current",
            fp
        ));
    }
    if prior.source_size != size {
        return Err(anyhow!(
            "{} was created for a {}-byte source but {} is {} bytes; \
             pass --force-restart to start over",
            sp.display(),
            prior.source_size,
            source.display(),
            size
        ));
    }
    if prior.source != source {
        eprintln!(
            "note: resuming session started on {} (now {})",
            prior.source.display(),
            source.display()
        );
        prior.source = source.to_path_buf();
    }
    prior.updated_at = rfc3339_now();
    prior.save(&sp)?;
    Ok(SessionStart::Resumed)
}

/// Best-effort `last_phase` / `updated_at` bump. No-op without a session file
/// (dry-run, or library callers that bypassed [`begin`]).
pub fn record_phase(opts: &RecoverOptions, phase: &str) {
    if opts.dry_run {
        return;
    }
    let sp = session_path(&opts.output);
    if let Ok(Some(mut s)) = RecoverSession::load(&sp) {
        s.last_phase = Some(phase.to_string());
        s.updated_at = rfc3339_now();
        let _ = s.save(&sp);
    }
}

/// Next signature-carve position. `lcn == 1` and empty counters mean a full
/// scan: no cursor, `--dry-run`, or no session file.
pub fn load_carve_cursor(opts: &RecoverOptions) -> (u64, Vec<u64>) {
    if opts.dry_run {
        return (1, Vec::new());
    }
    let Ok(Some(s)) = RecoverSession::load(&session_path(&opts.output)) else {
        return (1, Vec::new());
    };
    match s.carve_resume_lcn {
        Some(lcn) if lcn > 1 => (lcn, s.carve_counters),
        _ => (1, Vec::new()),
    }
}

/// Persist the next cluster a signature carve should scan, plus the
/// per-signature counters at that moment. No-op without a session file, on
/// `--dry-run`, or when `lcn <= 1` (the same as no cursor; does not wipe a
/// cursor already stored).
pub fn record_carve_cursor(opts: &RecoverOptions, lcn: u64, counters: &[u64]) {
    if opts.dry_run || lcn <= 1 {
        return;
    }
    let sp = session_path(&opts.output);
    if let Ok(Some(mut s)) = RecoverSession::load(&sp) {
        s.carve_resume_lcn = Some(lcn);
        s.carve_counters = counters.to_vec();
        s.updated_at = rfc3339_now();
        let _ = s.save(&sp);
    }
}

/// Drop a signature-carve cursor after the scan reaches the end of the volume.
/// No-op without a session file or on `--dry-run`.
pub fn clear_carve_cursor(opts: &RecoverOptions) {
    if opts.dry_run {
        return;
    }
    let sp = session_path(&opts.output);
    if let Ok(Some(mut s)) = RecoverSession::load(&sp) {
        if s.carve_resume_lcn.is_none() && s.carve_counters.is_empty() {
            return;
        }
        s.carve_resume_lcn = None;
        s.carve_counters.clear();
        s.updated_at = rfc3339_now();
        let _ = s.save(&sp);
    }
}

pub fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    rfc3339_from_unix(secs)
}

/// UTC `YYYY-MM-DDTHH:MM:SSZ` from unix seconds (civil-from-days algorithm).
pub fn rfc3339_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recover::manifest::ManifestWriter;

    fn base_opts(out: &Path) -> RecoverOptions {
        RecoverOptions {
            output: out.to_path_buf(),
            rescue: false,
            hash: false,
            include: None,
            max_size: None,
            deleted: false,
            deleted_partial: false,
            carve: false,
            fragmented: false,
            fragmented_budget: None,
            deleted_hints: false,
            mft_carve: false,
            auto_fallback: false,
            dry_run: false,
            adaptive: Default::default(),
            resume: true,
            force_restart: false,
            map: None,
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("chkntfs_session_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn src_file(dir: &Path, len: usize) -> PathBuf {
        let p = dir.join("src.img");
        fs::write(&p, vec![0u8; len]).unwrap();
        p
    }

    #[test]
    fn fingerprint_stable_and_option_sensitive() {
        let a = base_opts(Path::new("/tmp/a"));
        let mut b = base_opts(Path::new("/tmp/other-output"));
        assert_eq!(fingerprint(&a), fingerprint(&b), "output path excluded");
        b.rescue = true;
        b.dry_run = true;
        b.force_restart = true;
        assert_eq!(fingerprint(&a), fingerprint(&b), "io-strategy flags excluded");

        for mutate in [
            (|o: &mut RecoverOptions| o.deleted = true) as fn(&mut RecoverOptions),
            |o| o.deleted_partial = true,
            |o| o.deleted_hints = true,
            |o| o.carve = true,
            |o| o.mft_carve = true,
            |o| o.auto_fallback = true,
            |o| o.hash = true,
            |o| o.max_size = Some(10),
            |o| o.include = Some("*.jpg".into()),
        ] {
            let mut c = base_opts(Path::new("/tmp/a"));
            mutate(&mut c);
            assert_ne!(fingerprint(&a), fingerprint(&c));
        }
        // Budget only matters with --fragmented.
        let mut d = base_opts(Path::new("/tmp/a"));
        d.fragmented_budget = Some(8);
        assert_eq!(fingerprint(&a), fingerprint(&d));
        d.fragmented = true;
        assert_ne!(fingerprint(&a), fingerprint(&d));
    }

    #[test]
    fn session_serde_roundtrip() {
        let dir = tmp("serde");
        let sp = session_path(&dir);
        let mut s = RecoverSession::new(Path::new("/dev/sdx"), 4096, "fp".into());
        s.last_phase = Some("carve".into());
        s.carve_resume_lcn = Some(42);
        s.carve_counters = vec![1, 0, 3];
        s.save(&sp).unwrap();
        let back = RecoverSession::load(&sp).unwrap().unwrap();
        assert_eq!(s, back);
        assert_eq!(back.carve_resume_lcn, Some(42));
        assert_eq!(back.carve_counters, vec![1, 0, 3]);
        assert!(RecoverSession::load(&dir.join("nope.json")).unwrap().is_none());
        let json = fs::read_to_string(&sp).unwrap();
        assert!(json.contains("\"version\": 1"));
        assert!(json.contains("options_fingerprint"));
        fs::write(&sp, "{not json").unwrap();
        let err = RecoverSession::load(&sp).unwrap_err().to_string();
        assert!(err.contains("--force-restart"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fingerprint_folds_auto_fallback_into_carve() {
        // Union rule: an --auto-fallback run may expand to the contiguous
        // signature carve, so it fingerprints as if carve=true. Transient
        // fallback state is excluded, so a resumed auto-fallback run never
        // rejects its own session whether or not the fallback fired.
        let base = base_opts(Path::new("/tmp/a"));
        let mut auto = base_opts(Path::new("/tmp/a"));
        auto.auto_fallback = true;
        let mut carve = base_opts(Path::new("/tmp/a"));
        carve.carve = true;
        assert_ne!(fingerprint(&base), fingerprint(&auto));
        assert_eq!(
            fingerprint(&carve),
            fingerprint(&auto),
            "auto_fallback fingerprints as its carve expansion"
        );
        // Explicit --carve alongside --auto-fallback is the same union.
        let mut both = carve.clone();
        both.auto_fallback = true;
        assert_eq!(fingerprint(&both), fingerprint(&carve));
    }

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn begin_fresh_then_resume_keeps_manifest() {
        let dir = tmp("resume");
        let src = src_file(&dir, 1024);
        let out = dir.join("out");
        let opts = base_opts(&out);

        assert_eq!(begin(&src, &opts).unwrap(), SessionStart::Fresh);
        let first = RecoverSession::load(&session_path(&out)).unwrap().unwrap();
        assert_eq!(first.source_size, 1024);
        fs::write(out.join(MANIFEST_FILE), "keep me\n").unwrap();

        record_phase(&opts, "carve");
        assert_eq!(begin(&src, &opts).unwrap(), SessionStart::Resumed);
        let again = RecoverSession::load(&session_path(&out)).unwrap().unwrap();
        assert_eq!(again.started_at, first.started_at);
        assert_eq!(again.last_phase.as_deref(), Some("carve"));
        assert_eq!(fs::read_to_string(out.join(MANIFEST_FILE)).unwrap(), "keep me\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn begin_mismatch_errors_and_force_restart_clears() {
        let dir = tmp("force");
        let src = src_file(&dir, 1024);
        let out = dir.join("out");
        let opts = base_opts(&out);
        begin(&src, &opts).unwrap();
        fs::write(out.join(MANIFEST_FILE), "old\n").unwrap();

        let mut changed = base_opts(&out);
        changed.carve = true;
        let err = begin(&src, &changed).unwrap_err().to_string();
        assert!(err.contains("--force-restart"), "{err}");
        assert!(err.contains("carve=1"), "{err}");
        assert!(out.join(MANIFEST_FILE).exists(), "error must not destroy progress");

        // Size mismatch also refuses.
        let src2 = src_file(&dir, 2048);
        assert!(begin(&src2, &opts).is_err());

        changed.force_restart = true;
        assert_eq!(begin(&src, &changed).unwrap(), SessionStart::Fresh);
        assert!(!out.join(MANIFEST_FILE).exists());
        let s = RecoverSession::load(&session_path(&out)).unwrap().unwrap();
        assert_eq!(s.options_fingerprint, fingerprint(&changed));
        // And the new options now resume cleanly.
        let mut resumed = base_opts(&out);
        resumed.carve = true;
        assert_eq!(begin(&src, &resumed).unwrap(), SessionStart::Resumed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_manifest_without_session_starts_fresh_and_dry_run_is_inert() {
        let dir = tmp("legacy");
        let src = src_file(&dir, 512);
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join(MANIFEST_FILE), "legacy\n").unwrap();

        let mut dry = base_opts(&out);
        dry.dry_run = true;
        assert_eq!(begin(&src, &dry).unwrap(), SessionStart::Fresh);
        assert!(!session_path(&out).exists());
        assert!(out.join(MANIFEST_FILE).exists());

        assert_eq!(begin(&src, &base_opts(&out)).unwrap(), SessionStart::Fresh);
        assert!(!out.join(MANIFEST_FILE).exists());
        // Manifest writer in resume mode starts empty afterwards.
        let w = ManifestWriter::for_run(&out, 512, &base_opts(&out)).unwrap();
        assert_eq!(w.completed_len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_session_json_has_no_carve_cursor() {
        let dir = tmp("legacy-json");
        let sp = session_path(&dir);
        fs::write(
            &sp,
            r#"{
  "version": 1,
  "source": "/dev/sdx",
  "source_size": 4096,
  "options_fingerprint": "fp",
  "started_at": "1970-01-01T00:00:00Z",
  "updated_at": "1970-01-01T00:00:00Z",
  "last_phase": "carve"
}
"#,
        )
        .unwrap();
        let s = RecoverSession::load(&sp).unwrap().unwrap();
        assert_eq!(s.carve_resume_lcn, None);
        assert!(s.carve_counters.is_empty());
        assert_eq!(s.last_phase.as_deref(), Some("carve"));
        let opts = base_opts(&dir);
        assert_eq!(load_carve_cursor(&opts), (1, Vec::new()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn carve_cursor_records_and_clears_only_with_a_session() {
        let dir = tmp("cursor");
        let src = src_file(&dir, 1024);
        let out = dir.join("out");
        let opts = base_opts(&out);

        record_carve_cursor(&opts, 80, &[4]);
        assert!(RecoverSession::load(&session_path(&out)).unwrap().is_none());

        begin(&src, &opts).unwrap();
        record_carve_cursor(&opts, 1, &[9]);
        let fresh = RecoverSession::load(&session_path(&out)).unwrap().unwrap();
        assert_eq!(fresh.carve_resume_lcn, None);

        record_carve_cursor(&opts, 80, &[4, 1]);
        let saved = RecoverSession::load(&session_path(&out)).unwrap().unwrap();
        assert_eq!(saved.carve_resume_lcn, Some(80));
        assert_eq!(saved.carve_counters, vec![4, 1]);
        assert_eq!(load_carve_cursor(&opts), (80, vec![4, 1]));

        clear_carve_cursor(&opts);
        let cleared = RecoverSession::load(&session_path(&out)).unwrap().unwrap();
        assert_eq!(cleared.carve_resume_lcn, None);
        assert!(cleared.carve_counters.is_empty());
        assert_eq!(load_carve_cursor(&opts), (1, Vec::new()));

        let mut dry = base_opts(&out);
        dry.dry_run = true;
        record_carve_cursor(&dry, 90, &[7]);
        assert_eq!(
            RecoverSession::load(&session_path(&out))
                .unwrap()
                .unwrap()
                .carve_resume_lcn,
            None
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
