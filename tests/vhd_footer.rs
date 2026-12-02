//! Fixed VHD payload: info and recover see the NTFS image, not the footer.
//! A dynamic footer prints the note and leaves the file size alone.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use chkntfs::disk::Disk;
use chkntfs::recover::discovery::discover_mft;
use chkntfs::recover::scan_ntfs_volumes;

const FOOTER_LEN: u64 = 512;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "chkntfs_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn footer(original: u64, disk_type: u32) -> [u8; 512] {
    let mut buf = [0u8; 512];
    buf[..8].copy_from_slice(b"conectix");
    buf[0x28..0x30].copy_from_slice(&original.to_be_bytes());
    buf[0x3C..0x40].copy_from_slice(&disk_type.to_be_bytes());
    buf
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_chkntfs"))
        .args(args)
        .output()
        .expect("spawn chkntfs")
}

fn tool(bin: &str, args: &[&str]) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run {bin}: {e}"));
    assert!(
        out.status.success(),
        "{bin} {args:?}\nstdout {}\nstderr {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn find_named(root: &Path, name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let path = ent.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|s| s.to_str()) == Some(name) {
                out.push(path);
            }
        }
    }
    out
}

#[test]
fn fixed_vhd_info_and_recover_use_the_ntfs_payload() {
    let dir = TempDir::new("fixed_vhd");
    let img = dir.0.join("vol.img");
    let file = File::create(&img).unwrap();
    file.set_len(8 * 1024 * 1024).unwrap();
    drop(file);
    tool(
        "mkntfs",
        &["-F", "-f", "-L", "vhdtest", img.to_str().unwrap()],
    );

    let hello = b"hello from fixed vhd\n";
    let src = dir.0.join("hello.txt");
    fs::write(&src, hello).unwrap();
    tool(
        "ntfscp",
        &[
            "-f",
            img.to_str().unwrap(),
            src.to_str().unwrap(),
            "hello.txt",
        ],
    );

    let payload = fs::metadata(&img).unwrap().len();
    {
        let mut out = OpenOptions::new().append(true).open(&img).unwrap();
        out.write_all(&footer(payload, 2)).unwrap();
    }
    assert_eq!(fs::metadata(&img).unwrap().len(), payload + FOOTER_LEN);

    let limited = Disk::open_ro_payload(&img).unwrap();
    assert_eq!(
        limited.size, payload,
        "footer is part of the file and not the payload"
    );
    let full = Disk::open_ro(&img).unwrap();
    assert_eq!(full.size, payload + FOOTER_LEN);

    let volumes = scan_ntfs_volumes(&limited).unwrap();
    assert!(
        volumes.iter().any(|c| c.offset == 0),
        "partition scan on the payload missed the NTFS volume: {volumes:?}"
    );
    discover_mft(&limited).expect("bootless discovery on the payload");

    let info = run(&["info", img.to_str().unwrap()]);
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(
        info.status.success(),
        "info failed\n{info_out}\n{}",
        String::from_utf8_lossy(&info.stderr)
    );
    assert!(
        info_out.contains("vhdtest") && info_out.contains("NTFS"),
        "info did not report the NTFS volume:\n{info_out}"
    );
    let note = format!("note: fixed VHD footer ignored ({payload} bytes of payload)");
    assert!(info_out.contains(&note), "missing {note}\n{info_out}");

    let recovered = dir.0.join("out");
    let rec = run(&[
        "recover",
        img.to_str().unwrap(),
        "--output",
        recovered.to_str().unwrap(),
    ]);
    assert!(
        rec.status.success(),
        "recover failed\n{}\n{}",
        String::from_utf8_lossy(&rec.stdout),
        String::from_utf8_lossy(&rec.stderr)
    );
    let rec_out = String::from_utf8_lossy(&rec.stdout);
    assert!(rec_out.contains(&note), "missing {note}\n{rec_out}");
    let found = find_named(&recovered, "hello.txt");
    assert_eq!(found.len(), 1, "hello.txt hits: {found:?}");
    assert_eq!(fs::read(&found[0]).unwrap(), hello);
}

#[test]
fn dynamic_vhd_prints_the_note_and_does_not_shrink() {
    let dir = TempDir::new("dyn_vhd");
    let payload_len = 2048u64;
    let mut bytes = vec![0xA5u8; payload_len as usize];
    bytes.extend_from_slice(&footer(payload_len, 3));
    let path = dir.0.join("dyn.vhd");
    fs::write(&path, &bytes).unwrap();

    let limited = Disk::open_ro_payload(&path).unwrap();
    assert_eq!(limited.size, bytes.len() as u64);

    let info = run(&["info", path.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&info.stdout);
    assert!(
        stdout.contains("note: dynamic or differencing VHD is not read"),
        "missing dynamic note\n{stdout}\n{}",
        String::from_utf8_lossy(&info.stderr)
    );
    assert!(
        !info.status.success(),
        "a non-NTFS dynamic footer must still fail the NTFS probe\n{stdout}"
    );
}
