//! Cases: evidence from anywhere, copied into the store, hashed while it is copied, made
//! read-only and mounted at `/evidence` in the investigation strata.
//!
//! A case lives under `cases/<id>/`: `evidence/<item>` holds one directory or file per item and
//! `case.json` lists the items with their digests. Items are copied, never linked, so changing
//! the original afterwards cannot change the evidence. A copy lands under a temporary name and
//! appears under its own name only once it is complete and read-only.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use cleanroom_proto::{Digest, EvidenceItem, EvidenceKind, Timestamp};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use walkdir::WalkDir;

use crate::seal::{self, Seal};

/// Longest item name.
const NAME_MAX: usize = 64;
/// Longest case title.
pub(crate) const TITLE_MAX: usize = 200;
/// Bytes read per step while copying.
const CHUNK: usize = 1 << 20;
/// Bytes read to recognize what an item is.
const SNIFF: usize = 4096;

/// The case evidence is being added to and investigated.
#[derive(Debug)]
pub(crate) struct OpenCase {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) opened_at: Timestamp,
    /// `cases/<id>`.
    pub(crate) dir: PathBuf,
    pub(crate) items: Vec<EvidenceItem>,
    /// The agent team was started on it.
    pub(crate) started: bool,
    /// The latest evidence seal and its receipt: per-command checks compare against it, so each
    /// change is announced once.
    pub(crate) seal: Option<(Seal, u64)>,
    /// The seal over everything a human (or the scenario) put into the case, and its receipt:
    /// `verify_log` always compares against it, so a later reseal never hides a change.
    pub(crate) intake_seal: Option<(Seal, u64)>,
    /// An item is being copied in: the per-command check waits until it is sealed.
    pub(crate) adding: bool,
}

impl OpenCase {
    /// A case with no evidence yet.
    pub(crate) fn new(id: String, title: String, opened_at: Timestamp, dir: PathBuf) -> Self {
        Self {
            id,
            title,
            opened_at,
            dir,
            items: Vec::new(),
            started: false,
            seal: None,
            intake_seal: None,
            adding: false,
        }
    }

    /// `cases/<id>/evidence`, mounted at `/evidence`.
    pub(crate) fn evidence(&self) -> PathBuf {
        evidence_dir(&self.dir)
    }

    /// Write `case.json`.
    ///
    /// # Errors
    /// Fails if the file cannot be written.
    pub(crate) fn write_manifest(&self) -> Result<()> {
        #[derive(Serialize)]
        struct Manifest<'a> {
            id: &'a str,
            title: &'a str,
            opened_at: &'a str,
            items: &'a [EvidenceItem],
        }
        let path = self.dir.join("case.json");
        let text = serde_json::to_string_pretty(&Manifest {
            id: &self.id,
            title: &self.title,
            opened_at: &self.opened_at,
            items: &self.items,
        })
        .context("cannot encode case.json")?;
        fs::write(&path, text + "\n").with_context(|| format!("cannot write {}", path.display()))
    }

    /// The brief the agent team starts from: the evidence and nothing else about the case,
    /// plus anything the commander wrote.
    pub(crate) fn brief(&self, from_commander: Option<&str>) -> String {
        let items: Vec<String> = self
            .items
            .iter()
            .map(|item| {
                let files = if item.kind == EvidenceKind::Directory {
                    format!(", {} files", item.files)
                } else {
                    String::new()
                };
                format!(
                    "{}/{} ({}, {}{files}, {})",
                    crate::strata::EVIDENCE,
                    item.name,
                    kind_label(item.kind),
                    size_label(item.bytes),
                    item.digest
                )
            })
            .collect();
        let commander = from_commander
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map_or_else(String::new, |text| format!(" The commander adds: {text}"));
        format!(
            "Case {}: {}. Evidence, read-only in your stratum: {}. Nothing else about this case is \
             known yet. Establish what happened from the evidence, and cite the evidence path for \
             every finding.{commander}",
            self.id,
            self.title,
            items.join("; ")
        )
    }
}

/// `<case dir>/evidence`.
pub(crate) fn evidence_dir(case_dir: &Path) -> PathBuf {
    case_dir.join("evidence")
}

/// Why `name` is not a usable item name, if it is not: 1 to 64 of letters, digits, `.`, `_` and
/// `-`, not starting with `.`.
pub(crate) fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(format!("an evidence name has 1 to {NAME_MAX} characters"));
    }
    if name.starts_with('.') {
        return Err(format!("evidence name {name} may not start with ."));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "evidence name {name} may only hold letters, digits, ., _ and -"
        ));
    }
    Ok(())
}

/// An item name from a path's last component: other characters become `-`, a leading `.` is
/// dropped, and it is cut to 64 characters.
pub(crate) fn default_name(path: &Path) -> Option<String> {
    let last = path.file_name()?.to_string_lossy();
    let name: String = last
        .trim_start_matches('.')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(NAME_MAX)
        .collect();
    (!name.is_empty()).then_some(name)
}

/// Copy `source` (a file or a directory) to `staging`, hashing every file on the way, move the
/// copy to `target` and make it read-only. `staging` must be on the same filesystem as
/// `target` and outside the evidence, so a copy in progress never shows under `/evidence`.
/// Returns the item (named `name`) and every copied file with its hash, relative to `target`'s
/// parent, for the seal.
///
/// # Errors
/// Fails if `source` is not a file or directory, `target` exists, or a copy fails; a failed
/// copy leaves nothing behind.
pub(crate) fn ingest(
    source: &Path,
    staging: &Path,
    target: &Path,
    name: &str,
) -> Result<(EvidenceItem, Vec<(String, Digest)>)> {
    if fs::symlink_metadata(target).is_ok() {
        bail!("{name} is already in the case");
    }
    let meta =
        fs::metadata(source).with_context(|| format!("cannot read {}", source.display()))?;
    remove_any(staging)?;
    let copied = if meta.is_file() {
        copy_file(source, staging).and_then(|(digest, bytes)| {
            Ok(Copied {
                files: vec![(String::new(), digest.clone())],
                bytes,
                digest,
                kind: sniff(staging, source)?,
                skipped: 0,
            })
        })
    } else if meta.is_dir() {
        copy_dir(source, staging)
    } else {
        bail!("{} is neither a file nor a directory", source.display());
    };
    let moved = copied.and_then(|copied| {
        fs::rename(staging, target)
            .with_context(|| format!("cannot move the copy into {}", target.display()))?;
        Ok(copied)
    });
    let copied = match moved.and_then(|copied| lock_down(target).map(|()| copied)) {
        Ok(copied) => copied,
        Err(error) => {
            drop(remove_any(staging));
            drop(remove_any(target));
            return Err(error);
        }
    };
    let count = u64::try_from(copied.files.len()).unwrap_or(u64::MAX);
    let files = copied
        .files
        .into_iter()
        .map(|(relative, digest)| {
            let path = if relative.is_empty() {
                name.to_owned()
            } else {
                format!("{name}/{relative}")
            };
            (path, digest)
        })
        .collect();
    let item = EvidenceItem {
        name: name.to_owned(),
        kind: copied.kind,
        bytes: copied.bytes,
        files: count,
        digest: copied.digest,
        skipped: copied.skipped,
    };
    Ok((item, files))
}

/// What one copy produced.
struct Copied {
    /// `(path relative to the copy, hash)`; one entry with an empty path for a single file.
    files: Vec<(String, Digest)>,
    bytes: u64,
    digest: Digest,
    kind: EvidenceKind,
    skipped: u64,
}

/// Copy one file to a new `target`, hashing it; returns its hash and length.
///
/// # Errors
/// Fails if either file cannot be used.
fn copy_file(source: &Path, target: &Path) -> Result<(Digest, u64)> {
    let mut from =
        File::open(source).with_context(|| format!("cannot open {}", source.display()))?;
    let mut to = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .with_context(|| format!("cannot create {}", target.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; CHUNK];
    let mut bytes = 0_u64;
    loop {
        let read = from
            .read(&mut buffer)
            .with_context(|| format!("cannot read {}", source.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        to.write_all(&buffer[..read])
            .with_context(|| format!("cannot write {}", target.display()))?;
        bytes += read as u64;
    }
    to.sync_all()
        .with_context(|| format!("cannot flush {}", target.display()))?;
    Ok((format!("sha256:{}", hex::encode(hasher.finalize())), bytes))
}

/// Copy the directories and regular files under `source` into a new `target`, hashing every
/// file. Symlinks and special files are counted and left out.
///
/// # Errors
/// Fails if an entry cannot be read or written.
fn copy_dir(source: &Path, target: &Path) -> Result<Copied> {
    fs::create_dir(target).with_context(|| format!("cannot create {}", target.display()))?;
    let mut files = Vec::new();
    let mut bytes = 0_u64;
    let mut skipped = 0_u64;
    for entry in WalkDir::new(source)
        .min_depth(1)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry.with_context(|| format!("cannot walk {}", source.display()))?;
        let relative = entry
            .path()
            .strip_prefix(source)
            .unwrap_or_else(|_| entry.path());
        let to = target.join(relative);
        let file_type = entry.file_type();
        if file_type.is_dir() {
            fs::create_dir(&to).with_context(|| format!("cannot create {}", to.display()))?;
        } else if file_type.is_file() {
            let (digest, len) = copy_file(entry.path(), &to)?;
            bytes += len;
            files.push((relative.to_string_lossy().into_owned(), digest));
        } else {
            skipped += 1;
        }
    }
    let digest = seal::manifest_digest(files.iter().map(|(path, digest)| (path, digest)));
    Ok(Copied {
        files,
        bytes,
        digest,
        kind: EvidenceKind::Directory,
        skipped,
    })
}

/// Make everything under `path` read-only: files 0444, directories 0555 (after their contents).
///
/// # Errors
/// Fails if a mode cannot be set.
fn lock_down(path: &Path) -> Result<()> {
    for entry in WalkDir::new(path).contents_first(true) {
        let entry = entry.with_context(|| format!("cannot walk {}", path.display()))?;
        let mode = if entry.file_type().is_dir() { 0o555 } else { 0o444 };
        fs::set_permissions(entry.path(), fs::Permissions::from_mode(mode))
            .with_context(|| format!("cannot make {} read-only", entry.path().display()))?;
    }
    Ok(())
}

/// Remove a file or a directory tree, making it writable first.
///
/// # Errors
/// Fails if it exists and cannot be removed.
fn remove_any(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("cannot inspect {}", path.display())),
    };
    if meta.is_dir() {
        for entry in WalkDir::new(path).into_iter().flatten() {
            if entry.file_type().is_dir() {
                drop(fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700)));
            }
        }
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
    .with_context(|| format!("cannot remove {}", path.display()))
}

/// What the file at `path` is, from its first bytes and, for headerless memory, the extension
/// of `named` (its original name).
///
/// # Errors
/// Fails if the file cannot be read.
fn sniff(path: &Path, named: &Path) -> Result<EvidenceKind> {
    let mut head = Vec::with_capacity(SNIFF);
    File::open(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .take(SNIFF as u64)
        .read_to_end(&mut head)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let extension = named
        .extension()
        .map(|ext| ext.to_string_lossy().to_ascii_lowercase());
    Ok(kind_of(&head, extension.as_deref()))
}

/// What bytes starting with `head` are; `extension` (lowercase) only decides headerless memory.
pub(crate) fn kind_of(head: &[u8], extension: Option<&str>) -> EvidenceKind {
    let at = |offset: usize, magic: &[u8]| head.get(offset..offset + magic.len()) == Some(magic);
    let magic: [(&[u8], EvidenceKind); 22] = [
        (b"EVF\x09\x0d\x0a\xff\x00", EvidenceKind::E01Image),
        (b"EVF2\x0d\x0a\x81\x00", EvidenceKind::E01Image),
        (b"QFI\xfb", EvidenceKind::Qcow2Image),
        (b"KDMV", EvidenceKind::VmdkImage),
        (b"# Disk DescriptorFile", EvidenceKind::VmdkImage),
        (b"vhdxfile", EvidenceKind::VhdxImage),
        (b"EMiL", EvidenceKind::LimeMemory),
        (b"PAGEDU64", EvidenceKind::WindowsCrashDump),
        (b"PAGEDUMP", EvidenceKind::WindowsCrashDump),
        (b"HIBR", EvidenceKind::WindowsHibernation),
        (b"hibr", EvidenceKind::WindowsHibernation),
        (b"\xd4\xc3\xb2\xa1", EvidenceKind::Pcap),
        (b"\xa1\xb2\xc3\xd4", EvidenceKind::Pcap),
        (b"\x4d\x3c\xb2\xa1", EvidenceKind::Pcap),
        (b"\xa1\xb2\x3c\x4d", EvidenceKind::Pcap),
        (b"\x0a\x0d\x0d\x0a", EvidenceKind::Pcapng),
        (b"ElfFile\x00", EvidenceKind::Evtx),
        (b"PK\x03\x04", EvidenceKind::Zip),
        (b"7z\xbc\xaf\x27\x1c", EvidenceKind::SevenZip),
        (b"\x1f\x8b", EvidenceKind::Gzip),
        (b"\xfd7zXZ\x00", EvidenceKind::Xz),
        (b"\x28\xb5\x2f\xfd", EvidenceKind::Zstd),
    ];
    if let Some((_, kind)) = magic.iter().find(|(bytes, _)| at(0, bytes)) {
        return *kind;
    }
    // ELF type 4 is a core file (little-endian e_type at offset 16).
    if at(0, b"\x7fELF") {
        return if head.get(16..18) == Some(&[4, 0]) {
            EvidenceKind::ElfCore
        } else {
            EvidenceKind::Unknown
        };
    }
    if at(257, b"ustar") {
        return EvidenceKind::Tar;
    }
    if at(512, b"EFI PART") || at(510, b"\x55\xaa") {
        return EvidenceKind::RawDiskImage;
    }
    if matches!(extension, Some("mem" | "vmem")) {
        return EvidenceKind::RawMemory;
    }
    if !head.is_empty() && !head.contains(&0) && text_prefix(head) {
        return EvidenceKind::Text;
    }
    EvidenceKind::Unknown
}

/// Whether `head` is UTF-8, allowing a character cut off at the end.
fn text_prefix(head: &[u8]) -> bool {
    match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(error) => error.error_len().is_none() && head.len() == SNIFF,
    }
}

/// How an item kind reads in a brief.
pub(crate) const fn kind_label(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::E01Image => "E01 disk image",
        EvidenceKind::RawDiskImage => "raw disk image",
        EvidenceKind::Qcow2Image => "qcow2 disk image",
        EvidenceKind::VmdkImage => "VMDK disk image",
        EvidenceKind::VhdxImage => "VHDX disk image",
        EvidenceKind::LimeMemory => "LiME memory capture",
        EvidenceKind::ElfCore => "ELF core (memory)",
        EvidenceKind::WindowsCrashDump => "Windows crash dump",
        EvidenceKind::WindowsHibernation => "Windows hibernation file",
        EvidenceKind::RawMemory => "raw memory capture (by its name)",
        EvidenceKind::Pcap => "pcap capture",
        EvidenceKind::Pcapng => "pcapng capture",
        EvidenceKind::Evtx => "Windows event log",
        EvidenceKind::Zip => "zip archive",
        EvidenceKind::SevenZip => "7z archive",
        EvidenceKind::Gzip => "gzip file",
        EvidenceKind::Xz => "xz file",
        EvidenceKind::Zstd => "zstd file",
        EvidenceKind::Tar => "tar archive",
        EvidenceKind::Text => "text",
        EvidenceKind::Directory => "directory",
        EvidenceKind::Unknown => "unrecognized binary",
    }
}

/// A byte count for people: `512 B`, `1.5 KiB`, `20.3 GiB`.
pub(crate) fn size_label(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a size label has one decimal; precision past 2^53 bytes does not matter"
    )]
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    /// A scratch directory that removes itself.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("cleanroomd-case-{test}-{}", std::process::id()));
            drop(remove_any(&root));
            fs::create_dir_all(&root).expect("scratch");
            Self(root)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            drop(remove_any(&self.0));
        }
    }

    #[test]
    fn evidence_is_recognized_by_its_header_not_its_name() {
        let mut e01 = b"EVF\x09\x0d\x0a\xff\x00".to_vec();
        e01.resize(64, 0);
        assert_eq!(kind_of(&e01, Some("img")), EvidenceKind::E01Image);
        assert_eq!(kind_of(b"EMiL\x01\x00\x00\x00", None), EvidenceKind::LimeMemory);
        assert_eq!(kind_of(b"PAGEDU64rest", Some("txt")), EvidenceKind::WindowsCrashDump);
        assert_eq!(kind_of(b"ElfFile\x00\x00", None), EvidenceKind::Evtx);
        assert_eq!(kind_of(b"\x0a\x0d\x0d\x0a....", None), EvidenceKind::Pcapng);

        let mut core = b"\x7fELF\x02\x01\x01".to_vec();
        core.resize(18, 0);
        core[16] = 4;
        assert_eq!(kind_of(&core, None), EvidenceKind::ElfCore);
        core[16] = 2;
        assert_eq!(kind_of(&core, None), EvidenceKind::Unknown, "an executable is not memory");

        let mut mbr = vec![0_u8; 512];
        mbr[510] = 0x55;
        mbr[511] = 0xaa;
        assert_eq!(kind_of(&mbr, Some("raw")), EvidenceKind::RawDiskImage);

        let headerless = vec![0x41_u8, 0, 0x42, 0];
        assert_eq!(kind_of(&headerless, Some("vmem")), EvidenceKind::RawMemory);
        assert_eq!(kind_of(&headerless, Some("bin")), EvidenceKind::Unknown);
        assert_eq!(
            kind_of(b"Nov  8 03:01:02 acme-fs sshd[1]: Accepted\n", Some("log")),
            EvidenceKind::Text
        );
    }

    #[test]
    fn item_names_stay_inside_evidence() {
        assert!(check_name("dc01-memory.raw").is_ok());
        for bad in ["", "..", ".hidden", "a/b", "a b", &"x".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?} must be refused");
        }
        assert_eq!(
            default_name(Path::new("/cases/Szechuan Sauce/DC01 (memory).raw")).as_deref(),
            Some("DC01--memory-.raw")
        );
        assert_eq!(default_name(Path::new("/x/.bash_history")).as_deref(), Some("bash_history"));
        assert_eq!(default_name(Path::new("/")), None);
    }

    /// A file comes in byte for byte with the hash of what was read, read-only.
    #[test]
    fn a_file_is_copied_hashed_and_locked() {
        let scratch = Scratch::new("file");
        let source = scratch.0.join("capture.mem");
        fs::write(&source, [0x41, 0, 0x42, 0]).expect("source");
        let evidence = scratch.0.join("evidence");
        fs::create_dir(&evidence).expect("evidence");

        let (item, files) =
            ingest(&source, &scratch.0.join("incoming"), &evidence.join("memory"), "memory")
                .expect("ingest");

        assert_eq!(item.kind, EvidenceKind::RawMemory);
        assert_eq!((item.bytes, item.files), (4, 1));
        assert_eq!(item.digest, seal::hash_file(&source).expect("hash"));
        assert_eq!(files, vec![("memory".to_owned(), item.digest.clone())]);
        let copy = evidence.join("memory");
        assert_eq!(fs::read(&copy).expect("copy"), [0x41, 0, 0x42, 0]);
        assert!(fs::metadata(&copy).expect("meta").permissions().readonly());
        assert!(
            ingest(&source, &scratch.0.join("incoming"), &copy, "memory").is_err(),
            "a second item with the same name is refused"
        );
    }

    /// A directory comes in with every regular file, its symlinks counted and left out, and a
    /// manifest digest a seal of the copy agrees with.
    #[test]
    fn a_directory_is_copied_without_its_links() {
        let scratch = Scratch::new("dir");
        let source = scratch.0.join("triage");
        fs::create_dir_all(source.join("logs")).expect("source");
        fs::write(source.join("logs/auth.log"), "Accepted password\n").expect("log");
        fs::write(source.join("autoruns.csv"), "entry\n").expect("csv");
        symlink("/etc/shadow", source.join("shadow")).expect("link");
        let evidence = scratch.0.join("evidence");
        fs::create_dir(&evidence).expect("evidence");

        let (item, files) =
            ingest(&source, &scratch.0.join("incoming"), &evidence.join("triage"), "triage")
                .expect("ingest");

        assert_eq!(item.kind, EvidenceKind::Directory);
        assert_eq!((item.files, item.skipped), (2, 1));
        assert!(!evidence.join("triage/shadow").exists(), "links stay out");
        assert_eq!(
            files.iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>(),
            ["triage/autoruns.csv", "triage/logs/auth.log"]
        );
        assert_eq!(
            Seal::default()
                .with_files(&evidence, &files)
                .expect("join")
                .digest,
            seal::seal(&evidence).expect("seal").digest,
            "the seal of the case agrees with what was hashed during the copy"
        );
        assert!(
            fs::metadata(evidence.join("triage/logs"))
                .expect("meta")
                .permissions()
                .readonly()
        );
    }

    #[test]
    fn a_failed_copy_leaves_nothing_in_the_evidence() {
        let scratch = Scratch::new("failed");
        let evidence = scratch.0.join("evidence");
        fs::create_dir(&evidence).expect("evidence");
        let missing = scratch.0.join("missing");
        let staging = scratch.0.join("incoming");
        assert!(ingest(&missing, &staging, &evidence.join("missing"), "missing").is_err());
        assert!(!staging.exists(), "no partial copy is left");
        assert_eq!(fs::read_dir(&evidence).expect("list").count(), 0);
    }

    #[test]
    fn sizes_read_like_people_write_them() {
        assert_eq!(size_label(512), "512 B");
        assert_eq!(size_label(1536), "1.5 KiB");
        assert_eq!(size_label(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }
}
