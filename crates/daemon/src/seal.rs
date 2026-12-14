//! Evidence seals: one digest over every file under the evidence root, and the per-file hashes
//! and metadata behind it.
//!
//! A full seal hashes every byte. Evidence can be many gigabytes (disk images, memory dumps), so
//! the check after each agent command uses [`reseal`]: a file whose device, inode, size, mtime
//! and ctime all match the previous seal keeps its hash, and only the others are hashed again.
//! Any write moves ctime, and only the kernel sets it. `verify_log` still hashes everything.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use cleanroom_proto::Digest;
use sha2::{Digest as _, Sha256};
use walkdir::WalkDir;

/// Bytes read per step while hashing.
const CHUNK: usize = 1 << 20;

/// What a file looked like when it was hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stat {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// One sealed file.
#[derive(Debug, Clone)]
struct Entry {
    digest: Digest,
    stat: Stat,
}

/// One digest over every evidence file, and the manifest behind it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seal {
    /// `sha256:` over the manifest, one `<path>\0<file hash>\n` line per file in path order.
    pub(crate) digest: Digest,
    /// Root-relative path → hash and metadata.
    files: BTreeMap<String, Entry>,
}

impl Seal {
    /// Files under the seal.
    pub(crate) fn len(&self) -> usize {
        self.files.len()
    }

    /// Every file whose bytes differ in `now`, in path order: `"<path> (changed|added|removed)"`.
    pub(crate) fn differences(&self, now: &Self) -> Vec<String> {
        let paths: BTreeSet<&String> = self.files.keys().chain(now.files.keys()).collect();
        paths
            .into_iter()
            .filter_map(|path| {
                let how = match (self.files.get(path), now.files.get(path)) {
                    (Some(sealed), Some(current)) if sealed.digest == current.digest => {
                        return None;
                    }
                    (Some(_), Some(_)) => "changed",
                    (Some(_), None) => "removed",
                    (None, Some(_)) => "added",
                    (None, None) => return None,
                };
                Some(format!("{path} ({how})"))
            })
            .collect()
    }

    /// This seal plus files that were just hashed under `root` (`(root-relative path, hash)`),
    /// so newly added evidence is not read twice.
    ///
    /// # Errors
    /// Fails if a file cannot be inspected.
    pub(crate) fn with_files(&self, root: &Path, added: &[(String, Digest)]) -> Result<Self> {
        let mut files = self.files.clone();
        for (relative, digest) in added {
            let path = root.join(relative);
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("cannot inspect {}", path.display()))?;
            files.insert(
                relative.clone(),
                Entry {
                    digest: digest.clone(),
                    stat: Stat::of(&meta),
                },
            );
        }
        Ok(Self::from_files(files))
    }

    fn from_files(files: BTreeMap<String, Entry>) -> Self {
        let digest = manifest_digest(files.iter().map(|(path, entry)| (path, &entry.digest)));
        Self { digest, files }
    }
}

/// `sha256:` over `<path>\0<hash>\n` lines, in the order given.
pub(crate) fn manifest_digest<'a>(lines: impl IntoIterator<Item = (&'a String, &'a Digest)>) -> Digest {
    let mut manifest = Sha256::new();
    for (path, digest) in lines {
        manifest.update(path.as_bytes());
        manifest.update(b"\0");
        manifest.update(digest.as_bytes());
        manifest.update(b"\n");
    }
    format!("sha256:{}", hex::encode(manifest.finalize()))
}

/// Seal everything under `root` by hashing every byte. A missing root seals as empty.
///
/// # Errors
/// Fails if the tree or a file cannot be read.
pub(crate) fn seal(root: &Path) -> Result<Seal> {
    reseal(root, &Seal::default())
}

/// Seal everything under `root`, keeping `previous`'s hash for any file whose metadata has not
/// changed since and hashing the rest.
///
/// # Errors
/// Fails if the tree or a file cannot be read.
pub(crate) fn reseal(root: &Path, previous: &Seal) -> Result<Seal> {
    let mut files = BTreeMap::new();
    for (relative, path) in files_under(root)? {
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        let stat = Stat::of(&meta);
        let digest = match previous.files.get(&relative) {
            Some(entry) if entry.stat == stat => entry.digest.clone(),
            _ => hash_file(&path)?,
        };
        files.insert(relative, Entry { digest, stat });
    }
    Ok(Seal::from_files(files))
}

/// `sha256:` of a file's bytes, read in chunks.
///
/// # Errors
/// Fails if the file cannot be read.
pub(crate) fn hash_file(path: &Path) -> Result<Digest> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; CHUNK];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Regular files under `root` as `(root-relative path, full path)`, in path order. Symlinks and
/// special files are skipped; a missing root has none.
///
/// # Errors
/// Fails if the tree cannot be walked.
pub(crate) fn files_under(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root).min_depth(1).sort_by_file_name() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error)
                if error.depth() == 0
                    && error.io_error().map(std::io::Error::kind) == Some(ErrorKind::NotFound) =>
            {
                return Ok(Vec::new());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot walk {}", root.display()));
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path())
            .to_string_lossy()
            .into_owned();
        files.push((relative, entry.path().to_owned()));
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch tree that removes itself.
    struct Tree(PathBuf);

    impl Tree {
        fn new(test: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("cleanroomd-seal-{test}-{}", std::process::id()));
            drop(fs::remove_dir_all(&root));
            for dir in ["acme-fs", "dropbox", "logs"] {
                fs::create_dir_all(root.join(dir)).expect("dir");
            }
            fs::write(root.join("acme-fs/payroll.csv"), "id,name\n1,a\n").expect("file");
            fs::write(root.join("acme-fs/vpn-credentials.txt"), "vpn\n").expect("file");
            fs::write(root.join("logs/auth.log"), "Accepted password for backup\n").expect("file");
            Self(root)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    /// The seal is one digest over every evidence file, so a single changed byte anywhere breaks
    /// it, and the manifest names the file.
    #[test]
    fn the_seal_names_every_evidence_file_that_changed() {
        let tree = Tree::new("names");
        let sealed = seal(&tree.0).expect("seal");
        assert_eq!(seal(&tree.0).expect("again").digest, sealed.digest);
        assert!(sealed.differences(&seal(&tree.0).expect("again")).is_empty());

        fs::write(tree.0.join("logs/auth.log"), "Accepted password for backup!\n").expect("edit");
        fs::write(tree.0.join("dropbox/loot.zip"), "zip").expect("add");
        fs::remove_file(tree.0.join("acme-fs/vpn-credentials.txt")).expect("remove");
        let now = seal(&tree.0).expect("reseal");

        assert_ne!(now.digest, sealed.digest);
        assert_eq!(
            sealed.differences(&now),
            vec![
                "acme-fs/vpn-credentials.txt (removed)".to_owned(),
                "dropbox/loot.zip (added)".to_owned(),
                "logs/auth.log (changed)".to_owned(),
            ]
        );
    }

    /// The fast check must still see a rewrite that keeps the size, and must agree with a full
    /// hash.
    #[test]
    fn a_same_size_rewrite_is_caught_by_the_fast_check() {
        let tree = Tree::new("fast");
        let sealed = seal(&tree.0).expect("seal");
        fs::write(tree.0.join("acme-fs/payroll.csv"), "id,name\n1,b\n").expect("same size");
        let fast = reseal(&tree.0, &sealed).expect("fast");
        assert_eq!(
            sealed.differences(&fast),
            vec!["acme-fs/payroll.csv (changed)".to_owned()]
        );
        assert_eq!(fast.digest, seal(&tree.0).expect("full").digest);
    }

    /// Evidence hashed while it was copied in joins the seal with the same digest a full seal
    /// would give.
    #[test]
    fn added_files_join_the_seal_without_a_second_read() {
        let tree = Tree::new("added");
        let before = seal(&tree.0).expect("seal");
        let path = tree.0.join("dropbox/new.bin");
        fs::write(&path, "new bytes").expect("add");
        let digest = hash_file(&path).expect("hash");
        let joined = before
            .with_files(&tree.0, &[("dropbox/new.bin".to_owned(), digest)])
            .expect("join");
        assert_eq!(joined.digest, seal(&tree.0).expect("full").digest);
    }

    #[test]
    fn a_missing_root_seals_as_empty() {
        let missing = std::env::temp_dir().join("cleanroomd-seal-missing-root-never-created");
        let sealed = seal(&missing).expect("empty");
        assert_eq!(sealed.len(), 0);
    }
}
