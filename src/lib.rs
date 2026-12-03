pub mod storage;

use sha2::{Digest, Sha256};
use std::fmt::{Display, Formatter};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use anyhow::{Context, bail};
use std::fs::{DirEntry, ReadDir, read, symlink_metadata};
use std::fs::{read_dir, read_link};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use hex::FromHex;

/// File and directory names that are skipped everywhere in the tree.
///
/// Every name listed here is a blind spot: an attacker could hide content
/// under one of these names. Keep the list short and use exact names only.
const IGNORE_FILES: [&str; 1] = [".DS_Store"];

#[derive(Debug, Clone, Serialize, Deserialize)]
enum EntryKind {
    Directory(Vec<Node>),
    File,
    SymLink(PathBuf),
}

impl EntryKind {
    // Tags identify the kind of entry. They are written in front of every
    // hash input, so hashes of different kinds can never collide. This also
    // prevents second preimage attacks (a directory posing as a file or vice versa).
    //
    // Never change these values: every stored tree would then report changes
    // on the next comparison, although nothing has changed.
    const DIRECTORY_TAG: u8 = 0;
    const FILE_TAG: u8 = 1;
    const SYMLINK_TAG: u8 = 2;

    fn as_tag(&self) -> u8 {
        match self {
            Self::Directory(_) => Self::DIRECTORY_TAG,
            Self::File => Self::FILE_TAG,
            Self::SymLink(_) => Self::SYMLINK_TAG,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct HashValue([u8; 32]);

impl Display for HashValue {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for byte in &self.0 {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

impl Serialize for HashValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HashValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = <[u8; 32]>::from_hex(&s).map_err(serde::de::Error::custom)?;
        Ok(HashValue(bytes))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    name: String,
    kind: EntryKind,
    value_hash: HashValue,
}

/// Builds the Merkle tree for the given path.
///
/// Files and symlinks become leaves, directories become inner nodes whose
/// hash is derived from their children. The tree is built recursively,
/// so every directory hash is computed bottom-up from its children.
///
/// Symlinks are never followed: only the link target path is hashed,
/// not the content it points to.
pub fn create_node(file_path: &Path) -> anyhow::Result<Node> {
    // Check whether the current path is a symlink.
    // We will not follow its path, but we will build a hash value
    // like we do for normal files.
    let metadata = symlink_metadata(file_path)?;
    let name = create_name(file_path)?;

    let (kind, value_hash) = if metadata.is_file() {
        let file_content = read(file_path)?;
        (
            EntryKind::File,
            create_leaf_hash(EntryKind::FILE_TAG, &file_content),
        )
    } else if metadata.is_dir() {
        let children = read_children(read_dir(file_path)?)?;
        let hash = create_dir_hash(&children);
        (EntryKind::Directory(children), hash)
    } else if metadata.is_symlink() {
        let link = read_link(file_path)?;
        let hash = create_leaf_hash(EntryKind::SYMLINK_TAG, link.as_os_str().as_bytes());
        (EntryKind::SymLink(link), hash)
    } else {
        bail!(
            "unsupported entry type: {:?} for path: {}",
            metadata.file_type(),
            file_path.display()
        )
    };
    Ok(Node {
        name,
        kind,
        value_hash,
    })
}

fn read_children(children: ReadDir) -> anyhow::Result<Vec<Node>> {
    let mut entries = children.collect::<Result<Vec<DirEntry>, _>>()?;
    entries.retain(|entry| {
        let name = entry.file_name();
        IGNORE_FILES.iter().all(|to_ignore| *to_ignore != name)
    });

    // Sort by the raw bytes of the name, so the same directory yields
    // the same hash on every system.
    entries.sort_by_key(|entry| entry.file_name());

    let children_nodes = entries
        .into_iter()
        .map(|entry| create_node(&entry.path()))
        .collect::<Result<Vec<Node>, _>>()?;

    Ok(children_nodes)
}

/// Computes the hash of a directory from its (sorted) children:
///
///     H(DIRECTORY_TAG || for each child: tag || name length || name || child hash)
///
/// The name length (u64, big-endian) marks where a name ends, so different
/// name/hash combinations can never produce the same byte sequence.
/// The directory's own name is not part of its hash; it is included
/// one level up, in the parent's entry.
fn create_dir_hash(children: &[Node]) -> HashValue {
    let mut hasher = Sha256::new();
    hasher.update([EntryKind::DIRECTORY_TAG]);

    for child in children {
        hasher.update([child.kind.as_tag()]);
        hasher.update((child.name.len() as u64).to_be_bytes());
        hasher.update(child.name.as_bytes());
        hasher.update(child.value_hash.0);
    }

    let hash = hasher.finalize();
    HashValue(hash.into())
}

/// Hashes a leaf: H(tag || content).
/// For files the content is the file data, for symlinks the target path.
fn create_leaf_hash(tag: u8, content: &[u8]) -> HashValue {
    let mut hasher = Sha256::new();
    hasher.update([tag]);
    hasher.update(content);
    let hash = hasher.finalize();
    HashValue(hash.into())
}

/// Returns the last component of the path as a String.
/// Fails for paths without a name (like `/` or `..`) and for names
/// that are not valid UTF-8.
fn create_name(file_path: &Path) -> anyhow::Result<String> {
    let name = file_path
        .file_name()
        .with_context(|| format!("path has no file name: {}", file_path.display()))?
        .to_str()
        .with_context(|| format!("file name is not valid UTF-8: {}", file_path.display()))?
        .to_string();
    Ok(name)
}
