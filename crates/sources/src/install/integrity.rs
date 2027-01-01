//! asar header integrity: the SHA-256 of the raw header JSON against the hash the app ships.
//! macOS: `ElectronAsarIntegrity` in `Contents/Info.plist`. Windows: resource `Integrity`/`ElectronAsar`
//! in the main exe. Linux: Electron has none. Whether Electron enforces it depends on a fuse, not read here.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use core_lib::apps::InstallKind;
use object::LittleEndian as LE;
use object::pe::{ImageNtHeaders32, ImageNtHeaders64, ImageResourceDataEntry};
use object::read::pe::{
    ImageNtHeaders, PeFile, ResourceDirectory, ResourceDirectoryEntryData, ResourceDirectoryTable,
    ResourceNameOrId,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::discover::{Install, read_capped};

const PLIST_CAP: u64 = 1 << 20;

/// One hash the app ships: archive path relative to the lookup base, algorithm, hex value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shipped {
    pub file: String,
    pub alg: String,
    pub hash: String,
}

/// The app's integrity table, or why there is none to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Table {
    /// `base` is what `file` is relative to; Windows compares names ignoring ASCII case, as Electron does.
    Shipped {
        entries: Vec<Shipped>,
        base: PathBuf,
        ignore_case: bool,
    },
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Match,
    Mismatch,
    /// No hash for this archive (needs Electron 16+ on macOS and 30+ on Windows).
    NotPresent,
}

impl State {
    pub fn text(&self) -> &'static str {
        match self {
            Self::Match => "header hash matches the hash the app ships",
            Self::Mismatch => "header hash does not match the hash the app ships",
            Self::NotPresent => "the app ships no hash for this archive",
        }
    }
}

/// Lowercase hex SHA-256 of the raw header JSON bytes, not re-serialized.
pub fn header_hash(raw_json: &[u8]) -> String {
    core_lib::store::hex(&Sha256::digest(raw_json))
}

/// Read the integrity table of an install.
pub fn table(install: &Install) -> Table {
    if install.kind == InstallKind::Bundle {
        let base = install.root.join("Contents");
        return match read_capped(&base.join("Info.plist"), PLIST_CAP).and_then(|b| from_plist(&b)) {
            Ok(entries) => Table::Shipped {
                entries,
                base,
                ignore_case: false,
            },
            Err(e) => Table::Unsupported(e),
        };
    }
    let Some(exe) = install.exe.as_deref() else {
        return Table::Unsupported(
            "main exe not found, so its integrity resource was not read".to_owned(),
        );
    };
    match exe_table(exe) {
        Ok(entries) => Table::Shipped {
            entries,
            base: exe.parent().map_or_else(PathBuf::new, Path::to_path_buf),
            ignore_case: true,
        },
        Err(e) => Table::Unsupported(e),
    }
}

fn exe_table(exe: &Path) -> Result<Vec<Shipped>, String> {
    let err = |e: std::io::Error| format!("{}: {e}", exe.display());
    let mut magic = [0u8; 4];
    std::fs::File::open(exe)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map_err(err)?;
    if magic == *b"\x7fELF" {
        return Err("not supported on Linux".to_owned());
    }
    if magic.get(..2) != Some(b"MZ".as_slice()) {
        return Err(format!("{}: main exe format not recognised", exe.display()));
    }
    let bytes = std::fs::read(exe).map_err(err)?;
    from_pe(&bytes).map_err(|e| format!("{}: {e}", exe.display()))
}

/// `ElectronAsarIntegrity` entries from an `Info.plist`; none when the key is absent.
pub fn from_plist(bytes: &[u8]) -> Result<Vec<Shipped>, String> {
    let value = plist::Value::from_reader(Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let Some(dict) = value
        .as_dictionary()
        .and_then(|d| d.get("ElectronAsarIntegrity"))
        .and_then(plist::Value::as_dictionary)
    else {
        return Ok(Vec::new());
    };
    Ok(dict
        .iter()
        .filter_map(|(file, v)| {
            let d = v.as_dictionary()?;
            Some(Shipped {
                file: file.clone(),
                alg: d.get("algorithm")?.as_string()?.to_owned(),
                hash: d.get("hash")?.as_string()?.to_owned(),
            })
        })
        .collect())
}

#[derive(Deserialize)]
struct PeEntry {
    file: String,
    alg: String,
    value: String,
}

/// The `Integrity`/`ElectronAsar` resource of a PE file; none when it is absent.
pub fn from_pe(bytes: &[u8]) -> Result<Vec<Shipped>, String> {
    let json = pe_resource::<ImageNtHeaders64>(bytes)
        .or_else(|_| pe_resource::<ImageNtHeaders32>(bytes))?;
    let Some(json) = json else {
        return Ok(Vec::new());
    };
    let list: Vec<PeEntry> = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    Ok(list
        .into_iter()
        .map(|e| Shipped {
            file: e.file,
            alg: e.alg,
            hash: e.value,
        })
        .collect())
}

fn pe_resource<Pe: ImageNtHeaders>(data: &[u8]) -> Result<Option<&[u8]>, String> {
    let pe = PeFile::<Pe>::parse(data).map_err(|e| e.to_string())?;
    let sections = pe.section_table();
    let Some(rsrc) = pe
        .data_directories()
        .resource_directory(data, &sections)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let Some(leaf) = find_integrity(rsrc)? else {
        return Ok(None);
    };
    let size = usize::try_from(leaf.size.get(LE)).map_err(|e| e.to_string())?;
    sections
        .pe_data_at(data, leaf.offset_to_data.get(LE))
        .and_then(|d| d.get(..size))
        .map(Some)
        .ok_or_else(|| "integrity resource runs past its section".to_owned())
}

/// Walk type `INTEGRITY`, name `ELECTRONASAR`, first language, comparing names ignoring ASCII case.
pub fn find_integrity(
    rsrc: ResourceDirectory<'_>,
) -> Result<Option<&ImageResourceDataEntry>, String> {
    let root = rsrc.root().map_err(|e| e.to_string())?;
    let Some(by_name) = named_table(rsrc, &root, "Integrity")? else {
        return Ok(None);
    };
    let Some(by_lang) = named_table(rsrc, &by_name, "ElectronAsar")? else {
        return Ok(None);
    };
    let Some(entry) = by_lang.entries.first() else {
        return Ok(None);
    };
    match entry.data(rsrc).map_err(|e| e.to_string())? {
        ResourceDirectoryEntryData::Data(leaf) => Ok(Some(leaf)),
        ResourceDirectoryEntryData::Table(_) => {
            Err("integrity resource tree is malformed".to_owned())
        }
    }
}

fn named_table<'d>(
    rsrc: ResourceDirectory<'d>,
    table: &ResourceDirectoryTable<'d>,
    want: &str,
) -> Result<Option<ResourceDirectoryTable<'d>>, String> {
    for e in table.entries {
        let ResourceNameOrId::Name(name) = e.name_or_id() else {
            continue;
        };
        if name
            .to_string_lossy(rsrc)
            .map_err(|e| e.to_string())?
            .eq_ignore_ascii_case(want)
        {
            return match e.data(rsrc).map_err(|e| e.to_string())? {
                ResourceDirectoryEntryData::Table(t) => Ok(Some(t)),
                ResourceDirectoryEntryData::Data(_) => {
                    Err("integrity resource tree is malformed".to_owned())
                }
            };
        }
    }
    Ok(None)
}

/// Compare one archive's header with the shipped table.
pub fn state(
    entries: &[Shipped],
    base: &Path,
    ignore_case: bool,
    archive: &Path,
    raw_json: &[u8],
) -> State {
    let norm = |s: &str| {
        let s = s.replace('\\', "/");
        if ignore_case {
            s.to_ascii_lowercase()
        } else {
            s
        }
    };
    let Ok(rel) = archive.strip_prefix(base) else {
        return State::NotPresent;
    };
    let rel = norm(&rel.to_string_lossy());
    let hit = entries
        .iter()
        .find(|e| norm(&e.file) == rel && e.alg.eq_ignore_ascii_case("SHA256"));
    match hit {
        Some(e) if e.hash.eq_ignore_ascii_case(&header_hash(raw_json)) => State::Match,
        Some(_) => State::Mismatch,
        None => State::NotPresent,
    }
}
