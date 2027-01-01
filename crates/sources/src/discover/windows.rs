//! Windows version sources: the exe's VS_VERSIONINFO resource, the MSIX full name and AppxManifest.

use std::path::Path;

use object::LittleEndian as LE;
use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
use object::read::pe::{ImageNtHeaders, PeFile, ResourceDirectory, ResourceDirectoryEntryData};

use super::read_capped;

const RT_VERSION: u16 = 16;
const FIXED_SIGNATURE: u32 = 0xFEEF_04BD;

/// `ProductVersion` of the exe (what Electron's `app.getVersion()` returns), else VS_FIXEDFILEINFO.
pub fn exe_version(exe: &Path) -> Result<String, String> {
    let bytes = std::fs::read(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let info = version_resource::<ImageNtHeaders64>(&bytes)
        .or_else(|_| version_resource::<ImageNtHeaders32>(&bytes))
        .map_err(|e| format!("{}: {e}", exe.display()))?;
    product_version(info).map_err(|e| format!("{}: {e}", exe.display()))
}

/// The raw bytes of the first RT_VERSION resource (first name, first language).
fn version_resource<Pe: ImageNtHeaders>(data: &[u8]) -> Result<&[u8], String> {
    let pe = PeFile::<Pe>::parse(data).map_err(|e| e.to_string())?;
    let sections = pe.section_table();
    let rsrc = pe
        .data_directories()
        .resource_directory(data, &sections)
        .map_err(|e| e.to_string())?
        .ok_or("no resource section")?;
    let by_type = first_table(
        rsrc,
        rsrc.root().map_err(|e| e.to_string())?,
        Some(RT_VERSION),
    )?;
    let by_name = first_table(rsrc, by_type, None)?;
    let entry = by_name.entries.first().ok_or("empty version resource")?;
    let ResourceDirectoryEntryData::Data(leaf) = entry.data(rsrc).map_err(|e| e.to_string())?
    else {
        return Err("version resource is not a data entry".to_owned());
    };
    let size = usize::try_from(leaf.size.get(LE)).map_err(|e| e.to_string())?;
    sections
        .pe_data_at(data, leaf.offset_to_data.get(LE))
        .and_then(|d| d.get(..size))
        .ok_or_else(|| "version resource runs past its section".to_owned())
}

/// The table under the entry with `id` (or the first entry when `id` is None).
fn first_table<'d>(
    rsrc: ResourceDirectory<'d>,
    table: object::read::pe::ResourceDirectoryTable<'d>,
    id: Option<u16>,
) -> Result<object::read::pe::ResourceDirectoryTable<'d>, String> {
    let entry = table
        .entries
        .iter()
        .find(|e| id.is_none() || e.name_or_id().id() == id)
        .ok_or("no version resource")?;
    entry
        .data(rsrc)
        .map_err(|e| e.to_string())?
        .table()
        .ok_or_else(|| "version resource tree is malformed".to_owned())
}

struct Block<'a> {
    key: String,
    value: &'a [u8],
    is_text: bool,
    children: usize,
    end: usize,
}

fn align4(x: usize) -> usize {
    x.saturating_add(3) & !3
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([*b.first()?, *b.get(1)?]))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16_at(buf, at)?) | (u32::from(u16_at(buf, at + 2)?) << 16))
}

/// UTF-16 up to the first NUL or the end of `bytes`.
fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// One block: `wLength`, `wValueLength`, `wType`, NUL-terminated UTF-16 key, padding, value, padding, children.
fn block(buf: &[u8], start: usize) -> Result<Block<'_>, &'static str> {
    let len = usize::from(u16_at(buf, start).ok_or("block header truncated")?);
    let value_len = usize::from(u16_at(buf, start + 2).ok_or("block header truncated")?);
    let is_text = u16_at(buf, start + 4).ok_or("block header truncated")? == 1;
    let end = start.checked_add(len).ok_or("block too long")?;
    if len < 6 || end > buf.len() {
        return Err("block length out of range");
    }
    let mut pos = start + 6;
    let key_start = pos;
    while u16_at(buf, pos).ok_or("key not terminated")? != 0 {
        pos += 2;
        if pos >= end {
            return Err("key not terminated");
        }
    }
    let key = utf16(buf.get(key_start..pos).ok_or("key out of range")?);
    let value_start = align4(pos + 2).min(end);
    let value_bytes = if is_text { value_len * 2 } else { value_len };
    let value_end = value_start.saturating_add(value_bytes).min(end);
    Ok(Block {
        key,
        value: buf
            .get(value_start..value_end)
            .ok_or("value out of range")?,
        is_text,
        children: align4(value_end).min(end),
        end,
    })
}

fn children<'a>(buf: &'a [u8], parent: &Block<'_>) -> Vec<Block<'a>> {
    let mut out = Vec::new();
    let mut pos = parent.children;
    while pos + 6 <= parent.end {
        let Ok(child) = block(buf, pos) else { break };
        if child.end > parent.end {
            break;
        }
        pos = align4(child.end);
        out.push(child);
    }
    out
}

/// Parse VS_VERSIONINFO: `StringFileInfo` -> any table -> `ProductVersion`, else the fixed product version.
pub fn product_version(buf: &[u8]) -> Result<String, &'static str> {
    let root = block(buf, 0)?;
    if root.key != "VS_VERSION_INFO" {
        return Err("not a VS_VERSIONINFO block");
    }
    for sfi in children(buf, &root)
        .iter()
        .filter(|b| b.key == "StringFileInfo")
    {
        for table in children(buf, sfi) {
            for s in children(buf, &table) {
                if s.key == "ProductVersion" && s.is_text {
                    let v = utf16(s.value).trim().to_owned();
                    if !v.is_empty() {
                        return Ok(v);
                    }
                }
            }
        }
    }
    if u32_at(root.value, 0) != Some(FIXED_SIGNATURE) {
        return Err("no ProductVersion and VS_FIXEDFILEINFO signature is wrong");
    }
    let (ms, ls) = (
        u32_at(root.value, 16).ok_or("VS_FIXEDFILEINFO truncated")?,
        u32_at(root.value, 20).ok_or("VS_FIXEDFILEINFO truncated")?,
    );
    Ok(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xFFFF,
        ls >> 16,
        ls & 0xFFFF
    ))
}

/// `Claude_1.2.3.0_x64__pzs8sxrjxfjjc` -> `1.2.3.0`.
pub fn msix_version(full_name: &str) -> Option<String> {
    full_name
        .split('_')
        .nth(1)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// `Id` of the first `<Application>` in the package's AppxManifest.xml.
pub fn msix_app_id(package_root: &Path) -> Result<String, String> {
    let bytes = read_capped(&package_root.join("AppxManifest.xml"), 1 << 20)?;
    let text = String::from_utf8_lossy(&bytes);
    let tag = text
        .split("<Application ")
        .nth(1)
        .ok_or("no <Application> in AppxManifest.xml")?;
    let tag = tag.split('>').next().unwrap_or_default();
    tag.split_once(" Id=\"")
        .or_else(|| tag.strip_prefix("Id=\"").map(|r| ("", r)))
        .and_then(|(_, r)| r.split_once('"'))
        .map(|(id, _)| id.to_owned())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| "no Application Id in AppxManifest.xml".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn pad(v: &mut Vec<u8>) {
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
    }

    fn blk(key: &str, value: &[u8], text: bool, kids: &[Vec<u8>]) -> Vec<u8> {
        let mut v = vec![0, 0];
        let vlen = if text { value.len() / 2 } else { value.len() };
        v.extend((vlen as u16).to_le_bytes());
        v.extend(u16::from(text).to_le_bytes());
        v.extend(utf16z(key));
        pad(&mut v);
        v.extend(value);
        for k in kids {
            pad(&mut v);
            v.extend(k);
        }
        let len = v.len() as u16;
        v[..2].copy_from_slice(&len.to_le_bytes());
        v
    }

    fn fixed(sig: u32) -> Vec<u8> {
        let mut f = vec![0u8; 52];
        f[..4].copy_from_slice(&sig.to_le_bytes());
        f[16..20].copy_from_slice(&((1u32 << 16) | 2).to_le_bytes());
        f[20..24].copy_from_slice(&((3u32 << 16) | 4).to_le_bytes());
        f
    }

    #[test]
    fn product_version_string_wins() {
        let s = blk("ProductVersion", &utf16z("20.3155.2"), true, &[]);
        let table = blk("040904b0", &[], true, &[s]);
        let sfi = blk("StringFileInfo", &[], true, &[table]);
        let root = blk("VS_VERSION_INFO", &fixed(FIXED_SIGNATURE), false, &[sfi]);
        assert_eq!(product_version(&root).unwrap(), "20.3155.2");
    }

    #[test]
    fn fixed_info_fallback_checks_signature() {
        let root = blk("VS_VERSION_INFO", &fixed(FIXED_SIGNATURE), false, &[]);
        assert_eq!(product_version(&root).unwrap(), "1.2.3.4");
        let bad = blk("VS_VERSION_INFO", &fixed(0xDEAD_BEEF), false, &[]);
        assert!(product_version(&bad).is_err());
        assert!(product_version(&root[..10]).is_err());
    }

    #[test]
    fn every_prefix_fails_and_oversized_lengths_stay_in_bounds() {
        let s = blk("ProductVersion", &utf16z("20.3155.2"), true, &[]);
        let table = blk("040904b0", &[], true, &[s]);
        let sfi = blk("StringFileInfo", &[], true, &[table]);
        let root = blk(
            "VS_VERSION_INFO",
            &fixed(FIXED_SIGNATURE),
            false,
            std::slice::from_ref(&sfi),
        );
        for cut in 0..root.len() {
            assert!(product_version(&root[..cut]).is_err(), "{cut}");
        }
        // A child longer than its parent is not read: the fixed version is used.
        let at = root.len() - sfi.len();
        let mut long_child = root.clone();
        long_child[at..at + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(product_version(&long_child).unwrap(), "1.2.3.4");
        // A value length past the block is cut at the block's end.
        let s = blk("ProductVersion", &utf16z("9.9"), true, &[]);
        let mut long_value = s.clone();
        long_value[2..4].copy_from_slice(&u16::MAX.to_le_bytes());
        let root = blk(
            "VS_VERSION_INFO",
            &fixed(FIXED_SIGNATURE),
            false,
            &[blk(
                "StringFileInfo",
                &[],
                true,
                &[blk("040904b0", &[], true, &[long_value])],
            )],
        );
        assert_eq!(product_version(&root).unwrap(), "9.9");
    }

    #[test]
    fn msix_name_and_manifest() {
        assert_eq!(
            msix_version("Claude_1.2.3.0_x64__pzs8sxrjxfjjc").unwrap(),
            "1.2.3.0"
        );
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("AppxManifest.xml"),
            r#"<Package><Applications><Application Id="Claude" Executable="app\Claude.exe"></Application></Applications></Package>"#,
        )
        .unwrap();
        assert_eq!(msix_app_id(tmp.path()).unwrap(), "Claude");
    }
}
