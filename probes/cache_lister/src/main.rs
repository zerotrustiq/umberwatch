//! Throwaway probe: lists what a Chromium cache folder and an Electron binary's fuses hold.
//! Reads only a temp copy of the cache. Not part of the workspace.

mod fuse;
mod simple;
mod util;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use util::{count, fmt_unix, i64_at, u32_at};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const BLOCKFILE_INDEX_MAGIC: u32 = 0xC103_CAC3;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, path, rest @ ..] if cmd == "cache" => cache(Path::new(path), &hosts(rest)),
        [cmd, path] if cmd == "fuse" => fuse::run(Path::new(path)),
        _ => Err(
            "usage: cache_lister cache <dir> [--hosts a.com,b.com] | fuse <binary or .app>".into(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn hosts(rest: &[String]) -> Vec<String> {
    match rest {
        [flag, list] if flag == "--hosts" => list
            .split(',')
            .filter(|h| !h.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn cache(src: &Path, hosts: &[String]) -> Result<(), String> {
    let copy = std::env::temp_dir().join(format!("cache_lister_{}", std::process::id()));
    println!("source: {}\ncopy: {}", src.display(), copy.display());
    let result = copy_dir(src, &copy)
        .map_err(|e| format!("copy failed: {e}"))
        .map(|()| list(&copy, hosts));
    if let Err(e) = fs::remove_dir_all(&copy) {
        eprintln!("could not remove temp copy {}: {e}", copy.display());
    }
    result
}

fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if kind.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), to)?;
        }
    }
    Ok(())
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            out.push(path);
        }
    }
    out.sort();
    out
}

fn name(p: &Path) -> &str {
    p.file_name().and_then(|n| n.to_str()).unwrap_or("")
}

fn is_simple_entry(n: &str) -> bool {
    n.len() == 18 && n.ends_with("_0") && n.chars().take(16).all(|c| c.is_ascii_hexdigit())
}

fn read_capped(p: &Path) -> Result<Vec<u8>, String> {
    let len = fs::metadata(p).map_err(|e| e.to_string())?.len();
    if len > MAX_FILE {
        return Err(format!("{len} bytes, over the {MAX_FILE} byte probe cap"));
    }
    fs::read(p).map_err(|e| e.to_string())
}

fn list(dir: &Path, hosts: &[String]) {
    let all = files(dir);
    let top: Vec<&str> = all
        .iter()
        .filter(|p| p.parent() == Some(dir))
        .map(|p| name(p))
        .collect();
    let blockfile = top.contains(&"index") && top.iter().any(|n| n.starts_with("data_"));
    let simple = dir.join("index-dir").is_dir() || top.iter().any(|n| is_simple_entry(n));
    if blockfile {
        println!("backend: blockfile");
        if let Err(e) = blockfile_index(&dir.join("index")) {
            println!("index: not read ({e})");
        }
        let data = top.iter().filter(|n| n.starts_with("data_")).count();
        let external = top.iter().filter(|n| n.starts_with("f_")).count();
        println!("data_files: {data}\nexternal_f_files: {external}");
    } else if simple {
        println!("backend: simple");
        simple_folder(dir, &all);
    } else if top.iter().any(|n| n.starts_with("sqldb")) {
        println!("backend: sql (unsupported)");
    } else {
        println!("backend: unknown");
    }
    tracker_hits(&all, hosts, blockfile);
}

fn blockfile_index(path: &Path) -> Result<(), String> {
    let b = read_capped(path)?;
    if u32_at(&b, 0) != Some(BLOCKFILE_INDEX_MAGIC) {
        return Err("blockfile index magic missing".into());
    }
    let version = u32_at(&b, 4).ok_or("index truncated")?;
    let entries = u32_at(&b, 8).ok_or("index truncated")?;
    let created = i64_at(&b, 40)
        .and_then(util::win_micros_to_unix)
        .map_or("unknown".into(), fmt_unix);
    println!("index_version: {version:#x}\nentry_count: {entries}\nindex_created: {created}");
    Ok(())
}

fn simple_folder(dir: &Path, all: &[PathBuf]) {
    match read_capped(&dir.join("index-dir").join("the-real-index"))
        .and_then(|b| simple::parse_index(&b))
    {
        Ok(ix) => println!(
            "index_version: {}\nindex_entry_count: {} (records read {})\nindex_cache_size: {}\nindex_window: {}",
            ix.version,
            ix.entry_count,
            ix.records_read,
            ix.cache_size,
            simple::fmt_window(ix.window)
        ),
        Err(e) => println!("index: not read ({e})"),
    }
    let mut window: Option<(i64, i64)> = None;
    let mut ok = 0usize;
    for path in all.iter().filter(|p| is_simple_entry(name(p))) {
        match read_capped(path).and_then(|b| simple::parse_entry(&b)) {
            Ok(e) => {
                ok += 1;
                let times = e.times.map_or("none".into(), |(req, resp, off)| {
                    window = Some(util::widen(window, req));
                    format!(
                        "request {} response {} (pickle offset {off})",
                        fmt_unix(req),
                        fmt_unix(resp)
                    )
                });
                println!(
                    "entry: version={} layout={}B stream0={}B stream1={}B {} times: {times}",
                    e.version,
                    e.layout,
                    e.stream0_len,
                    e.stream1_len,
                    simple::describe_key(&e.key)
                );
            }
            Err(e) => println!("entry {}: skipped ({e})", name(path)),
        }
    }
    println!(
        "entries_parsed: {ok}\nstream0_window: {}",
        simple::fmt_window(window)
    );
}

fn tracker_hits(all: &[PathBuf], hosts: &[String], blockfile: bool) {
    let mut hits = vec![0usize; hosts.len()];
    for path in all {
        let n = name(path);
        if blockfile && !(n.starts_with("data_") || n.starts_with("f_")) {
            continue;
        }
        if let Ok(b) = read_capped(path) {
            for (hit, host) in hits.iter_mut().zip(hosts) {
                *hit += count(&b, host.as_bytes());
            }
        }
    }
    for (host, hit) in hosts.iter().zip(hits) {
        println!("tracker_hits {host}: {hit}");
    }
}
