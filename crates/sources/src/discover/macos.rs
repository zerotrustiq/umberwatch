//! macOS version source: `CFBundleShortVersionString` in `Contents/Info.plist` (what `app.getVersion()` reads).

use std::io::Cursor;
use std::path::Path;

use super::read_capped;

pub fn bundle_version(bundle: &Path) -> Result<String, String> {
    let path = bundle.join("Contents").join("Info.plist");
    let bytes = read_capped(&path, 1 << 20)?;
    let value = plist::Value::from_reader(Cursor::new(bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    value
        .as_dictionary()
        .and_then(|d| d.get("CFBundleShortVersionString"))
        .and_then(plist::Value::as_string)
        .map(str::to_owned)
        .ok_or_else(|| format!("{}: no CFBundleShortVersionString", path.display()))
}
