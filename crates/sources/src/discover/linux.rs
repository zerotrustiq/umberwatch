//! Package version: `version` in `resources/app.asar/package.json`, else `resources/app/package.json`
//! (Electron's own order; Cursor ships `resources/app/`). Used on Linux and as the fallback on every OS.

use std::path::Path;

use super::read_capped;
use crate::install::asar;

const MAX_PACKAGE_JSON: u64 = 1 << 20;

pub fn package_version(resources: &Path) -> Result<String, String> {
    let archive = resources.join("app.asar");
    let mut reasons = Vec::new();
    if archive.is_file() {
        match asar::read_file(&archive, &["package.json"], MAX_PACKAGE_JSON) {
            Ok(Some(bytes)) => return version_field(&bytes, &archive),
            Ok(None) => reasons.push(format!("{}: no package.json", archive.display())),
            Err(e) => reasons.push(format!("{}: {e}", archive.display())),
        }
    }
    let loose = resources.join("app").join("package.json");
    match read_capped(&loose, MAX_PACKAGE_JSON) {
        Ok(bytes) => version_field(&bytes, &loose),
        Err(e) => {
            reasons.push(e);
            Err(reasons.join("; "))
        }
    }
}

fn version_field(bytes: &[u8], from: &Path) -> Result<String, String> {
    let json: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("{}: {e}", from.display()))?;
    json.get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{}: no version field", from.display()))
}
