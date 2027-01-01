//! The one consent screen for `record --system`: every change before any is made, the content
//! warning, the risk if the helper is killed, and the commands that undo each change by hand.

use std::path::Path;

/// The manual undo commands for this OS.
pub fn undo_commands(os: &str) -> &'static str {
    match os {
        "linux" => {
            "  sudo nft delete table inet umberwatch\n\
             \x20 sudo rm /usr/local/share/ca-certificates/umberwatch-*.crt && sudo update-ca-certificates --fresh\n\
             \x20 certutil -d sql:$HOME/.pki/nssdb -D -n \"umberwatch session <name>\"  (or ~/.local/share/pki/nssdb)"
        }
        "macos" => {
            "  sudo pfctl -a com.apple/umberwatch -F all\n\
             \x20 sudo pfctl -X <token from ~/.umberwatch/system/pending-removal.toml>\n\
             \x20 sudo security delete-certificate -c \"umberwatch session <name>\" /Library/Keychains/System.keychain"
        }
        "windows" => {
            "  close the umberwatch-windows-system-helper window, or end umberwatch-windows-system-helper.exe in Task Manager\n\
             \x20 certutil -user -delstore Root <serial of \"umberwatch session <name>\">"
        }
        _ => "  (this OS has no system mode)",
    }
}

/// `app` is the app also relaunched with the session CA, if one was named.
pub fn text(os: &str, app: Option<&str>, ca_dir: &Path, raw: &Path) -> String {
    let redirect = match os {
        "macos" => {
            "Load pf rules (anchor com.apple/umberwatch) that send all TCP 80 and 443 traffic of this Mac to a local proxy, and block IPv6 on those ports so apps use IPv4"
        }
        "windows" => {
            "Start the WinDivert helper (it asks Windows for admin rights) that sends all outgoing TCP 80 and 443 traffic to a local proxy"
        }
        _ => {
            "Add an nftables table (inet umberwatch) that sends all TCP 80 and 443 traffic of this computer to a local proxy"
        }
    };
    let relaunch = app.map_or_else(String::new, |a| {
        format!("   Also quit {a} and start it again with the session certificate authority for its Node processes; when you press Enter, {a} starts again normally.\n")
    });
    format!(
        "To capture every app's traffic, umberwatch will, until you press Enter:\n\
         1. Ask for your admin password and run a helper as administrator.\n\
         2. {redirect}. umberwatch's own traffic is excluded.\n\
         3. Block UDP 443 (QUIC), so apps fall back to TCP.\n\
         4. Create a certificate authority for this session only, in {}, and add it to the system trust stores.\n\
         {relaunch}\
         5. Decrypt and record the HTTPS content of every app, browsers included, so passwords, cookies and sign-in tokens, in {}. The folder is readable by your account only.\n\
         Every change is listed in ~/.umberwatch/system/pending-removal.toml first and undone when you press Enter.\n\
         If the helper is killed, web traffic on this computer fails until umberwatch starts again (it removes the rules first) or the computer restarts. To undo by hand:\n\
         {}\n\
         Type yes to continue:",
        ca_dir.display(),
        raw.display(),
        undo_commands(os),
    )
}
