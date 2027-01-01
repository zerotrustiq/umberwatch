use anyhow::Result;
use clap::{Parser, Subcommand};
mod output;
mod record;
mod scan;

#[derive(Parser)]
#[command(
    name = "umberwatch",
    version,
    about = "Shows what AI desktop apps sent off this machine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read the evidence apps left on disk
    Scan(scan::ScanArgs),
    /// Restart an app with network logging, with your consent, and rebuild what it sent
    Record(record::RecordArgs),
    /// `record --system`: the privileged helper, started through sudo (not for direct use)
    #[command(name = "__system-helper", hide = true)]
    SystemHelper {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// `record --system`: the capture process the helper starts (not for direct use)
    #[command(name = "__system-capture", hide = true)]
    SystemCapture {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        // The helper and the capture process are part of a running session: no recovery there.
        Command::SystemHelper { args } => system_helper(&args),
        Command::SystemCapture { args } => {
            let args = intercept::system::ChildArgs::parse(&args)
                .ok_or_else(|| anyhow::anyhow!("incomplete capture arguments"))?;
            Ok(intercept::system::capture::run(&args)?)
        }
        Command::Scan(args) => {
            recover();
            scan::run(&args)
        }
        Command::Record(args) => {
            recover();
            record::run(&args)
        }
    }
}

/// Before anything else, undo what a killed run left: redirect rules first, then the session CA.
fn recover() {
    recover_system();
    recover_ca();
}

#[cfg(unix)]
fn system_helper(args: &[String]) -> Result<()> {
    let platform = core_lib::platform::current();
    intercept::system::helper::main(&platform, args).map_err(anyhow::Error::msg)
}

#[cfg(not(unix))]
fn system_helper(_args: &[String]) -> Result<()> {
    anyhow::bail!("on Windows the system helper is umberwatch-windows-system-helper.exe")
}

/// Before anything else, remove redirect rules a killed `record --system` run left loaded.
fn recover_system() {
    let platform = core_lib::platform::current();
    let backend = intercept::system::backend();
    let marker = match intercept::system::marker::path(&platform) {
        Ok(p) if p.is_file() => p,
        Ok(_) => return,
        Err(e) => {
            eprintln!("Could not check for leftover system redirect rules: {e}");
            return;
        }
    };
    eprintln!(
        "A system capture did not finish ({}). Removing its redirect rules; this needs your admin password.",
        marker.display()
    );
    match intercept::system::session::recover(&platform, backend.as_ref()) {
        Ok(Some(Ok(()))) => eprintln!("Removed the leftover system redirect rules."),
        Ok(Some(Err(e))) => eprintln!(
            "The leftover system redirect rules may still be loaded: {e}. Undo by hand:\n{}",
            intercept::system::consent::undo_commands(std::env::consts::OS)
        ),
        Ok(None) => {}
        Err(e) => eprintln!("Could not remove the leftover system redirect rules: {e}"),
    }
}

/// Before anything else, remove any session CA a killed intercept run left in a trust store.
fn recover_ca() {
    let platform = core_lib::platform::current();
    let found = match intercept::ca::recover::recover(&platform) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("Could not check for a leftover session certificate authority: {e}");
            return;
        }
    };
    for r in found {
        let dir = r.dir.display();
        match r.result {
            Ok(stores) => {
                for s in stores {
                    match s.result {
                        Ok(()) => eprintln!(
                            "Removed a leftover session certificate authority ({dir}) from {}",
                            s.store
                        ),
                        Err(e) => eprintln!(
                            "A leftover session certificate authority ({dir}) may still be in {}: {e}",
                            s.store
                        ),
                    }
                }
            }
            Err(e) => eprintln!(
                "Could not remove the leftover session certificate authority in {dir}: {e}"
            ),
        }
    }
}
