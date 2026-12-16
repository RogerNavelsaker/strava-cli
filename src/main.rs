use std::io::IsTerminal;
use std::process::ExitCode;
use strava_cli::cli::{self, Ctx};
use strava_cli::credstore::OsStore;

fn main() -> ExitCode {
    let mut stdin = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    // not locked: the HTTP server logs to stderr from other threads
    let mut err = std::io::stderr();
    let mut ctx = Ctx {
        env: std::env::vars().collect(),
        store: &OsStore,
        interactive: std::io::stdin().is_terminal(),
        browser: None,
        stdin: &mut stdin,
        out: &mut out,
        err: &mut err,
    };
    ExitCode::from(cli::run(std::env::args_os().collect(), &mut ctx))
}
