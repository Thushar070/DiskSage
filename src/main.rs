use std::io::{self, IsTerminal};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let stderr_is_tty = io::stderr().is_terminal();
    disksage::cli::run_with_tty(std::env::args_os(), &mut stdout, &mut stderr, stderr_is_tty)
}
