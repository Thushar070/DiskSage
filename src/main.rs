use std::io::{self, IsTerminal};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn main() -> ExitCode {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_handler = Arc::clone(&cancel);
    let _ = ctrlc::set_handler(move || {
        cancel_handler.store(true, Ordering::SeqCst);
    });

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let stderr_is_tty = io::stderr().is_terminal();
    disksage::cli::run_with_context(
        std::env::args_os(),
        &mut stdout,
        &mut stderr,
        stderr_is_tty,
        &cancel,
    )
}
