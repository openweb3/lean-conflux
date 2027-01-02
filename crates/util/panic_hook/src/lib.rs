// Copyright 2015-2019 Parity Technologies (UK) Ltd.
// This file is part of Parity Ethereum.

// Parity Ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Parity Ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with Parity Ethereum.  If not, see <http://www.gnu.org/licenses/>.

//! Custom panic hook with bug report link

use std::{
    backtrace::Backtrace,
    panic::{self, PanicHookInfo},
    process, thread,
};

const ABOUT_PANIC: &str = "
This is a bug. Please report it at:

    https://github.com/Conflux-Chain/conflux-rust/issues/new
";

/// Set the panic hook to write to stderr and abort the process when a panic
/// happens.
pub fn set_abort() {
    panic::set_hook(Box::new(|info| {
        eprintln!("{}", panic_message(info));
        process::abort()
    }));
}

fn panic_message(info: &PanicHookInfo<'_>) -> String {
    let (file, line) = info
        .location()
        .map_or(("<unknown>", 0), |l| (l.file(), l.line()));
    let msg = info.payload_as_str().unwrap_or("Box<Any>");
    let thread = thread::current();
    let name = thread.name().unwrap_or("<unnamed>");
    let backtrace = Backtrace::force_capture();

    format!(
        "\n\n====================\n\n{backtrace}\n\n\
         Thread '{name}' panicked at '{msg}', {file}:{line}\n{ABOUT_PANIC}\n"
    )
}

#[cfg(test)]
mod tests {
    use std::{env, process::Command};

    const CHILD: &str = "PANIC_HOOK_TEST_CHILD";

    /// The hook aborts, so the panic runs in a child process.
    #[test]
    fn prints_the_panic_and_aborts() {
        if env::var_os(CHILD).is_some() {
            super::set_abort();
            // Without the hook this would be caught and the child would
            // succeed.
            let _ = std::panic::catch_unwind(|| panic!("boom {}", 42));
            return;
        }

        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "tests::prints_the_panic_and_aborts"])
            .arg("--nocapture")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(!output.status.success());
        assert!(stderr.contains("panicked at 'boom 42'"), "{stderr}");
        assert!(stderr.contains("lib.rs:"), "{stderr}");
        assert!(stderr.contains("This is a bug."), "{stderr}");
        assert!(
            stderr.contains("panic_hook::tests"),
            "no backtrace: {stderr}"
        );
    }
}
