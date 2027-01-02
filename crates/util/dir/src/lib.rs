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

//! Key directories of other clients and `$HOME`/`$BASE` path placeholders

use std::{
    env::home_dir,
    path::{PathBuf, MAIN_SEPARATOR_STR},
};

#[cfg(target_os = "macos")]
const GETH_BASE: &[&str] = &["Library", "Ethereum"];
#[cfg(windows)]
const GETH_BASE: &[&str] = &["AppData", "Roaming", "Ethereum"];
#[cfg(not(any(target_os = "macos", windows)))]
const GETH_BASE: &[&str] = &[".ethereum"];

#[cfg(target_os = "macos")]
const PARITY_KEYS: &[&str] = &[
    "Library",
    "Application Support",
    "io.parity.ethereum",
    "keys",
];
#[cfg(windows)]
const PARITY_KEYS: &[&str] =
    &["AppData", "Roaming", "Parity", "Ethereum", "keys"];
#[cfg(not(any(target_os = "macos", windows)))]
const PARITY_KEYS: &[&str] = &[".local", "share", "io.parity.ethereum", "keys"];

fn in_home(parts: &[&str]) -> PathBuf {
    let mut path = home_dir().expect("Failed to get home dir");
    path.extend(parts);
    path
}

/// Key directory of Geth
pub fn geth(testnet: bool) -> PathBuf {
    let mut path = in_home(GETH_BASE);
    if testnet {
        path.push("testnet");
    }
    path.push("keystore");
    path
}

/// Key directory of Parity for the given chain
pub fn parity(chain: &str) -> PathBuf { in_home(PARITY_KEYS).join(chain) }

/// Replaces `$HOME` with the home directory, `$BASE` with `base`, and `/` with
/// the separator of the platform.
pub fn replace_home(base: &str, arg: &str) -> String {
    let path = if arg.contains("$HOME") {
        let home = home_dir().expect("$HOME isn't defined");
        arg.replace("$HOME", home.to_str().unwrap())
    } else {
        arg.to_owned()
    };
    path.replace("$BASE", base).replace('/', MAIN_SEPARATOR_STR)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> String { home_dir().unwrap().to_str().unwrap().to_owned() }

    #[test]
    fn replaces_placeholders() {
        let sep = MAIN_SEPARATOR_STR;
        assert_eq!(
            replace_home("base", "$BASE/keys"),
            format!("base{sep}keys")
        );
        assert_eq!(
            replace_home("base", "$HOME/.conflux"),
            format!("{}{sep}.conflux", home())
        );
        // `$HOME` is replaced in `arg` only, not in `base`.
        assert_eq!(
            replace_home("$HOME/x", "$BASE/keys"),
            format!("$HOME{sep}x{sep}keys")
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn key_directories() {
        let home = home();
        let path = |p: PathBuf| p.to_str().unwrap().to_owned();
        assert_eq!(
            path(geth(false)),
            format!("{home}/Library/Ethereum/keystore")
        );
        assert_eq!(
            path(geth(true)),
            format!("{home}/Library/Ethereum/testnet/keystore")
        );
        assert_eq!(
            path(parity("ethereum")),
            format!(
                "{home}/Library/Application Support/io.parity.ethereum/keys/\
                 ethereum"
            )
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn key_directories() {
        let home = home();
        let path = |p: PathBuf| p.to_str().unwrap().to_owned();
        assert_eq!(path(geth(false)), format!("{home}/.ethereum/keystore"));
        assert_eq!(
            path(geth(true)),
            format!("{home}/.ethereum/testnet/keystore")
        );
        assert_eq!(
            path(parity("ethereum")),
            format!("{home}/.local/share/io.parity.ethereum/keys/ethereum")
        );
    }
}
