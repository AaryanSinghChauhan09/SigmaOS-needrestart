// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for sigmaos-needrestart CLI.
//! Pattern: Arrange -> Act -> Assert (AAA).

use std::process::Command;

#[test]
fn cli_help_and_kernel_succeed() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_sigmaos-needrestart");

    // Act
    let help = Command::new(bin).args(["--help"]).output().expect("help");
    let kernel = Command::new(bin).args(["kernel"]).output().expect("kernel");

    // Assert
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("sigmaos-needrestart"));

    assert!(kernel.status.success());
    let kout = String::from_utf8_lossy(&kernel.stdout);
    assert!(kout.contains("running:"));
    assert!(kout.contains("outdated:"));
}

#[test]
fn cli_rejects_unknown_command() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_sigmaos-needrestart");

    // Act
    let out = Command::new(bin)
        .args(["__no_such_command__"])
        .output()
        .expect("bad cmd");

    // Assert
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn cli_kernel_json_batch_and_version_aaa() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_sigmaos-needrestart");

    // Act
    let ver = Command::new(bin).arg("--version").output().unwrap();
    let json = Command::new(bin)
        .args(["kernel", "--json"])
        .output()
        .unwrap();
    let batch = Command::new(bin)
        .args(["kernel", "--batch"])
        .output()
        .unwrap();

    // Assert
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("sigmaos-needrestart"));
    assert!(json.status.success());
    assert!(String::from_utf8_lossy(&json.stdout).contains("\"running\":"));
    assert!(batch.status.success());
    assert!(String::from_utf8_lossy(&batch.stdout).contains("NEEDRESTART-KCUR:"));
}
