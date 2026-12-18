#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! sigmaos-needrestart — scan for restart-needed services.

use sigmaos_needrestart::{by_process, deleted_libs, kernel_status, stale_processes};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("scan");
    match mode {
        "scan" | "-l" | "--list" => {
            let libs = match deleted_libs() {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("needrestart: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if libs.is_empty() {
                println!("No deleted libraries in use.");
            } else {
                let grouped = by_process(&libs);
                for ((pid, comm), paths) in &grouped {
                    println!(
                        "PID {pid} ({comm}) uses {} deleted librar{}:",
                        paths.len(),
                        if paths.len() == 1 { "y" } else { "ies" }
                    );
                    for p in paths {
                        println!("  {p}");
                    }
                }
                println!(
                    "\n{} process(es), {} deleted file mapping(s).",
                    grouped.len(),
                    libs.len()
                );
            }
            let stale = stale_processes();
            if !stale.is_empty() {
                println!("\nProcesses whose executable changed since start:");
                for (pid, comm) in &stale {
                    println!("  PID {pid} ({comm})");
                }
            }
            match kernel_status() {
                Ok(k) => {
                    println!("\nKernel: running {}", k.running);
                    if k.outdated {
                        println!(
                            "  WARNING: running kernel not in /lib/modules ({})",
                            k.installed_modules.join(", ")
                        );
                    }
                }
                Err(e) => eprintln!("needrestart: kernel check failed: {e}"),
            }
            if libs.is_empty() && stale.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "kernel" => match kernel_status() {
            Ok(k) => {
                println!("running: {}", k.running);
                println!("modules: {}", k.installed_modules.join(" "));
                for i in &k.boot_images {
                    println!("image:   {i}");
                }
                println!("outdated: {}", k.outdated);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("needrestart: {e}");
                ExitCode::FAILURE
            }
        },
        "-h" | "--help" | "help" => {
            println!("usage: sigmaos-needrestart [scan|kernel]");
            println!("  scan    deleted-lib + stale-process + kernel check (default)");
            println!("  kernel  kernel/module freshness only");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("needrestart: unknown command '{other}'");
            ExitCode::from(2)
        }
    }
}
