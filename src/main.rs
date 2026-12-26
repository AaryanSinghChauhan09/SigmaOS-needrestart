#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! sigmaos-needrestart — scan for restart-needed services and outdated kernels.

use sigmaos_needrestart::{by_process, deleted_libs, kernel_status, stale_processes};
use std::process::ExitCode;

fn json_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|a| a == "-h" || a == "--help" || a == "help")
    {
        println!("usage: sigmaos-needrestart [scan|kernel] [-b|--batch] [--json] [--version]");
        println!("  scan    deleted-lib + stale-process + kernel check (default)");
        println!("  kernel  kernel/module freshness only");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("sigmaos-needrestart {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let json = args.iter().any(|a| a == "--json");
    let batch = args.iter().any(|a| a == "-b" || a == "--batch");
    let mode = args
        .iter()
        .map(String::as_str)
        .find(|a| !a.starts_with('-'))
        .unwrap_or(if args.iter().any(|a| a == "-k") {
            "kernel"
        } else {
            "scan"
        });

    match mode {
        "scan" => {
            let libs = match deleted_libs() {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("needrestart: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let grouped = by_process(&libs);
            let stale = stale_processes();
            let kstat = kernel_status();

            if json {
                let k_outdated = kstat.as_ref().map(|k| k.outdated).unwrap_or(false);
                let k_running = kstat
                    .as_ref()
                    .map(|k| k.running.as_str())
                    .unwrap_or("unknown");
                println!(
                    "{{\"processes_with_deleted_libs\":{},\"deleted_mappings\":{},\"stale_processes\":{},\"kernel_running\":\"{}\",\"kernel_outdated\":{}}}",
                    grouped.len(),
                    libs.len(),
                    stale.len(),
                    json_esc(k_running),
                    k_outdated
                );
            } else if batch {
                println!("NEEDRESTART-VER: {}", env!("CARGO_PKG_VERSION"));
                if let Ok(ref k) = kstat {
                    println!("NEEDRESTART-KCUR: {}", k.running);
                    println!("NEEDRESTART-KSTA: {}", if k.outdated { 3 } else { 1 });
                }
                for (pid, comm) in grouped.keys() {
                    println!("NEEDRESTART-SVC: {comm} (pid {pid})");
                }
            } else {
                if libs.is_empty() {
                    println!("No deleted libraries in use.");
                } else {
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
                if !stale.is_empty() {
                    println!("\nProcesses whose executable changed since start:");
                    for (pid, comm) in &stale {
                        println!("  PID {pid} ({comm})");
                    }
                }
                match kstat {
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
            }
            if libs.is_empty() && stale.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "kernel" => match kernel_status() {
            Ok(k) => {
                if json {
                    println!(
                        "{{\"running\":\"{}\",\"outdated\":{},\"modules_count\":{}}}",
                        json_esc(&k.running),
                        k.outdated,
                        k.installed_modules.len()
                    );
                } else if batch {
                    println!("NEEDRESTART-KCUR: {}", k.running);
                    println!("NEEDRESTART-KSTA: {}", if k.outdated { 3 } else { 1 });
                } else {
                    println!("running: {}", k.running);
                    println!("modules: {}", k.installed_modules.join(" "));
                    for i in &k.boot_images {
                        println!("image:   {i}");
                    }
                    println!("outdated: {}", k.outdated);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("needrestart: {e}");
                ExitCode::FAILURE
            }
        },
        other => {
            eprintln!("needrestart: unknown command '{other}'");
            ExitCode::from(2)
        }
    }
}
