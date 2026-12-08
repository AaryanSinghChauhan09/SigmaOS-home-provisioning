#![forbid(unsafe_code)]
//! sigmaos-home-provisioning CLI — first-boot provisioning plans.

use home_provisioning::{PlanError, ProvisioningPlan, UserSpec};
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!("usage:");
    eprintln!("  sigmaos-home-provisioning validate <plan.json>");
    eprintln!("  sigmaos-home-provisioning show <plan.json>");
    eprintln!("  sigmaos-home-provisioning apply <plan.json> --root <dir> [--dry-run]");
    eprintln!("  sigmaos-home-provisioning status <root>");
    eprintln!("  sigmaos-home-provisioning init > plan.json   # template");
    std::process::exit(2);
}

fn load(path: &str) -> Result<ProvisioningPlan, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    ProvisioningPlan::from_json(&s).map_err(|e| format!("parse {path}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let r: Result<(), String> = (|| match args[0].as_str() {
        "init" => {
            let p = ProvisioningPlan {
                primary_user: Some(UserSpec {
                    name: "user".into(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            println!("{}", p.to_json().map_err(|e| e.to_string())?);
            Ok(())
        }
        "validate" => {
            let plan = load(args.get(1).map(String::as_str).unwrap_or(""))?;
            plan.validate(std::path::Path::new("/usr/share/zoneinfo"))
                .map_err(|e: PlanError| e.to_string())?;
            println!("plan OK: {} user(s)", plan.all_users().len());
            Ok(())
        }
        "show" => {
            let plan = load(args.get(1).map(String::as_str).unwrap_or(""))?;
            for (path, desc) in plan.render_actions() {
                println!("{:<55} {}", path.display(), desc);
            }
            Ok(())
        }
        "apply" => {
            let plan = load(args.get(1).map(String::as_str).unwrap_or(""))?;
            let mut root: Option<PathBuf> = None;
            let mut dry = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--root" => {
                        i += 1;
                        root = Some(PathBuf::from(args.get(i).ok_or("--root needs a dir")?));
                    }
                    "--dry-run" => dry = true,
                    other => return Err(format!("unknown arg: {other}")),
                }
                i += 1;
            }
            let root = root.ok_or("apply requires --root <dir>")?;
            if dry {
                for (path, desc) in plan.render_actions() {
                    println!("would write {:<50} {}", root.join(path).display(), desc);
                }
                return Ok(());
            }
            if ProvisioningPlan::is_applied(&root) {
                return Err("target already provisioned (oem-applied present)".into());
            }
            let written = plan.apply(&root).map_err(|e| e.to_string())?;
            println!(
                "applied {} artifact(s) under {}",
                written.len(),
                root.display()
            );
            Ok(())
        }
        "status" => {
            let root = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("/"));
            println!(
                "oem-pending: {}\noem-applied: {}",
                root.join("var/lib/sigmaos/oem-pending").exists(),
                ProvisioningPlan::is_applied(&root)
            );
            Ok(())
        }
        other => Err(format!("unknown command: {other}")),
    })();
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
