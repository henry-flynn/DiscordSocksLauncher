use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg=/MANIFESTUAC:NO");
    println!("cargo:rustc-link-arg=/MANIFESTINPUT:app.manifest");

    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let ico_path = PathBuf::from(local_app).join("Discord").join("app.ico");
        if ico_path.exists() {
            println!("cargo:rerun-if-changed={}", ico_path.display());
            if let Ok(out_dir) = env::var("OUT_DIR") {
                let out_path = PathBuf::from(out_dir);
                let rc_file = out_path.join("app_icon.rc");
                let res_file = out_path.join("app_icon.res");

                let normalized_ico = ico_path.to_string_lossy().replace('\\', "/");
                let rc_content = format!("1 ICON \"{normalized_ico}\"\r\n");

                if fs::write(&rc_file, rc_content).is_ok() {
                    if let Some(rc_exe) = find_rc_exe() {
                        let status = Command::new(rc_exe)
                            .args(["/nologo", "/fo"])
                            .arg(&res_file)
                            .arg(&rc_file)
                            .status();
                        if matches!(status, Ok(s) if s.success()) && res_file.exists() {
                            println!("cargo:rustc-link-arg={}", res_file.display());
                        }
                    }
                }
            }
        }
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }
    let pf86 = env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    let kits_bin = Path::new(&pf86).join("Windows Kits").join("10").join("bin");
    let mut entries: Vec<PathBuf> = fs::read_dir(kits_bin)
        .ok()?
        .filter_map(|e| e.ok().map(|d| d.path().join("x64").join("rc.exe")))
        .filter(|p| p.exists())
        .collect();
    entries.sort();
    entries.pop()
}