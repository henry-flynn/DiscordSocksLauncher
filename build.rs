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

    if let Some(ico_path) = find_discord_ico() {
        println!("cargo:rerun-if-changed={}", ico_path.display());
        if let Ok(out_dir) = env::var("OUT_DIR") {
            let out_path = PathBuf::from(out_dir);
            let rc_file = out_path.join("app_icon.rc");
            let res_file = out_path.join("app_icon.res");

            let normalized_ico = ico_path.to_string_lossy().replace('\\', "/");
            let rc_content = format!("1 ICON \"{normalized_ico}\"\r\n");

            match fs::write(&rc_file, rc_content) {
                Ok(()) => {
                    if let Some(rc_exe) = find_rc_exe() {
                        let status = Command::new(rc_exe)
                            .args(["/nologo", "/fo"])
                            .arg(&res_file)
                            .arg(&rc_file)
                            .status();
                        if matches!(status, Ok(s) if s.success()) && res_file.exists() {
                            println!("cargo:rustc-link-arg={}", res_file.display());
                        } else {
                            println!("cargo:warning=rc.exe failed to compile app_icon.rc");
                        }
                    } else {
                        println!("cargo:warning=rc.exe not found, skipping app.ico resource embedding");
                    }
                }
                Err(e) => {
                    println!("cargo:warning=failed to write app_icon.rc: {e}");
                }
            }
        }
    }
}

fn find_discord_ico() -> Option<PathBuf> {
    if let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") {
        let repo_ico = PathBuf::from(manifest_dir).join("app.ico");
        if repo_ico.exists() {
            return Some(repo_ico);
        }
    }

    let local_app = env::var("LOCALAPPDATA").ok()?;
    let discord_root = PathBuf::from(local_app).join("Discord");
    let root_ico = discord_root.join("app.ico");
    if root_ico.exists() {
        return Some(root_ico);
    }
    find_latest_versioned_ico(&discord_root, "phoenix-")
        .or_else(|| find_latest_versioned_ico(&discord_root, "app-"))
}

fn find_latest_versioned_ico(discord_root: &Path, prefix: &str) -> Option<PathBuf> {
    let prefix_lower = prefix.to_ascii_lowercase();
    fs::read_dir(discord_root)
        .ok()?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .filter(|p| p.is_dir())
        .filter_map(|dir| {
            let name = dir.file_name()?.to_str()?;
            let name_lower = name.to_ascii_lowercase();
            let suffix = name_lower.strip_prefix(&prefix_lower)?;
            let ver = parse_version_segments(suffix);
            let ico = dir.join("app.ico");
            ico.exists().then(|| (ver, name_lower, ico))
        })
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
        .map(|(_, _, ico)| ico)
}

fn parse_version_segments(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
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