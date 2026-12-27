use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn parse_version_tuple(version: &str) -> (u16, u16, u16, u16) {
    let mut parts = version.split('.').map(|part| {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u16>().unwrap_or(0)
    });
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        0,
    )
}

fn escape_rc_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../deploy/studio/PipeCraft.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon_path = manifest_dir
        .join("..")
        .join("..")
        .join("deploy")
        .join("studio")
        .join("PipeCraft.ico");
    if !icon_path.is_file() {
        panic!("Missing PipeCraft Studio icon at {}", icon_path.display());
    }
    let icon_rc_path = icon_path.to_string_lossy().replace('\\', "/");

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.2.0".to_string());
    let (major, minor, patch, build) = parse_version_tuple(&version);
    let ver_escaped = escape_rc_string(&version);

    let rc_content = format!(
        r#"1 ICON "{icon}"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},{build}
PRODUCTVERSION {major},{minor},{patch},{build}
FILEFLAGSMASK 0x3f
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "PipeCraft\0"
            VALUE "FileDescription", "PipeCraft Studio\0"
            VALUE "FileVersion", "{ver}\0"
            VALUE "InternalName", "PipeCraft-Rust\0"
            VALUE "OriginalFilename", "PipeCraft-Rust.exe\0"
            VALUE "ProductName", "PipeCraft Studio\0"
            VALUE "ProductVersion", "{ver}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#,
        icon = escape_rc_string(&icon_rc_path),
        ver = ver_escaped,
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("pipecraft_studio.rc");
    fs::write(&rc_path, rc_content)
        .unwrap_or_else(|e| panic!("Failed to write {}: {e}", rc_path.display()));

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let res_path = out_dir.join("pipecraft_studio.res");
        let status = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&res_path)
            .arg(&rc_path)
            .status()
            .unwrap_or_else(|e| panic!("Failed to invoke rc.exe to compile Windows resources: {e}"));
        if !status.success() {
            panic!("rc.exe failed with status {status}");
        }
        println!(
            "cargo:rustc-link-arg-bin=PipeCraft-Rust={}",
            res_path.display()
        );
    } else {
        let obj_path = out_dir.join("pipecraft_studio.o");
        let candidates = ["windres", "x86_64-w64-mingw32-windres"];
        let mut last_err = String::new();
        let mut compiled = false;
        for tool in candidates {
            match Command::new(tool)
                .args(["-O", "coff", "-i"])
                .arg(&rc_path)
                .arg("-o")
                .arg(&obj_path)
                .status()
            {
                Ok(status) if status.success() => {
                    compiled = true;
                    break;
                }
                Ok(status) => {
                    last_err = format!("{tool} failed with status {status}");
                    break;
                }
                Err(e) => {
                    last_err = format!("Could not launch {tool}: {e}");
                }
            }
        }
        if !compiled {
            panic!("Failed to compile Windows icon/version resources: {last_err}");
        }
        println!(
            "cargo:rustc-link-arg-bin=PipeCraft-Rust={}",
            obj_path.display()
        );
    }
}
