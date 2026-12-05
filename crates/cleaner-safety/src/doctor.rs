//! System Doctor diagnostics: OS/arch metadata, non-prompting macOS Full Disk Access probe,
//! external CLI tool version detection, disk volume capacity snapshots, and actionable notices.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use cleaner_core::{
    AppConfig, DiskVolumeInfo, DoctorNotice, DoctorReport, DoctorToolStatus, PathProvider,
    RealPathProvider, physical_file_size,
};
use rayon::prelude::*;
use sysinfo::Disks;

use crate::executor::run_command_with_timeout;
use crate::guards::probe_macos_fda;

/// External CLI tools probed by System Doctor (`(binary_name, version_arg)`).
const DOCTOR_TOOLS: &[(&str, &str)] = &[
    ("git", "--version"),
    ("docker", "--version"),
    ("ollama", "--version"),
    ("pnpm", "--version"),
    ("uv", "--version"),
    ("go", "version"),
    ("brew", "--version"),
    ("xcrun", "--version"),
];

const TOOL_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs cross-platform System Doctor diagnostics using the host environment.
pub fn run_doctor(config: &AppConfig) -> DoctorReport {
    run_doctor_with_provider(config, &RealPathProvider)
}

/// Runs System Doctor diagnostics with an injectable [`PathProvider`] for isolated testing.
pub fn run_doctor_with_provider(config: &AppConfig, paths: &dyn PathProvider) -> DoctorReport {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let has_full_disk_access = probe_macos_fda();

    let available_tools: Vec<DoctorToolStatus> = DOCTOR_TOOLS
        .par_iter()
        .map(|&(name, arg)| probe_tool(name, arg))
        .collect();

    let disk_volumes = collect_disk_volumes();
    let mut notices = Vec::new();

    if has_full_disk_access == Some(false) {
        notices.push(DoctorNotice {
            code: "macos_fda_missing".to_string(),
            severity: "warn".to_string(),
            title: "Full Disk Access not granted".to_string(),
            detail: "AgentSweep can still scan ~/.gemini, ~/.claude, ~/.codex, ~/.cargo, and workspace roots without FDA, but protected macOS caches may be skipped. Grant Full Disk Access in System Settings > Privacy & Security > Full Disk Access."
                .to_string(),
        });
    }

    if config.scan_roots.is_empty() {
        notices.push(DoctorNotice {
            code: "scan_roots_empty".to_string(),
            severity: "info".to_string(),
            title: "No project workspace scan roots configured".to_string(),
            detail: "Add one or more project folders (e.g. ~/Projects, ~/Code) in Settings to scan node_modules, target/, and .venv directories."
                .to_string(),
        });
    }

    // Check for Docker.raw / OrbStack / WSL2 ext4.vhdx sparse VM disks without ever opening them.
    for (label, vm_path, guidance) in detect_vm_disk_images(paths) {
        if let Ok(meta) = fs::symlink_metadata(&vm_path) {
            let phys = physical_file_size(&vm_path, &meta);
            let logical = meta.len();
            notices.push(DoctorNotice {
                code: "vm_disk_compaction".to_string(),
                severity: "info".to_string(),
                title: format!("{label} virtual disk image detected"),
                detail: format!(
                    "{} occupies {} physical on disk ({} logical). Never delete this file directly; {}",
                    dunce::simplified(&vm_path).display(),
                    format_gib(phys),
                    format_gib(logical),
                    guidance
                ),
            });
        }
    }

    DoctorReport {
        os,
        arch,
        has_full_disk_access,
        available_tools,
        disk_volumes,
        notices,
    }
}

fn probe_tool(name: &str, version_arg: &str) -> DoctorToolStatus {
    let mut cmd = Command::new(name);
    cmd.arg(version_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    match run_command_with_timeout(cmd, TOOL_PROBE_TIMEOUT) {
        Ok((true, output)) => {
            let first_line = output
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|l| l.trim().to_string());
            DoctorToolStatus {
                name: name.to_string(),
                available: true,
                version: first_line,
            }
        }
        _ => DoctorToolStatus {
            name: name.to_string(),
            available: false,
            version: None,
        },
    }
}

fn collect_disk_volumes() -> Vec<DiskVolumeInfo> {
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return Vec::new();
    };

    let mut seen_mounts: HashSet<String> = HashSet::new();
    let mut volumes = Vec::new();

    for disk in &disks {
        let total = disk.total_space();
        if total == 0 {
            continue;
        }
        let mount = disk.mount_point().to_string_lossy().into_owned();
        if !seen_mounts.insert(mount.clone()) {
            continue;
        }
        let raw_name = disk.name().to_string_lossy().into_owned();
        let name = if raw_name.trim().is_empty() {
            mount.clone()
        } else {
            raw_name
        };

        volumes.push(DiskVolumeInfo {
            name,
            mount_point: mount,
            total_bytes: total,
            available_bytes: disk.available_space(),
        });
    }

    volumes
}

fn detect_vm_disk_images(paths: &dyn PathProvider) -> Vec<(String, PathBuf, &'static str)> {
    let mut found = Vec::new();

    if let Some(home) = paths.home_dir() {
        let docker_raw = home
            .join("Library")
            .join("Containers")
            .join("com.docker.docker")
            .join("Data")
            .join("vms")
            .join("0")
            .join("data")
            .join("Docker.raw");
        if path_exists_no_follow(&docker_raw) {
            found.push((
                "Docker Desktop (Docker.raw)".to_string(),
                docker_raw,
                "run `docker system prune` and compact via Docker Desktop Settings > Resources > Virtual disk limit.",
            ));
        }

        let orbstack = home
            .join("Library")
            .join("Group Containers")
            .join("group.dev.orbstack")
            .join("data")
            .join("data.img");
        if path_exists_no_follow(&orbstack) {
            found.push((
                "OrbStack (data.img)".to_string(),
                orbstack,
                "run `docker system prune` inside OrbStack; OrbStack reclaims sparse blocks automatically when idle.",
            ));
        }

        // macOS Colima: ~/.colima/_lima/colima/diffdisk or ~/.colima/_lima/colima-<profile>/diffdisk
        let colima_lima = home.join(".colima").join("_lima");
        if let Ok(entries) = fs::read_dir(&colima_lima) {
            let mut colima_disks: Vec<(String, PathBuf)> = Vec::new();
            for entry in entries.flatten() {
                let dir_name = entry.file_name().to_string_lossy().into_owned();
                if dir_name == "colima" || dir_name.starts_with("colima-") {
                    let diffdisk = entry.path().join("diffdisk");
                    if path_exists_no_follow(&diffdisk) {
                        colima_disks.push((dir_name, diffdisk));
                    }
                }
            }
            colima_disks.sort_by(|a, b| a.0.cmp(&b.0));
            for (instance_name, diffdisk) in colima_disks {
                found.push((
                    format!("Colima ({instance_name}/diffdisk)"),
                    diffdisk,
                    "run `docker system prune` inside Colima and compact via `colima stop && colima start`.",
                ));
            }
        }
    }

    if let Some(local_data) = paths.data_local_dir() {
        let wsl_docker = local_data
            .join("Docker")
            .join("wsl")
            .join("disk")
            .join("docker_data.vhdx");
        if path_exists_no_follow(&wsl_docker) {
            found.push((
                "WSL2 Docker VHDX".to_string(),
                wsl_docker,
                "run `wsl --shutdown` followed by `Optimize-VHD -Mode Full` (or `diskpart` -> `compact vdisk`).",
            ));
        }

        let wsl_legacy = local_data
            .join("Docker")
            .join("wsl")
            .join("data")
            .join("ext4.vhdx");
        if path_exists_no_follow(&wsl_legacy) {
            found.push((
                "WSL2 ext4.vhdx".to_string(),
                wsl_legacy,
                "run `wsl --shutdown` followed by `Optimize-VHD -Mode Full` (or `diskpart` -> `compact vdisk`).",
            ));
        }
    }

    found
}

fn path_exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn format_gib(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}
