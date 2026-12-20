use std::path::PathBuf;

#[cfg(target_os = "linux")]
pub fn local_roots() -> Result<Vec<PathBuf>, String> {
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
    let mut roots = Vec::new();
    for line in mounts.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<_> = left.split_whitespace().collect();
        let filesystem = right.split_whitespace().next().unwrap_or("");
        if fields.len() < 5
            || !matches!(
                filesystem,
                "ext2"
                    | "ext3"
                    | "ext4"
                    | "xfs"
                    | "btrfs"
                    | "zfs"
                    | "f2fs"
                    | "ntfs"
                    | "ntfs3"
                    | "vfat"
                    | "exfat"
                    | "overlay"
            )
        {
            continue;
        }
        let mount = fields[4]
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        let path = PathBuf::from(mount);
        if !roots.contains(&path) {
            roots.push(path);
        }
    }
    if roots.is_empty() {
        return Err("No eligible local filesystems found".into());
    }
    Ok(roots)
}

#[cfg(windows)]
pub fn local_roots() -> Result<Vec<PathBuf>, String> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Err("Cannot enumerate drives".into());
    }
    let mut roots = Vec::new();
    for i in 0..26 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let drive = format!("{}:\\", char::from(b'A' + i));
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        if unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_FIXED {
            roots.push(PathBuf::from(drive));
        }
    }
    if roots.is_empty() {
        return Err("No fixed drives found".into());
    }
    Ok(roots)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn local_roots() -> Result<Vec<PathBuf>, String> {
    Err("Full-disk discovery is not supported on this platform".into())
}
