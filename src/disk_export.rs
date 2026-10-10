//! Plan for exporting a VM disk to a portable image file with `qemu-img
//! convert`. The source path is what PVE reports for the volume
//! (`/nodes/{n}/storage/{s}/content/{volid}` → `path`); the export runs on that
//! node while the VM is stopped or from a snapshot, so the image is consistent.

use plugin_toolkit::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    Qcow2,
    Raw,
    Vmdk,
    Vhdx,
}

impl ImageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            ImageFormat::Qcow2 => "qcow2",
            ImageFormat::Raw => "raw",
            ImageFormat::Vmdk => "vmdk",
            ImageFormat::Vhdx => "vhdx",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportPlan {
    pub argv: Vec<String>,
    pub output: String,
}

/// Image file name for a volume: `vm-100-disk-0` → `vm-100-disk-0.qcow2`.
pub fn output_name(volid: &str, format: ImageFormat) -> Result<String> {
    let base = volid
        .rsplit([':', '/'])
        .next()
        .filter(|b| !b.is_empty())
        .ok_or_else(|| anyhow!("cannot name an export for volume '{volid}'"))?;
    let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
    Ok(format!("{stem}.{}", format.as_str()))
}

/// `qemu-img convert` argv. qcow2 output is compressed; sparse input stays
/// sparse in every format.
pub fn plan(
    source_path: &str,
    volid: &str,
    dest_dir: &str,
    format: ImageFormat,
) -> Result<ExportPlan> {
    if !source_path.starts_with('/') {
        bail!("source path must be absolute, got '{source_path}'");
    }
    if !dest_dir.starts_with('/') {
        bail!("destination must be an absolute directory, got '{dest_dir}'");
    }
    let output = format!(
        "{}/{}",
        dest_dir.trim_end_matches('/'),
        output_name(volid, format)?
    );
    let mut argv: Vec<String> = ["qemu-img", "convert", "-p", "-O", format.as_str()]
        .map(String::from)
        .into();
    if format == ImageFormat::Qcow2 {
        argv.push("-c".into());
    }
    argv.push(source_path.into());
    argv.push(output.clone());
    Ok(ExportPlan { argv, output })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_volume() {
        assert_eq!(
            output_name("local-lvm:vm-100-disk-0", ImageFormat::Qcow2).unwrap(),
            "vm-100-disk-0.qcow2"
        );
        assert_eq!(
            output_name("local:100/vm-100-disk-1.raw", ImageFormat::Vmdk).unwrap(),
            "vm-100-disk-1.vmdk"
        );
        assert!(output_name("local:", ImageFormat::Raw).is_err());
    }

    #[test]
    fn qcow2_export_is_compressed() {
        let p = plan(
            "/dev/pve/vm-100-disk-0",
            "local-lvm:vm-100-disk-0",
            "/mnt/export/",
            ImageFormat::Qcow2,
        )
        .unwrap();
        assert_eq!(
            p.argv,
            vec![
                "qemu-img",
                "convert",
                "-p",
                "-O",
                "qcow2",
                "-c",
                "/dev/pve/vm-100-disk-0",
                "/mnt/export/vm-100-disk-0.qcow2"
            ]
        );
        let raw = plan("/dev/pve/x", "local-lvm:x", "/e", ImageFormat::Raw).unwrap();
        assert!(!raw.argv.contains(&"-c".to_string()));
        assert!(plan("rel", "local-lvm:x", "/e", ImageFormat::Raw).is_err());
        assert!(plan("/dev/x", "local-lvm:x", "e", ImageFormat::Raw).is_err());
    }
}
