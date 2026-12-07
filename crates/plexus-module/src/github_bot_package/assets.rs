pub(super) struct PackageVersion {
    pub(super) number: u32,
    pub(super) manifest: &'static str,
    pub(super) script: &'static str,
}

pub(super) const PACKAGE: &str = "github-bot";

pub(super) const V1: PackageVersion = PackageVersion {
    number: 1,
    manifest: include_str!("../../assets/github-bot/v1/manifest.json"),
    script: include_str!("../../assets/github-bot/v1/flow.js"),
};

pub(super) const CURRENT: PackageVersion = V1;

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn github_bot_v1_matches_basal_source_bytes() {
        assert_eq!(
            format!("{:x}", Sha256::digest(V1.manifest)),
            "ae8d9211d4aa2adb29072180542ead08ffdb8baf3968c96b4759f0619d6e404b"
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(V1.script)),
            "a5af20725c2136f333367461b0a5986c351a558313de748f59571ff583d034dd"
        );
    }
}
