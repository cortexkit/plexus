pub(super) struct PackageVersion {
    pub(super) number: u32,
    pub(super) manifest: &'static str,
    pub(super) script: &'static str,
}

pub(super) const PACKAGE: &str = "github-bot";

/// The one version this build registers and asks for. Automations keeps running
/// the version a person approved before until they approve this one.
pub(super) const CURRENT: PackageVersion = PackageVersion {
    number: 2,
    manifest: include_str!("../../assets/github-bot/v2/manifest.json"),
    script: include_str!("../../assets/github-bot/v2/flow.js"),
};

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_package_matches_basals_source_bytes() {
        assert_eq!(
            format!("{:x}", Sha256::digest(CURRENT.manifest)),
            "3a9f6c90ca00f8aa139add64f8efe2bffb312c2303db0d0a65c8f5d1537993e3"
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(CURRENT.script)),
            "1e8ac0f4259e45cf5a505ad5d096aba148d66c9e2f127a7155219a7ce11dc340"
        );
    }
}
