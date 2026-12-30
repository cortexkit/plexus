//! Find mail for locally assigned Gmail addresses without retaining message content.

pub mod compare;
pub mod google;
pub mod look;
pub mod rule;
pub mod store;

#[cfg(feature = "test-support")]
pub mod test_support;
