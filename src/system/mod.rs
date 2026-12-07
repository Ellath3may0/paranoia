//! Layer 2: system knowledge shared by many steps.
//!
//! - [`pkg`]: native (no subprocess) reading of dpkg's databases, plus the serialised apt-get wrappers.
//! - [`boot`]: the boot chain (grub, initramfs) and the trust-on-first-use baseline that decides whether
//!   rebuilding them is needed.
//!
//! Used by [`crate::steps`] and [`crate::engine`]; it may use [`crate::infra`] but never the layers above.
pub mod boot;
pub mod pkg;
