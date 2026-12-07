//! Small, mostly stateless helpers shared by steps, re-exported flat (`infra::util::foo`).
//!
//! - [`attrs`]: inode immutable/append-only flags through ioctl, plus a global record of what was cleared.
//! - [`binary`]: making a binary unexecutable in a way package upgrades do not revert.
//! - [`files`]: reading, listing, walking and atomically writing files; chmod/chown wrappers.
//! - [`passwd`]: uid/gid lookup straight from `/etc/passwd` and `/etc/group`.
//! - [`text`]: host name and FQDN parsing helpers.
//! - [`units`]: stopping, disabling and masking systemd units.
//!
//! Used by [`crate::steps`] and [`crate::system`]. Only [`binary`] depends on a higher layer (`Ctx`).
pub mod attrs;
pub mod binary;
pub mod files;
pub mod passwd;
pub mod text;
pub mod units;

pub use attrs::*;
pub use binary::*;
pub use files::*;
pub use passwd::*;
pub use text::*;
pub use units::*;
