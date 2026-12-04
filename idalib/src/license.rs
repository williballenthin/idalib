use std::fmt::Display;
use std::ops::Deref;

use crate::{ffi, init_library, IDAError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LicenseId([u8; 6]);

impl Display for LicenseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = self.0;
        write!(
            f,
            "{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}",
            id[0], id[1], id[2], id[3], id[4], id[5]
        )
    }
}

impl AsRef<[u8]> for LicenseId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for LicenseId {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<LicenseId> for [u8; 6] {
    fn from(value: LicenseId) -> Self {
        value.0
    }
}

/// Whether the active license is usable. Outside a plugin, this borrows a license when IDA holds
/// none, which a program must do before it opens a database. A plugin never borrows: inside a
/// running IDA, the license is IDA's to get.
pub fn is_valid_license() -> bool {
    init_library();
    if cfg!(feature = "plugin") {
        ffi::ida::is_license_usable()
    } else {
        ffi::ida::is_license_valid()
    }
}

/// Whether the active license is usable and has the add-on with the product code `add_on`, such
/// as `"HEXX64"` or `"LUMINA"`, in its activation period. Product codes are case sensitive.
pub fn has_valid_add_on(add_on: impl AsRef<str>) -> bool {
    init_library();
    ffi::ida::license_has_add_on(add_on.as_ref())
}

/// The product codes of the add-ons of the active license that are in their activation period.
pub fn valid_add_ons() -> Vec<String> {
    init_library();
    ffi::ida::license_add_ons()
}

pub fn license_id() -> Result<LicenseId, IDAError> {
    init_library();
    Ok(LicenseId(ffi::ida::license_id()?))
}
