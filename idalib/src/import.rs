use crate::Address;
use crate::ffi::nalt::import_t;

#[derive(Debug, Clone)]
pub struct Import {
    module: Option<String>,
    name: Option<String>,
    address: Address,
    ordinal: u64,
}

impl Import {
    pub(crate) fn from_ffi(import: import_t) -> Self {
        Self {
            module: Some(import.module).filter(|module| !module.is_empty()),
            name: Some(import.name).filter(|name| !name.is_empty()),
            address: import.address,
            ordinal: import.ordinal,
        }
    }

    pub fn module(&self) -> Option<&str> {
        self.module.as_deref()
    }

    /// `None` for an import by ordinal.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }
}
