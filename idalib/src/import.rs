use std::marker::PhantomData;

use crate::Address;
use crate::ffi::nalt::{idalib_get_imports, import_t};
use crate::idb::IDB;

#[derive(Debug, Clone)]
pub struct Import {
    module_name: String,
    function_name: String,
    address: Address,
    ordinal: u32,
}

impl Import {
    pub fn module_name(&self) -> &str {
        &self.module_name
    }

    pub fn function_name(&self) -> &str {
        &self.function_name
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn ordinal(&self) -> u32 {
        self.ordinal
    }
}

pub struct ImportIterator<'a> {
    imports: std::vec::IntoIter<import_t>,
    _marker: PhantomData<&'a IDB>,
}

impl<'a> ImportIterator<'a> {
    pub(crate) fn new() -> Self {
        let mut imports = Vec::new();
        unsafe { idalib_get_imports(&mut imports) };
        Self {
            imports: imports.into_iter(),
            _marker: PhantomData,
        }
    }
}

impl<'a> Iterator for ImportIterator<'a> {
    type Item = Import;

    fn next(&mut self) -> Option<Self::Item> {
        self.imports.next().map(|import| Import {
            module_name: import.module_name,
            function_name: import.function_name,
            address: import.address,
            ordinal: import.ordinal,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.imports.size_hint()
    }
}
