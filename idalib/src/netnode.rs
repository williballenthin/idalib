use std::marker::PhantomData;

use crate::IDB;
use crate::ffi::netnode::{idalib_netnode_supval, idalib_netnode_valobj};

/// A netnode: storage in the database, found by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetNode<'a> {
    id: u64,
    _marker: PhantomData<&'a IDB>,
}

impl<'a> NetNode<'a> {
    pub(crate) fn from_id(id: u64) -> Self {
        Self {
            id,
            _marker: PhantomData,
        }
    }

    /// The number of the netnode in the database.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The bytes of the value of the netnode, or `None` when it has no value.
    pub fn value(&self) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        unsafe { idalib_netnode_valobj(self.id, &mut buf) }.then_some(buf)
    }

    /// The bytes of the supval at `index` in the array `tag`, such as `b'S'`, or `None` when
    /// there is no such supval.
    pub fn supval(&self, index: u64, tag: u8) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        unsafe { idalib_netnode_supval(self.id, index, tag, &mut buf) }.then_some(buf)
    }
}
