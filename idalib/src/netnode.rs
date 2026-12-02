use std::marker::PhantomData;

use crate::IDB;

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
}
