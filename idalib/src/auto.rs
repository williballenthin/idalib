use crate::ffi::auto::{AU_CODE, AU_PROC, atype_t};

/// An auto-analysis queue, see [`IDB::mark_for_analysis`](crate::IDB::mark_for_analysis).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnalysisQueue {
    /// Convert the addresses to instructions.
    Code,
    /// Create functions at the addresses.
    Procedure,
}

impl AnalysisQueue {
    pub(crate) fn as_atype(self) -> atype_t {
        match self {
            Self::Code => AU_CODE,
            Self::Procedure => AU_PROC,
        }
    }
}
