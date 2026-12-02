use cxx::UniquePtr;

use crate::IDAError;
use crate::ffi::hooks::{
    IDBEventBridge, IDBEventSink, idalib_hook_idb_events, idalib_idb_listener_t,
};

/// Handlers for the events of the database. IDA calls them on its main thread.
///
/// A panic in a handler aborts the process, because it cannot unwind into IDA.
pub trait IDBEvents: Send + 'static {
    /// All the auto-analysis queues are empty for good.
    fn auto_empty_finally(&mut self) {}
}

struct Bridge<T>(T);

impl<T: IDBEvents> IDBEventBridge for Bridge<T> {
    fn auto_empty_finally(&mut self) {
        self.0.auto_empty_finally();
    }
}

/// An installed [`IDBEvents`] handler. Dropping it removes the handler, which must happen on
/// IDA's main thread, like every other call into IDA.
#[must_use = "dropping the hook removes the handler"]
pub struct IDBEventHook {
    _listener: UniquePtr<idalib_idb_listener_t>,
}

// SAFETY: the hook has no methods, and its handler is `Send`. IDA calls the handler on its main
// thread only. This lets a plugin, which must be `Send + Sync`, keep the hook.
unsafe impl Send for IDBEventHook {}
unsafe impl Sync for IDBEventHook {}

pub(crate) fn hook_idb_events(handler: impl IDBEvents) -> Result<IDBEventHook, IDAError> {
    let sink = Box::new(IDBEventSink::new(Bridge(handler)));
    let listener = unsafe { idalib_hook_idb_events(sink) };
    if listener.is_null() {
        return Err(IDAError::ffi_with("failed to hook database events"));
    }
    Ok(IDBEventHook {
        _listener: listener,
    })
}
