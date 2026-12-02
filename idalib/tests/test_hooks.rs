mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use idalib::hooks::IDBEvents;
use idalib::{IDB, IDBOpenOptions};

struct Counter(Arc<AtomicUsize>);

impl IDBEvents for Counter {
    fn auto_empty_finally(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

// IDA sends auto_empty_finally once, when the first analysis of the database is complete,
// so the database opens without analysis.
fn test_auto_empty_finally(idb: &mut IDB) {
    let count = Arc::new(AtomicUsize::new(0));
    let hook = idb.hook_events(Counter(count.clone())).unwrap();
    idb.auto_wait();
    assert_eq!(count.load(Ordering::SeqCst), 1);
    drop(hook);
}

fn main() -> anyhow::Result<()> {
    let mut idb = common::open_with(
        common::SAMPLE_DLL,
        IDBOpenOptions::new().auto_analyse(false),
    )?;
    test_auto_empty_finally(&mut idb);
    Ok(())
}
