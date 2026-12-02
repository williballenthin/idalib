mod common;

use idalib::IDB;
use idalib::auto::AnalysisQueue;

// .data:10003010 is unexplored: no instruction or data item starts there.
fn test_mark_for_analysis(idb: &mut IDB) {
    assert!(idb.is_auto_analysis_done());
    idb.mark_for_analysis(0x10003010..0x10003011, AnalysisQueue::Code);
    assert!(!idb.is_auto_analysis_done());
    idb.auto_wait();
    assert!(idb.is_auto_analysis_done());
}

fn main() -> anyhow::Result<()> {
    let mut idb = common::open(common::SAMPLE_DLL)?;
    test_mark_for_analysis(&mut idb);
    Ok(())
}
