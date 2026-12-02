mod common;

use idalib::IDB;
use idalib::segment::MoveSegmentFlags;

fn test_rebase(idb: &mut IDB) {
    idb.rebase(
        0x10000000,
        MoveSegmentFlags::SILENT | MoveSegmentFlags::NOFIX,
    )
    .unwrap();
    assert_eq!(idb.image_base(), 0x20000000);
    let text = idb.segment_by_name(".text").unwrap();
    assert_eq!(text.start_address(), 0x20001000);
}

fn main() -> anyhow::Result<()> {
    let mut idb = common::open(common::SAMPLE_DLL)?;
    test_rebase(&mut idb);
    Ok(())
}
