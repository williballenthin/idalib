mod common;

use idalib::IDB;

// Segment::bitness: 0 for 16-bit, 1 for 32-bit, 2 for 64-bit
fn test_set_segment_bitness(idb: &mut IDB) {
    assert_eq!(idb.segment_at(0x10003000).unwrap().bitness(), 1);
    idb.set_segment_bitness(0x10003000, 2).unwrap();
    assert_eq!(idb.segment_at(0x10003000).unwrap().bitness(), 2);
    assert!(idb.set_segment_bitness(0x20000000, 2).is_err());
}

fn main() -> anyhow::Result<()> {
    let mut idb = common::open(common::SAMPLE_DLL)?;
    test_set_segment_bitness(&mut idb);
    Ok(())
}
