mod common;

use idalib::IDB;

fn test_xrefs(idb: &IDB) {
    let xrefs_to: Vec<_> = idb.xrefs_to(0x10026038).map(|x| x.from()).collect();
    assert_eq!(xrefs_to, vec![0x10001048, 0x10001067]);
    // 0. instruction at 0x10001048
    // 1. instruction at 0x10001067

    let xrefs_from: Vec<_> = idb.xrefs_from(0x10001048).map(|x| x.to()).collect();
    assert_eq!(xrefs_from, vec![0x1000104d, 0x10026038]);
    // 0. next instruction
    // 1. mutex
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::PMA_LAB_01_01)?;
    test_xrefs(&idb);
    Ok(())
}
