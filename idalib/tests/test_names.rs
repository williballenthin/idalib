mod common;

use idalib::IDB;

// .text:10001000 sub_10001000    proc near
// .data:10026038 Name            db 'SADFHUHF',0
fn test_name_at(idb: &IDB) {
    assert_eq!(idb.name_at(0x10026038).as_deref(), Some("Name"));
    assert_eq!(idb.name_at(0x10001000).as_deref(), Some("sub_10001000"));
    assert_eq!(idb.name_at(0x10001002), None);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::PMA_LAB_01_01)?;
    test_name_at(&idb);
    Ok(())
}
