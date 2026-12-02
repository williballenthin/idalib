mod common;

use idalib::IDB;
use idalib::meta::OSType;

fn test_imagebase(idb: &IDB) {
    let imagebase = idb.image_base();
    assert_eq!(
        imagebase, 0x10000000,
        "Expected imagebase 0x10000000, got 0x{:x}",
        imagebase
    );
}

fn test_ostype(idb: &IDB) {
    assert_eq!(idb.meta().ostype(), OSType::WIN);
}

fn test_ostype_elf(idb: &IDB) {
    assert_eq!(idb.meta().ostype(), OSType::UNIX);
}

fn main() -> anyhow::Result<()> {
    {
        let idb = common::open(common::PMA_LAB_01_01)?;
        test_imagebase(&idb);
        test_ostype(&idb);
    }
    {
        let idb = common::open(common::ELF_7351F)?;
        test_ostype_elf(&idb);
    }
    Ok(())
}
