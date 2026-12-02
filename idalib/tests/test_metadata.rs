mod common;

use idalib::IDB;
use idalib::meta::OSType;

fn test_image_base(idb: &IDB) {
    assert_eq!(idb.image_base(), 0x10000000);
}

fn test_ostype_dll(idb: &IDB) {
    // IDA 9.5 sets no OS type bit for tests/sample.dll, which has no C runtime
    assert_eq!(idb.meta().ostype(), OSType::empty());
}

fn test_ostype_elf(idb: &IDB) {
    assert_eq!(idb.meta().ostype(), OSType::UNIX);
}

fn main() -> anyhow::Result<()> {
    {
        let idb = common::open(common::SAMPLE_DLL)?;
        test_image_base(&idb);
        test_ostype_dll(&idb);
    }
    {
        let idb = common::open(common::SAMPLE_ELF)?;
        test_ostype_elf(&idb);
    }
    Ok(())
}
