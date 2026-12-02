mod common;

use idalib::IDB;

fn test_is_debugger_on(idb: &IDB) {
    assert!(!idb.is_debugger_on());
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_is_debugger_on(&idb);
    Ok(())
}
