mod common;

use idalib::IDB;

// tests/sample.dll:
// .text:10001031 68 00 20 00 10          push    offset Name     ; "SampleMutex"
// .text:10001036 6A 00                   push    0
fn test_xrefs(idb: &IDB) {
    let to: Vec<_> = idb.xrefs_to(0x10002000).map(|x| x.from()).collect();
    assert_eq!(to, [0x10001031]);

    // the next instruction, then the string
    let from: Vec<_> = idb.xrefs_from(0x10001031).map(|x| x.to()).collect();
    assert_eq!(from, [0x10001036, 0x10002000]);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_xrefs(&idb);
    Ok(())
}
