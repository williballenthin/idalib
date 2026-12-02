mod common;

use idalib::IDB;

// tests/sample.dll exports Install (@1), ServiceMain (@2) and Rest (@3), which forwards to
// KERNEL32.Sleep; IDA adds the PE entry point.
fn test_entries(idb: &IDB) {
    let entries: Vec<_> = idb
        .entries()
        .map(|e| (e.address(), e.name(), e.forwarder()))
        .collect();
    let expected = [
        (0x10001030, "Install", None),
        (0x10001070, "ServiceMain", None),
        (0x10002092, "Rest", Some("KERNEL32.Sleep")),
        (0x10001090, "DllEntryPoint", None),
    ]
    .map(|(address, name, forwarder)| {
        (address, Some(name.to_owned()), forwarder.map(str::to_owned))
    });
    assert_eq!(entries, expected);
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_DLL)?;
    test_entries(&idb);
    Ok(())
}
