mod common;

use idalib::IDB;

fn exports(idb: &IDB) -> Vec<(u64, Option<String>, Option<String>)> {
    idb.entries()
        .map(|e| (e.address(), e.name(), e.forwarder()))
        .collect()
}

fn test_entry_point_count(idb: &IDB) {
    // Lab 01-01 exports nothing; IDA records the PE entry point
    assert_eq!(
        exports(idb),
        [(0x100012fa, Some("DllEntryPoint".to_owned()), None)]
    );
}

fn test_export_enumeration(idb: &IDB) {
    // the five exports of the PE export directory, then the PE entry point
    let expected = [
        (0x10004706, "Install"),
        (0x10003196, "ServiceMain"),
        (0x10004b18, "UninstallService"),
        (0x10004b0b, "installA"),
        (0x10004c2b, "uninstallA"),
        (0x10004e4d, "DllEntryPoint"),
    ]
    .map(|(address, name)| (address, Some(name.to_owned()), None));
    assert_eq!(exports(idb), expected);
}

fn test_forwarded_exports(idb: &IDB) {
    // every export of this DLL forwards to a misspelled "vresion.dll"
    let first = exports(idb).into_iter().next();
    assert_eq!(
        first,
        Some((
            0x18003bd32,
            Some("GetFileVersionInfoA".to_owned()),
            Some("vresion.GetFileVersionInfoA".to_owned()),
        ))
    );
}

fn main() -> anyhow::Result<()> {
    {
        let idb = common::open(common::PMA_LAB_01_01)?;
        test_entry_point_count(&idb);
    }
    {
        let idb = common::open(common::PMA_LAB_03_02)?;
        test_export_enumeration(&idb);
    }
    {
        let idb = common::open(common::DLL_EA2876)?;
        test_forwarded_exports(&idb);
    }
    Ok(())
}
