mod common;

use idalib::IDB;

fn test_entry_point_count(idb: &IDB) {
    // Lab 01-01 exports nothing; IDA records the PE entry point, with its address as the ordinal
    let entries: Vec<_> = idb
        .entries()
        .map(|e| (e.address(), e.ordinal(), e.name(), e.forwarder()))
        .collect();
    assert_eq!(
        entries,
        [(
            0x100012fa,
            0x100012fa,
            Some("DllEntryPoint".to_owned()),
            None
        )]
    );
}

fn test_export_enumeration(idb: &IDB) {
    // Practical Malware Analysis Lab 03-02.dll_ has five named exports.
    let entries: Vec<_> = idb.entries().collect();

    // From the PE export directory:
    //   ord=1 addr=0x10004706 name="Install"
    //   ord=2 addr=0x10003196 name="ServiceMain"
    //   ord=3 addr=0x10004b18 name="UninstallService"
    //   ord=4 addr=0x10004b0b name="installA"
    //   ord=5 addr=0x10004c2b name="uninstallA"
    //
    // IDA may also add the PE entry point itself, so we check that the
    // named exports are a *subset* rather than the full set.
    let expected = [
        ("Install", 0x10004706, 1u64),
        ("ServiceMain", 0x10003196, 2),
        ("UninstallService", 0x10004b18, 3),
        ("installA", 0x10004b0b, 4),
        ("uninstallA", 0x10004c2b, 5),
    ];

    for (exp_name, exp_addr, exp_ord) in &expected {
        let found = entries
            .iter()
            .find(|e| e.name().as_deref() == Some(*exp_name));
        assert!(
            found.is_some(),
            "did not find expected export `{exp_name}` in {entries:?}"
        );
        let e = found.unwrap();
        assert_eq!(e.address(), *exp_addr, "address mismatch for `{exp_name}`");
        assert_eq!(e.ordinal(), *exp_ord, "ordinal mismatch for `{exp_name}`");
        assert!(
            e.forwarder().is_none(),
            "`{exp_name}` should not be a forwarded export"
        );
    }
}

fn test_forwarded_exports(idb: &IDB) {
    // every export of this DLL forwards to a misspelled "vresion.dll"
    let entry = idb
        .entries()
        .find(|e| e.ordinal() == 1)
        .expect("export with ordinal 1");
    assert_eq!(entry.address(), 0x18003bd32);
    assert_eq!(entry.name().as_deref(), Some("GetFileVersionInfoA"));
    assert_eq!(
        entry.forwarder().as_deref(),
        Some("vresion.GetFileVersionInfoA")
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
