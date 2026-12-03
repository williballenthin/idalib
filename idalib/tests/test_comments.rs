mod common;

use idalib::IDB;

// The ELF loader writes the interpreter, the needed libraries, and the STT_FILE symbols as
// anterior lines at the first address. `readelf -l -d -s tests/sample.elf`:
//   [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
//   (NEEDED)             Shared library: [libc.so.6]
//   11: 0000000000000000     0 FILE    LOCAL  DEFAULT  ABS sample_elf.c
fn test_extra_comments(idb: &IDB) {
    let lines = idb.anterior_comments(idb.meta().min_address());
    for line in [
        "; Interpreter '/lib64/ld-linux-x86-64.so.2'",
        "; Needed Library 'libc.so.6'",
        "; Source File : 'sample_elf.c'",
    ] {
        assert!(lines.iter().any(|l| l == line), "{line:?} not in {lines:?}");
    }
    assert!(idb.posterior_comments(idb.meta().min_address()).is_empty());
    assert!(idb.anterior_comments(0x1129).is_empty());
}

fn main() -> anyhow::Result<()> {
    let idb = common::open(common::SAMPLE_ELF)?;
    test_extra_comments(&idb);
    Ok(())
}
