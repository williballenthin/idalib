// each test binary uses some of these samples
#![allow(dead_code)]

use std::ops::Deref;
use std::path::{Path, PathBuf};

use anyhow::Context;
use idalib::IDB;
use tempfile::TempDir;

pub const PMA_LAB_01_01: &str = "Practical Malware Analysis Lab 01-01.dll_";
pub const PMA_LAB_03_02: &str = "Practical Malware Analysis Lab 03-02.dll_";
pub const PMA_LAB_16_01: &str = "Practical Malware Analysis Lab 16-01.exe_";
pub const ELF_7351F: &str = "7351f8a40c5450557b24622417fc478d.elf_";
pub const DLL_EA2876: &str =
    "ea2876e9175410b6f6719f80ee44b9553960758c7d0f7bed73c0fe9a78d8e669.dll_";

/// A database opened on a copy of a sample, because IDA writes its database files next to the
/// input.
pub struct Opened {
    // fields drop in order, so the database closes before its directory is removed
    idb: IDB,
    _dir: TempDir,
}

impl Deref for Opened {
    type Target = IDB;

    fn deref(&self) -> &IDB {
        &self.idb
    }
}

pub fn open(sample: &str) -> anyhow::Result<Opened> {
    let dir = TempDir::new()?;
    let dst = dir.path().join(sample);
    std::fs::copy(sample_path(sample), &dst)
        .with_context(|| format!("cannot copy sample: {sample}"))?;
    let idb = IDB::open(&dst)?;
    Ok(Opened { idb, _dir: dir })
}

fn sample_path(sample: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests")
        .join(sample)
}
