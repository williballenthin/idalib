// Every add-on that the license reports gives true, with the code as reported only.
fn test_valid_add_ons() {
    let add_ons = idalib::valid_add_ons();
    assert!(!add_ons.is_empty(), "the test license has no add-on");
    for add_on in &add_ons {
        assert!(idalib::has_valid_add_on(add_on), "{add_on}");
        assert!(!idalib::has_valid_add_on(add_on.to_lowercase()), "{add_on}");
        assert!(!idalib::has_valid_add_on(format!("{add_on}\0")), "{add_on}");
    }
}

fn test_unknown_add_on() {
    assert!(!idalib::has_valid_add_on("NO-SUCH-ADD-ON"));
    assert!(!idalib::has_valid_add_on(""));
}

fn main() -> anyhow::Result<()> {
    assert!(idalib::is_valid_license());
    test_valid_add_ons();
    test_unknown_add_on();
    Ok(())
}
