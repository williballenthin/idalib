use std::thread;

fn test_try_init_library() {
    let first = idalib::try_init_library().unwrap();
    let second = idalib::try_init_library().unwrap();
    assert!(std::ptr::eq(first, second));
}

fn test_msg_from_another_thread() {
    let result = thread::spawn(|| idalib::msg("a message from another thread\n"))
        .join()
        .unwrap();
    assert!(result.is_ok());
}

fn main() {
    test_try_init_library();
    test_msg_from_another_thread();
}
