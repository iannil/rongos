use std::process::Command;

#[test]
fn worker_reports_only_duplicate_counts_and_bytes_without_gateway() {
    let output = Command::new(env!("CARGO_BIN_EXE_worker"))
        .env_clear()
        .args(["--inspect-snapshot-v1", "[[0,7],[1,6],[0,7],[0,7]]"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(
        output.stdout,
        b"snapshot-v1 files=4 bytes=27 duplicates=2 redundant_bytes=14\n"
    );
    assert!(output.stderr.is_empty());
}
