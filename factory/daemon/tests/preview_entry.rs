#[test]
fn preview_entry_refuses_direct_host_launch_even_with_valid_arguments() {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_preview"))
        .env_clear()
        .env("RONGOS_AID", "1")
        .env("RONGOS_HOST_PID", "10")
        .args(["/mnt/rongos/preview/app/run.sh", "--healthcheck"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(126));
}
