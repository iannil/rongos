//! memhog agent:每 50ms 分配 1MiB 直到被杀。用于 memory.max OOM 演示。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    let mut hog: Vec<Vec<u8>> = Vec::new();
    let mut mib: u64 = 0;
    loop {
        hog.push(vec![0u8; 1024 * 1024]);
        mib += 1;
        println!("[aid={aid} memhog] allocated {mib} MiB");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
