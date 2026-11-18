//! memhog agent:每 50ms 分配 1MiB 直到被杀。用于 memory.max OOM 演示。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    let mut hog: Vec<Vec<u8>> = Vec::new();
    let mut mib: u64 = 0;
    loop {
        let mut buf = vec![0u8; 1024 * 1024];
        // musl calloc 对全新 mmap 可能跳过 memset,未触碰页不计入 memory.max——
        // 逐页写一字节强制内核为整块计费,保证 OOM 确定性触发。
        for i in (0..buf.len()).step_by(4096) {
            buf[i] = 1;
        }
        hog.push(buf);
        mib += 1;
        println!("[aid={aid} memhog] allocated {mib} MiB");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
