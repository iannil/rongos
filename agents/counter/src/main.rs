//! counter agent:每 500ms 打一个 tick,直到被杀。用于 suspend/resume 与 CPU 节流演示。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    let mut n: u64 = 0;
    loop {
        n += 1;
        println!("[aid={aid} counter] tick {n}");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}
