//! longrun agent:永久睡眠。用于 wall 配额强制演示。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    println!("[aid={aid} longrun] sleeping forever");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
