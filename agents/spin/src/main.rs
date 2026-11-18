//! spin agent:纯空转,烧满一个核直到被杀。用于 cpu.max 节流断言。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    println!("[aid={aid} spin] burning cpu");
    let mut x: u64 = 0;
    loop {
        // black_box 防止空转被编译器优化掉
        x = std::hint::black_box(x.wrapping_add(1));
    }
}
