//! echo agent:打印参数后退出(exit 0)。用于生命周期全链路冒烟。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    let args: Vec<String> = std::env::args().skip(1).collect();
    println!("[aid={aid} echo] {}", args.join(" "));
}
