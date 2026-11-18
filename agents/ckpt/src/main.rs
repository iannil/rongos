//! ckpt agent:示范 agent_checkpoint(spec §5/§9)——每秒上报自身状态摘要,
//! OS 落盘 /var/lib/rongos/agents/<aid>/checkpoint,内容语义归 agent。
fn main() {
    let aid = librongos::self_aid().unwrap_or(0);
    let mut n = 0u32;
    loop {
        n += 1;
        let payload = format!("ckpt aid={aid} tick={n}");
        match librongos::checkpoint(payload.as_bytes()) {
            Ok(()) => println!("[aid={aid} ckpt] saved tick={n}"),
            Err(e) => println!("[aid={aid} ckpt] checkpoint 失败: {e:?}"),
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}
