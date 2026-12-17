//! parent agent:示范 agent 生成 agent(spec §6)——spawn 两个 counter 子 agent,
//! parent=自身、inherit=true(子配额取 min(父, 子声明)),打印子 aid 后长眠,
//! 供 tree 级联终止 / 孤儿挂靠场景演示。
fn main() {
    let me = librongos::self_aid().unwrap_or(0);
    let mut kids = Vec::new();
    for _ in 0..2 {
        let spec = abi::AgentSpec {
            bundle_path: "/agents/counter".into(),
            parent: me,
            quota: abi::Quota::unspecified(),
            inherit: true,
            priority: 0,
            args: vec![],
            labels: std::collections::BTreeMap::new(),
            ro_mounts: vec![],
        };
        match librongos::spawn(&spec) {
            Ok(a) => kids.push(a),
            Err(e) => eprintln!("[aid={me} parent] spawn 失败: {e:?}"),
        }
    }
    let list = kids.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",");
    println!("[aid={me} parent] children={list}");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
