/// 仅判断已筛选动作的目标归属，不授予 Spawn 权限。
///
/// 服务端须先核验调用进程、服务实例与连接绑定，从内核对端凭据取得 `peer`（专用 UID）。
/// `grant` 为系统当前授权的 `(uid, epoch, expires)`，代次 `epoch` 不可复用。
/// 授权缺失或已撤销时须直接拒绝。`owner` 为服务端核实目标任务实例后的 `(uid, epoch)`，
/// 不得采信客户端自报值。无法确认对端或归属时，对应参数传 `None`。
/// `now` 和 `expires` 均为同一可信时钟的毫秒值，到达截止时间即失效。
/// 服务端须在同一授权与任务快照下判定和执行，不得跨请求复用结果。
pub fn permits(
    peer: Option<u32>,
    grant: (u32, u64, u64),
    owner: Option<(u32, u64)>,
    now: u64,
) -> bool {
    let (uid, epoch, expires) = grant;
    uid != 0 && epoch != 0 && peer == Some(uid) && owner == Some((uid, epoch)) && now < expires
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_control_scope() {
        let g = (501, 7, 100);
        assert!(permits(Some(501), g, Some((501, 7)), 99));
        for owner in [None, Some((501, 6)), Some((501, 8)), Some((502, 7))] {
            assert!(!permits(Some(501), g, owner, 99), "owner={owner:?}");
        }
        for peer in [None, Some(0), Some(502)] {
            assert!(!permits(peer, g, Some((501, 7)), 99), "peer={peer:?}");
        }
        assert!(!permits(Some(0), (0, 7, 100), Some((0, 7)), 99));
        assert!(!permits(Some(501), (501, 0, 100), Some((501, 0)), 99));

        assert!(!permits(Some(501), g, Some((501, 7)), 100));
        assert!(!permits(Some(501), g, Some((501, 7)), 101));
        assert!(!permits(Some(501), (501, 7, 0), Some((501, 7)), 0));
        assert!(!permits(Some(501), g, Some((501, 7)), u64::MAX));

        let max_grant = (501, u64::MAX, u64::MAX);
        let max_owner = Some((501, u64::MAX));
        assert!(permits(Some(501), max_grant, max_owner, 0));
        assert!(permits(Some(501), max_grant, max_owner, u64::MAX - 1));
        assert!(!permits(Some(501), max_grant, max_owner, u64::MAX));
    }
}
