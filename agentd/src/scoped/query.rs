//! 只读查询候选。在线交付前仍须在同一任务视图内核实真实对端、撤销、期限和审计。
use super::{
    identity::Grant,
    owned::{current_snapshot, OwnedTable, Owner},
    wire::{self, Request, Response, TaskSummary, WireError, MAX_PACKET_BYTES},
};
use std::{fs::File, io, os::unix::fs::FileExt};

fn owns(peer: u32, grant: &Grant, owner: &Owner, now: u64) -> bool {
    grant.principal == owner.principal
        && crate::control_scope::permits(
            Some(peer),
            (grant.uid, grant.epoch, grant.expires_ms),
            Some((owner.uid, owner.epoch)),
            now,
        )
}

// 调用方已核实授权快照、scope 和目标 aid。
fn may_read(
    peer: u32,
    grant: &Grant,
    owner: &Owner,
    requested: &str,
    action: &str,
    now: u64,
) -> bool {
    if requested != owner.instance_id
        || !matches!(action, "info" | "logs")
        || !grant.allows(action, None)
    {
        return false;
    }
    let actions: Vec<_> = grant.actions.iter().map(String::as_str).collect();
    crate::control_action::target_allowed(action, &actions, owns(peer, grant, owner, now))
}

pub enum Projection {
    Candidate(Vec<u8>),
    Denied(Vec<u8>),
    IoError(Vec<u8>),
}

pub fn project(
    table: &OwnedTable,
    request: &Request,
    grant: &Grant,
    peer_uid: u32,
    now_ms: u64,
) -> Result<Projection, WireError> {
    wire::encode_request(request)?;
    let request_id = match request {
        Request::List { request_id, .. }
        | Request::Info { request_id, .. }
        | Request::Logs { request_id, .. }
        | Request::Spawn { request_id, .. } => request_id,
    };
    let error = |code| {
        wire::encode_response(&Response::Error {
            version: 1,
            request_id: request_id.clone(),
            code,
        })
    };
    let deny = || error(abi::EPERM).map(Projection::Denied);
    if !current_snapshot(grant, peer_uid, now_ms) {
        return deny();
    }

    let target = |aid, instance: &str, action| {
        table.lookup(aid, instance).filter(|row| {
            row.scope == grant.scope
                && may_read(peer_uid, grant, &row.owner, instance, action, now_ms)
                && super::recovery::visible(row, grant)
        })
    };
    let response = match request {
        Request::List { .. } if grant.allows("list", None) => {
            // BTreeMap 的过滤迭代器保留 aid 顺序，无需对全表做额外排序或计数。
            let tasks = table
                .rows()
                .filter(|row| {
                    row.scope == grant.scope
                        && owns(peer_uid, grant, &row.owner, now_ms)
                        && super::recovery::visible(row, grant)
                })
                .map(|row| TaskSummary {
                    task: row.task.clone(),
                    state: row.state(),
                })
                .collect();
            Response::List {
                version: 1,
                request_id: request_id.clone(),
                tasks,
            }
        }
        Request::Info {
            aid, instance_id, ..
        } => {
            let Some(row) = target(*aid, instance_id, "info") else {
                return deny();
            };
            Response::Info {
                version: 1,
                request_id: request_id.clone(),
                task: row.task.clone(),
                state: row.state(),
                template_id: row.template_id.clone(),
                limits: row.limits.clone(),
            }
        }
        Request::Logs {
            aid,
            instance_id,
            tail_lines,
            ..
        } => {
            let Some(row) = target(*aid, instance_id, "logs") else {
                return deny();
            };
            let Some(text) = row
                .log
                .as_ref()
                .and_then(|file| read_tail(file, *tail_lines).ok())
            else {
                return error(abi::EIO).map(Projection::IoError);
            };
            return encode_logs(request_id, &text).map(Projection::Candidate);
        }
        Request::List { .. } | Request::Spawn { .. } => return deny(),
    };
    wire::encode_response(&response).map(Projection::Candidate)
}

/// 只取请求的末 N 行，保留原换行符。完整的早期行不属于请求，不算截断。
/// 读满一帧仍找不到起点时，请求的文本必然超过一帧的净载荷（UTF-8
/// 替换和 JSON 转义都不会缩短字节数），由编码阶段标记实际丢失。
fn read_tail(file: &File, lines: u32) -> io::Result<String> {
    let size = file.metadata()?.len();
    let start = size.saturating_sub(MAX_PACKET_BYTES as u64);
    let mut bytes = vec![0; (size - start) as usize];
    if bytes.is_empty() {
        // 零长度 read_exact_at 不会核实句柄是否可读。
        file.read_at(&mut [0], 0)?;
    } else {
        file.read_exact_at(&mut bytes, start)?;
    }
    let data = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let offset = data
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, b)| **b == b'\n')
        .nth(lines as usize - 1)
        .map_or(0, |(i, _)| i + 1);
    Ok(String::from_utf8_lossy(&bytes[offset..]).into_owned())
}

/// truncated 仅表示请求的尾行因帧上限损失前缀。按紧凑 JSON 的实际转义宽度
/// 反向扫描一次，在字符边界保留最长后缀，最终仍由 v1 编码器检查整帧。
fn encode_logs(id: &str, text: &str) -> Result<Vec<u8>, WireError> {
    let encode = |s: &str, truncated| {
        wire::encode_response(&Response::Logs {
            version: 1,
            request_id: id.into(),
            text: s.into(),
            truncated,
        })
    };
    match encode(text, false) {
        Err(WireError::Length) => (),
        result => return result,
    }
    let mut budget = MAX_PACKET_BYTES - encode("", true)?.len();
    for (index, ch) in text.char_indices().rev() {
        let width = match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{08}' | '\u{0c}' => 2,
            '\0'..='\u{1f}' => 6,
            _ => ch.len_utf8(),
        };
        // true 比 false 短一字节，不能仅靠改标志使未删减的正文看似截断。
        if width > budget || index == 0 {
            return encode(&text[index + ch.len_utf8()..], true);
        }
        budget -= width;
    }
    Err(WireError::Length)
}

#[cfg(test)]
mod tests {
    use crate::scoped::{owned::same_task, wire};

    #[test]
    fn target_reference_needs_both_parts() {
        let task = wire::TaskRef {
            aid: 7,
            instance_id: "i7".into(),
        };
        assert!(same_task(&task, 7, "i7"));
        assert!(!same_task(&task, 7, "old"));
        assert!(!same_task(&task, 8, "i7"));
    }
}
