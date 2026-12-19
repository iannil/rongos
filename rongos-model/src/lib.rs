//! rongos-model:模型供给(清单、下载、校验、落盘、激活)与本地推理槽位守护。

pub mod cli;
pub mod download;
pub mod gatewayenv;
pub mod hardware;
pub mod manifest;
pub mod oplog;
pub mod paths;
pub mod sha256;
pub mod serve;
pub mod store;
