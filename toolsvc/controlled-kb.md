# 受控知识库

`--kb-catalog` 显式启用受控模式。该进程只提供受控 `kb_search`，不会扫描未列出的原件、读写公开索引或在授权失败后回退。不带此参数仍是原公开文本库。两种部署使用不同的根目录、端口和令牌，禁止将私有目录放入任何公开库、工作区或静态文件服务。

## 本地部署与校验

用服务账户在仓库根目录执行。示例为每次运行创建独立的私有目录。生产部署将 `base` 换成持久化的绝对路径，服务只监听可信回环地址。根、索引目录和控制文件的父目录需预建，归服务账户且权限 0700。上级目录由服务账户或 root 管理，拒绝可被其他用户改写的路径和符号链接。原件与控制文件须为服务账户的单链接普通文件。控制文件使用 0600。查询凭据只交给有权的调用方，禁止写入日志、MCP 参数或应用提示。

```sh
set -eu
umask 077
cargo build --locked --offline -p rongos-toolsvc
base=$(python3 -I -c 'import tempfile,os; print(os.path.realpath(tempfile.mkdtemp(prefix="rongos-kb-")))')
mkdir "$base/originals" "$base/index"
python3 -I - "$base" <<'PY'
from pathlib import Path
from hashlib import sha256
import json, secrets, sys
base = Path(sys.argv[1])
query = secrets.token_hex(32)
(base / 'discovery').write_text(secrets.token_hex(32))
(base / 'space-a.token').write_text(query)
raw = '指南\f第二页\n\nneedle 部署步骤'.encode()
(base / 'originals/guide-v1.txt').write_bytes(raw)
manifest = dict(documents=[dict(id='guide', version=1, kind='text', path='guide-v1.txt',
                  sha256=sha256(raw).hexdigest())],
                grants=[dict(subject='space-a', token_sha256=sha256(query.encode()).hexdigest(),
                             readable=['guide'])])
(base / 'next.json').write_text(json.dumps(manifest))
PY
svc=target/debug/rongos-toolsvc
set -- --token-file "$base/discovery" --kb-root "$base/originals" --kb-index "$base/index"
"$svc" "$@" --kb-catalog "$base/next.json" --check-kb-catalog
mv "$base/next.json" "$base/catalog.json"
"$svc" "$@" --kb-catalog "$base/catalog.json" --listen 127.0.0.1:9201
```

校验成功输出 `catalog verified`，不监听端口。失败时保持已发布清单不变。由可信控制面串行发布，先写新路径原件和同目录临时清单，校验后用同一文件系统内的 `rename` 原子替换。保留原件、不可变版本的清单、提取记录、授权变更和执行回执。改内容、定位、提取器或来源时都要递增文档版本并更新摘要和旁车。撤权可将对应 `readable` 改为 `[]` 或移除授权，删除文档时同步删掉所有对应许可。恢复时用当前许可重新发布已验证的内容，避免恢复已撤销的旧授权。服务以最新清单为准，版本单调性和防止回滚旧授权由可信发布方保证。发现令牌只在启动时加载，轮换须重启。

## 清单与原文位置

`documents` 中的 `id` 和 `path` 各自唯一，`version` 为正整数，`sha256` 为原件字节的 64 位小写十六进制摘要。`path` 为受管根下的相对路径，不接受隐藏段、空段、反斜杠或 `..`。`text` 实际读取 UTF-8 文本，按换页符分页，按空行分段，页和非空段从 1 编号。返回位置如 `{"page":2,"paragraph":2}`。

媒体旁车由可信外部提取流程提供，作为 `sidecar` 嵌入清单。图像文档示例如下，两个摘要位置均要换成同一张原图的实际摘要。

```json
{
  "id":"scan", "version":3, "kind":"image", "path":"scan-v3.png",
  "sha256":"<原件摘要>", "width":1200, "height":800,
  "sidecar":{
    "version":3, "sha256":"<原件摘要>", "source":"ocr-job-42", "extractor_version":"ocr/2",
    "segments":[{"text":"needle 部署图", "location":{"x":20,"y":40,"width":300,"height":60}}]
  }
}
```

图像以左上角为原点，坐标为非负像素，宽高为正，矩形必须在声明尺寸内。`audio` 和 `video` 将图像尺寸替换为 `"duration_ms":3000`，位置换成 `{"start_ms":100,"end_ms":2500}`，采用毫秒半开区间。旁车须有来源和提取器版本，且版本与摘要和当前文档一致。服务验证摘要、元数据和位置边界，不解码媒体、不执行外部命令。尺寸、时长和转录准确性由外部流程核验。

清单和单个文本各限 1 MiB，单个媒体 32 MiB，清单最多各 1024 篇文档和 1024 份授权。离线全量校验与在线每次可见集合均限原件 64 MiB、提取文本 1 MiB、4096 个片段、单片 64 KiB。超限整次失败。每次搜索在内存重建 BM25 索引，`--kb-index` 仅检查布局，受控模式不使用持久缓存。

## 可选混合检索

清单省略 `embedding` 时只运行 BM25。若部署方确认可向第 15 册网关配置的上游发送查询和获授权的候选片段，在清单顶层与 `documents`、`grants` 并列增加以下字段，沿用上述校验和原子发布流程。示例模型名须换为该部署实际可用的模型。设 `allow` 为 `false` 或移除整个字段可关闭外发。许可适用于整份清单，含禁止向量化材料的库应分开部署或保持关闭。

```json
"embedding": {
  "allow": true, "model": "deployment-embedding", "version": "2026-12-01",
  "dimensions": 1024, "max_tokens": 8192
}
```

这五项必须同时给出。模型名最多 128 字节，版本最多 256 字节，维数为 1 至 8192，网关预扣预算为 1 至 1000000 token。版本由可信发布方维护，同名模型换权重、别名改指或上游变更时须同步换版，ABI 不回传实际模型版本。`--check-kb-catalog` 只校验本地配置和原件，不试调模型。

换版与回退都按以下顺序操作。先原子发布 `allow=false`，确认新查询只走 BM25。暂停搜索入口并确认旧 Toolsvc 和网关的在途请求已结束。超时或未知用量应向网关核实，不能仅靠等待客户端超时判断排空。保持外发关闭，切换上游权重或别名并独立核实实际版本和维数。使用从未用过的清单版本号重新启用，确认首次查询冷建全部候选，再恢复流量。任一步无法确认时保持关闭。同名同维不保证向量兼容，清单版本无法证明实际权重。

混合模式只使用服务进程自己的 `RONGOS_AID`，通过 `RONGOS_GATEWAY_SOCK` 指定的可信绝对路径连接，默认 `/run/rongos/gateway.sock`。由网关通过 `SO_PEERCRED` 核对受管进程和账户。普通独立进程缺少 AID 时返回 `bm25` 和 `missing_aid`，不连接网关。禁止借用调用方身份。MCP 参数和 `kb.docs` 调用方式不变，客户端不能指定模型、向量、授权、网关或凭据。服务没有直连模型的路径。

- 先按主体授权提取，再按 `path_prefix` 缩小片段集合。BM25 统计和余弦检索都在该集合内进行。外发前复核，冷缓存只发送查询及这些片段的文本，包括媒体旁车文本。热缓存只发送查询。按凭据与主体、完整可见语料版本、前缀和模型配置隔离。语料版本含原件摘要、文档版本、提取规则、旁车文本和位置。缓存只存片段向量，进程内最多 8 组，先进先出，重启清空。每次返回前复核原件、主体、全部可见文档和模型配置，变化时整单拒绝并放弃写入。撤权不能收回已发出的请求。
- 每次至多一批，查询加候选最多 64 条，总计最多 131072 个向量分量。每条最多 8192 字节，整批 UTF-8 字节最多 `min(max_tokens, 65536)`。字节限额用于限制外发规模，实际 token 数以网关结算为准。连接队列满时快速失败，读写共用 2 秒时限，响应正文最多 2 MiB。超限整批降级，不截掉部分候选，不自动重试。手动重查是新的计费请求。
- 混合排名使用 BM25 与正余弦相似度的倒数排名融合，每路按从 1 起的名次加 `1/(60+名次)`，最后取 `top_k`。混合 `score` 是融合分，`matched_terms` 为 0 的命中来自纯语义召回。`retrieval` 给出实际 `mode`、`reason`、候选片段数 `candidates`、`cache`（`bypass`、`miss` 或 `hit`）、`model`、`model_version`、`dimensions`、`usage` 和随机 `receipt`。向量无效、网关故障、无候选、超限或计量不明均返回 BM25 和原因。配置非法或原件、授权失效直接报错。
- `usage.status` 为 `not_requested`、`settled` 或 `unknown`。仅已结算时报告 `input_tokens`，即使向量随后作废。未知用量附 `reconciliation_id`，未收到编号时为 `null`。超时、网关错误或缺回执均不能据此推断零消费。明确成功且无对账号的 0 token 是已结算零。`auth_denied` 与 `quota_denied` 表示网关在调用上游前拒绝，标记为 `not_requested`。无编号 EINVAL 仍为未知。服务对可能发生计费的请求向 stderr 输出一条 `kb_embedding` JSON 事件，按 `receipt` 关联，终审拒绝时 `outcome` 为 `discarded`，不输出查询、片段、主体、凭据或上游消息。部署方应收集 stderr，按网关账本核对未知消费。进程中断或日志丢失时本地事件不保证持久化。

执行 `cargo test --locked --offline -p rongos-toolsvc --test controlled hybrid::`，可通过真实服务进程、HTTP MCP 和 Unix socket ABI 帧验证上述行为。测试的本地网关替身返回固定向量和用量，不验证生产身份、上游模型质量或真实扣账。

## MCP 接入与复验

`--token-file` 用于 `initialize` 和 `tools/list` 探活。每个 `subject` 使用独立的 32 字节安全随机数，编码为 64 个小写十六进制字符作为 Bearer。清单只存该字符串不含换行的 SHA-256。主体和摘要各自唯一，`readable` 只能列出已存在且不重复的文档 ID。工单调用方须按已验证空间选用独立凭据，经 `kb.docs` 对应的 `kb_search` 发起请求。受控调用和发现必须各自建会话，后续请求与 DELETE 继续携带相同凭据。

受控客户端在新的同主体会话中请求 `rongos/kb_revision`。服务端先消费会话再复核当前可见原件与清单，成功时仅返回 `index_revision`，不产生向量请求。若搜索终审丢弃了已有计量的结果，`isError` 为真，`_meta.discarded` 仅含 `receipt` 和 `usage`。无回执或丢包时不推定费用，不重发。调用方不向 worker 转发错误载荷。

请求示例为 `{"name":"kb_search","arguments":{"query":"needle","top_k":5,"path_prefix":"guide"}}`。主体和许可不从参数读取。结果在 `content[0].text` 的 JSON 中，`total_docs` 为主体可读原件数，路径前缀只收窄候选。BM25 按片段计分。`index_revision` 由凭据摘要、主体、可见文档及其内容、版本、定位、提取器和分词版本决定。每条命中保留 `path`、`score`、`matched_terms`、`snippet`，另带 `id`、`version`、`kind`、`fragment_id`、`sha256`、`location`、`source` 和 `extractor_version`。最终复查原件和当前授权，若可见集合或版本发生变化则丢弃整份结果。已送达客户端的内容无法收回。

执行 `cargo test --locked --offline -p rongos-toolsvc --test controlled -- --nocapture` 可复验 `retrieved`、`revoked`、`reindexed`。`tests/support/mod.rs` 提供独立临时目录、随机凭据、四类来源和真实 HTTP MCP 客户端，媒体使用测试字节及人工旁车。
