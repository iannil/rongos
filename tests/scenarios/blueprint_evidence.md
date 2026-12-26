# 蓝图验收归档与检查

按[跨图验收册](../../docs/superpowers/plans/2026-12-22-rongos-blueprint-acceptance.md)先在获授权的隔离测试环境执行业务操作，核对关联 ID、审计和实际副作用。缺设备、适配器、权限或实测输出时保持未验。`collect` 只接收已脱敏的现场记录，`status` 和 `check` 只读材料。工具不会执行 `command`、访问上游、操作设备或生成签收，也不验证签名、人员身份和业务结论的真实性。

## 准备现场目录

从仓库根目录运行，使用 Python 3.8+ 标准库和支持 `dir_fd`、`O_NOFOLLOW` 的 macOS 或 Linux。每轮在仓库外建独立、私有、可持久保存的目录，限制访问。以下命令在干净的被测版本上执行。若在其他主机归档，使用实际被测提交及版本，勿用归档主机的版本代替。

```sh
umask 077
export RUN="$(mktemp -d "$HOME/rongos-evidence.XXXXXXXX")"
export RUN="$(cd "$RUN" && pwd -P)"
export EVIDENCE_ROOT="$RUN/archive"
export REVISION="$(git rev-parse HEAD)"
mkdir "$EVIDENCE_ROOT"
mkdir -p "$RUN/input/G/02"
```

采集用的配置、字段、输入和输出都放在仓库外。使用物理路径，避开 macOS 的 `/var`、`/tmp` 别名。拒绝 `..`、符号链接、硬链接文件、非普通文件和祖先含 `.git` 的采集路径。预先建好归档根目录。采集和复核时保持输入稳定，同一目录由一人写入，禁止并发修改。文件名和路径也不得含凭据。

## 按现场填写两份 JSON

下列尖括号表示必须换成现场值的说明。JSON 不展开变量。两份文件均为无重复键的 UTF-8 对象，分别不超过 64 KiB，严格按所列字段填非空字符串。草稿和正式记录各自也有 64 KiB 上限，须为复核人留出空间。

`$RUN/site.json` 指定本次实测的归档位置、版本和实际执行人。不同执行人分别使用自己的配置。同一轮共用根目录和版本，另存构建、设备、授权范围等脱敏记录。

```json
{
  "root": "<EVIDENCE_ROOT 的绝对物理路径>",
  "revision": "<被测提交的 40 位小写十六进制值>",
  "environment": "<服务端、客户端、Bundle、镜像版本及现场环境标识>",
  "actor": "<实际执行人标识>"
}
```

`$RUN/input/G/02/kb-search.fields.json` 描述 G 路 02 分册的一次实际检索。按 [ROUTES 和 CASES](blueprint_evidence.py) 选择其他用例。`revision` 与现场配置一致，`trace` 要能定位到对应 CLI、HTTP、UDS 和业务记录。`command` 只写已执行操作的脱敏文本。无需也不能提供 `reviewer`、`verdict` 或 `sha256`。

```json
{
  "flow": "G",
  "module": "02",
  "case": "kb-search",
  "revision": "<同一被测提交的完整值>",
  "command": "<实际命令或操作入口，已移除凭据>",
  "trace": "<实际关联 ID>",
  "expected": "<事前确定的核对条件>",
  "observed": "<实测结果，含失败和副作用>"
}
```

## 采集与独立复核

1. 将实际脱敏日志放在 `$RUN/input/G/02/kb-search.log`。输入路径最后三级必须与 CLI 及字段中的路径、分册、用例一致。使用非空白 UTF-8 文本，不能含 NUL，每行含换行最多 1 MiB。先人工清除凭据和隐私数据。工具会拒绝常见授权头、Cookie、令牌、密码、私钥和带认证信息的 URL 等模式，可能误报或漏报，无法判定日志内容是否属于所声明的实测。不要把敏感原文交给工具。
2. 运行下面的 `collect`。它先检查输入，再按原字节复制日志并复算 SHA-256。返回 0 和 `pending` 仅表示采集成功。新文件为私有文件，同一位置已有 `.log`、`.pending.json` 或 `.json` 中任何一份均拒绝写入。若断电留下缺件，保留原件，另建受控目录重新采集，不要覆盖或补造材料。

```sh
python3 -IB tests/scenarios/blueprint_collect.py collect "$RUN/site.json" G 02 kb-search \
  "$RUN/input/G/02/kb-search.log" "$RUN/input/G/02/kb-search.fields.json"
```

3. 将归档中的 `G/02/kb-search.log` 与 `G/02/kb-search.pending.json` 交给独立复核人。草稿的 `reviewer` 为空，`verdict` 为 `pending`。此时检查器必须失败。复核人按验收册核对原始记录、日志摘要、版本、授权、拒绝或恢复效果，并在外部流程留存实际签收依据。
4. 复核人另行新建 `G/02/kb-search.json`，保留日志与草稿不变。正式 JSON 只允许相对草稿改变 `reviewer` 和 `verdict` 两个字段。仅实际通过独立复核时才可填 `pass`，未通过或未复核不得签作通过。脚本不提供签收命令。既有归档可只含 `.log` 与正式 `.json`，若存在草稿则额外核对两份记录。

采集、状态查询和清单检查使用同一身份规则。`actor` 和正式记录的 `reviewer` 须为非空可打印字符串，不能只含空格和零宽组合标记。工具拒绝控制字符（含 NUL）、零宽格式符、不可见填充符、变体选择符和孤立代理码。归档保留原文，仅在判定独立性时依次做 Unicode NFKC 规范化、大小写折叠、去除全部空白和 NFC 规范化。两者处理后必须不同。

## 查清单和缺件

```sh
python3 -IB tests/scenarios/blueprint_collect.py status "$RUN/site.json" ALL
python3 -IB tests/scenarios/blueprint_collect.py status "$RUN/site.json" G --missing
```

`status` 默认 `ALL`，逐项列出 153 对，也可选 A 至 H 任一路径。标准输出为 JSON，`summary` 按路径统计，`items` 列出用例相对路径、状态、缺失文件名及可用的错误原因。`--missing` 保留所有未齐项，包括损坏和待复核，汇总仍按完整范围计算。清单遇到单项错误会继续。只有所选材料全部齐全时退出 0，有缺件、待复核或无效项均非零。配置或根目录错误先修复再查。

| 状态 | 含义 |
| --- | --- |
| `missing` | 缺日志、元数据或整个用例目录 |
| `pending` | 日志和草稿校验通过，仍缺独立复核记录 |
| `invalid` | 身份、摘要、复核、文件类型或其他校验失败 |
| `complete` | 所需材料满足检查器条件，业务结论仍以实际复核为准 |

## 原检查器与单测

```sh
python3 -I tests/scenarios/blueprint_evidence.py "$EVIDENCE_ROOT" A "$REVISION"
python3 -I tests/scenarios/blueprint_evidence.py "$EVIDENCE_ROOT" ALL "$REVISION"
```

`check(root: Path, flow: str, revision: str) -> int` 返回完整对数，CLI 成功输出 `inventory checked N`。遇到首个错误即非零退出，按标准错误中的位置核对。日志摘要按留存字节分块计算，`sha256` 为 64 位小写十六进制值。

`make test-blueprint-evidence` 只跑检查器单测。两个工具一起验证用以下命令，所有样本均在临时目录，仅用于单测。

```sh
python3 -IB -m unittest discover -s tests/scenarios -p 'test_blueprint_*.py' -v
```
