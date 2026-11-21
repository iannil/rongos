# rongos M5:本地智能 — 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** OS 自身带模型并默认用本地推理——agsh 自然语言入口(B)、health 特权 service agent(C,执行即调度 hint A)、gateway 第三上游 local 回落,全部落在"确定性协议 + mock 双轨"测试纪律内。

**Architecture:** llama-server(静态 musl,Alpine 容器构建)+ Qwen3-0.6B Q8 GGUF 装进 900MB ext4 模型盘(`make model-disk` 幂等产物,git-ignored);init.sh 检测模型盘即拉起 llama-server(127.0.0.1:8901);系统行为路径(agsh NL / health 判定)ureq 直连不走 gateway 零记账,agent 任务路径默认远端、env 键显式 opt-in 回落 local;`rongos_nl=on|mock|off` 三档,缺省 mock(固定映射表,全场景确定性);health agent 经现有 ABI(kill_tree/suspend deep/loop spawn)处置。

**Tech Stack:** llama.cpp e412c6f(静态 musl,双臂通用核配方)、Qwen3-0.6B-GGUF(sha256 9465e63a…bb031)、e2fsprogs 1.47 `mke2fs -d`(容器内免 loop 挂载打盘)、ureq 3.5.2(agsh 新增依赖)、OrbStack 2.2.5 / qemu-system-aarch64 hvf。

**Spec:** `docs/superpowers/specs/2026-11-21-rongos-m5-local-intelligence-design.md`

## Global Constraints

- **POSIX sh**:image/init.sh、tests/run-qemu.sh、tests/scenarios/*.sh 不用 bash 数组/`[[ ]]`;**POSIX make**:recipe 退出码直通,不接吞码管道;docker 命令全部 `--platform` 钉死(alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc 双架构 manifest 同一 digest,rongos/build[-arm64] 沿 M4 digest)
- **缺省 mock**:测试与默认形态恒 `rongos_nl=mock`(init 缺省不解析任何键也为 mock);`on` 只进 make demo / make run-hvf 演示形态;llama-server 未就绪(无模型盘/未 ready)时 `on` 等效降级输出 `nl: 智能功能不可用,确定性命令仍可用`
- **模型盘纪律**:`make model-disk` 幂等(有盘直接"model-disk: up to date"退出不重打);mke2fs 必须容器内、源目录 staging 是**容器内**路径(Plan Task 0 实证:bind mount 目录在 -d 下 xattr 失败;staging 里塞目标盘自身必炸 "Could not allocate block");磁盘特性 `-O ^64bit,^metadata_csum`(6.12.8 tinyconfig ext4 不带 64bit/metadata_csum,盘侧主动对齐);模型盘产物 `$(BUILDDIR)/model-disk.img` 归入 clean 清单;HF 下载走 **hf-mirror.com**(主站本机不通),sha256 钉死 9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031
- **语义零变化**:gateway mock/anthropic 面零变化(记账/注册/SO_PEERCRED 判据逐字);run-qemu.sh 既有八场景判据逐字;agentd 零改动(M5 全部需求点已被 agentd/procexport/ABI 现有面覆盖);非 NL 输入(`agent`/`exit`/`help` 开头)路径零改动
- **硬分层落地判据**:系统行为(B 解析、C 判定)只连 llama-server(127.0.0.1:8901),零 gateway 记账;agent LLM 任务默认 anthropic/gateway,`RONGOS_LLM_FALLBACK_LOCAL=1`(init 从 cmdline `rongos_fallback_local=1` 注入)才回落 local
- **本地 URL 常量**:llama-server `http://127.0.0.1:8901/v1/chat/completions`(init 拉起段);gateway local 上游 env `RONGOS_LLM_LOCAL_UPSTREAM`(缺省 `http://127.0.0.1:8901/v1/chat/completions`);mock 本地解析固定文案字面:`nl-mock: 智能功能不可用,确定性命令仍可用`(off/mock 档输出)与 `nl: <cmd>`(mock 档命中映射表回显)+ 同行真实执行
- **性能参数**:演示/推理形态恒 `-accel hvf -cpu host -smp 4 -m 2048M`;llama-server `-t 4`;内存对齐 M4 场景缺省 512M 不变(八场景零回归闸)
- **key/模型盘安全**:`.anthropic_key` 流程照 M4($$VAR 延迟 + @umask 077 + 0600);模型盘不入 git(沿用 `build*/` ignore 规则,`model-disk.img` 已被覆盖);make demo 打印命令不含 key、模型盘只在演示 VM 内持有
- **health agent 执行边界**:只经 librongos 现有 ABI 处置(kill_tree / suspend deep / spawn loop)——agentd 是唯一裁决者,零新 ABI 零特权后门;C 的全部动作与用户敲命令同权同责
- **测试卫生**:全量 cargo 测试 ≥ 50 双 target 零 warning;make test(x86)八场景 + 新增两场景 nl_demo(=spec §3.6 nl_mock)/ health_demo(=spec §3.6 health_agent)全 PASS;spec §3.6 的 local_fallback 判据落 gateway 单测(Task 5 `handle_falls_back_to_local_only_when_enabled`)不进 QEMU 场景——回落是 gateway 进程内分支,mock 双轨单测即可断言;make test-aarch64 维持八场景(新增两场景 x86 单臂——arm64 场景面零回归闸,arm64 新能力经 test-hvf 冒烟覆盖)
- **fresh-clone**:kernel 冷下载规避沿用(worktree 内 make build-image-aarch64 先行构建,T7 直接复用);最终 make test(x86 双场景新增)全绿
- **仓库注释风格**:中文、解释"为什么"
- **worktree 纪律**:SDD 执行期间禁 `git -C <path> status`;复合命令一律拆分单独跑;GitHub clone 走 ssh(git@github.com:rongos/rongos.git),fetch/push 不断网(会话网络断点记录在案,已恢复)

---

### Task 0: 探针(Task 0 已完成,2026-11-21 计划期重跑)

探针六项全通(此前 2026-11-21 早段四项 + 计划期重验 2 项):

1. **llama-server x86_64 静态 musl 构建通过**(`GGML_OPENMP=OFF` + `GGML_CPU_ALL_VARIANTS=OFF` + `GGML_NATIVE=OFF` + `BUILD_SHARED_LIBS=OFF`):`llama-server-x64-repro` 为 `ELF 64-bit LSB executable, x86-64, statically linked, stripped`——Task 3 x86 臂零阻塞
2. **aarch64 llama-server 可复现构建通过**:相同 cmake 产出 `llama-server-a64-repro`(stripped 静态 ARM aarch64);**BUILD_SHARED_LIBS=OFF 是硬前提**——漏掉时 llama.cpp master(e412c6f)会构建 libllama-server-impl.so 导致 `attempted static link of dynamic object` 链接失败(spec §3.1 的坑清单需补这条,Task 3 代码块已内置)
3. **mke2fs 1.47.0 `-d` 打盘通路**(alpine e2fsprogs):`-t ext4 -O ^64bit,^metadata_csum -d <staging>` 产出 6.12.8 内核可挂载盘,实盘 boot 挂载+推理全链 **INFER 126.6 tok/s**(全流程端到端重验,含 mke2fs 打盘→mount→llama-server→OpenAI 接口→40 token 生成);容器内 staging 目录避开 macOS bind mount xattr 失败(`/w/src` 在 bind mount 下报 `set_inode_xattr: No such file or directory`,需先 `cp -a /w/src/. /staging/`)
4. **模型盘特性对齐**:alpine mke2fs 默认 64bit+metadata_csum;6.12.8 tinyconfig ext4 内核不带这两特性;探针盘带 journal 但不带 64bit/metadata_csum,挂载正常 → 计划钉死 `-O ^64bit,^metadata_csum`
5. **hf-mirror.com 可达性+完整性**:对 `Qwen/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q8_0.gguf` 200MB/1MB/200KB 三档 range hash 与本地探针文件逐字节一致(302→206,Range 下载走通);文件大小 **639446688** 字节
6. **hf 顶流 6.4GB 拒载**:本机网络到 hf-mirror.com 上行有限,Task 1 脚本必须 Range/校验失败显式 FAIL(不做断点续传,YAGNI)

遗留(spec 风险表已回填,无阻塞):alpine 3.20 digest 双架构验证通过(d9e853e87e…);llama.cpp e412c6f 构建配方 Task 0 实证稳定。

**裁定记录**:探针在计划期补齐 Task 3/4 所需全部钉版数值(见 Global Constraints),Task 0 不派实现者。

---

### Task 1: 模型盘构建通路(Makefile model-disk 目标)

**Files:**
- Modify: `Makefile`(新增 model-disk / model-disk-aarch64 目标 + llama-build 静态构建段)
- Create: `Makefile` 内 recipe(无新文件)
- Test: 手工构建命令(本任务验证步)

**Interfaces:**
- Consumes: Task 0 探针钉版数值(alpine digest、llama.cpp sha、模型 sha256、mke2fs 参数)
- Produces: `$(BUILDDIR)/model-disk.img`(900MB ext4,内含 `/model.gguf` + `/bin/llama-server`)——Task 2/3/4 消费;`make model-disk`(x86 臂,含 amd64 llama-server)与 `make model-disk-aarch64`(arm64 臂)目标名
- 幂等不变式:目标产物存在时退出,不重打(强制重打:先 `make clean-model-disk` 或手动 rm)

- [ ] **Step 1: 在 Makefile 中追加 llama.cpp 静态构建 + 模型盘 recipe**

在 Makefile `# ---- M4 演示通路(OrbStack)----` 分节之前插入以下完整块(变量命名沿用 `A_` 双架构参数表风格,但此目标 x86/arm64 两臂各自构建 llama-server,代码块里明写两份,不用 `define ... call` 简化——两臂差异不止 CPU 变体,明写更防抄错):

```make
# ---- M5 本地智能:模型盘构建(hf 下载 + llama-server 静态构建 + ext4 打盘)----
# Task 0 探针实证(2026-11-21):
# ① llama.cpp master e412c6f 静态 musl 构建:BUILD_SHARED_LIBS=OFF 是硬前提——缺它
#    会编出 libllama-server-impl.so,静态链接报 "attempted static link of dynamic
#    object"(与 GGML_OPENMP=OFF 防 libgomp 同型,都是"默认开=静态必炸");ARMV8_2=ON
#    在 hvf 下零 trap(x86 臂 GGML_CPU_ALL_VARIANTS=OFF+GGML_NATIVE=OFF 走通用核)
# ② mke2fs -d 打盘:e2fsprogs 1.47 支持免 loop 挂载 populate;**staging 必须是容器
#    内路径**——bind mount 目录在 -d 下报 set_inode_xattr 失败(macOS xattr 语义差);
#    staging 内不能放目标盘自身(自包含占满 inode 报 "Could not allocate block")
# ③ -O ^64bit,^metadata_csum:alpine mke2fs 默认带这两特性,6.12.8 tinyconfig 的
#    ext4 内核不带——盘侧主动对齐,否则 guest mount 不识别
# ④ HF 主站本机网络不通,下载走 hf-mirror.com(302→206 Range 实证);sha256 钉死
#    9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031(639446688 字节)
MODEL_IMG_SIZE := 900m
LLAMA_REF := e412c6f468b7b9e0f16f2540244236f8ad68e9ae
ALPINE := alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
MODEL_SHA256 := 9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031
MODEL_URL := https://hf-mirror.com/Qwen/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q8_0.gguf

.PHONY: clean-model-disk
clean-model-disk:
	rm -f build/model-disk.img build-aarch64/model-disk.img build/llama-server-amd64 build/llama-server-aarch64

# 幂等语义:产物在即跳过(重打先 clean-model-disk);下载 sha256 失配即 FAIL 不落盘
# (Model download 用 curl -L,302 跟进;Range 断传 YAGNI——网络抖动直接重来,
#  610MB 在本机实测分钟级)。
# llama-server 两臂分别构建进 build/(amd64)与 build-aarch64/(aarch64),独立产物,
# 打盘时各自挑对应的塞——不用 define 模板:两臂 CPU 变体差异明写防抄错。
build/llama-server-amd64:
	mkdir -p build
	docker run --rm --platform linux/amd64 -v $(CURDIR)/build:/out $(ALPINE) sh -c \
	  'apk add --no-cache build-base cmake git linux-headers samurai >/dev/null 2>&1 \
	   && git clone -q --depth 1 https://github.com/ggml-org/llama.cpp \
	   && cd llama.cpp && test "$$(git rev-parse HEAD)" = "$(LLAMA_REF)" || { echo SHA-MISMATCH; exit 1; } \
	   && cmake -B build -DGGML_OPENMP=OFF -DGGML_CPU_ALL_VARIANTS=OFF -DGGML_NATIVE=OFF \
	        -DBUILD_SHARED_LIBS=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
	        -DLLAMA_BUILD_SERVER=ON -DCMAKE_EXE_LINKER_FLAGS="-static" \
	   && cmake --build build --target llama-server -j4 \
	   && strip build/bin/llama-server \
	   && cp build/bin/llama-server /out/llama-server-amd64 \
	   && echo LLAMA-AMD64-OK'

build/llama-server-aarch64:
	mkdir -p build
	docker run --rm --platform linux/arm64 -v $(CURDIR)/build:/out $(ALPINE) sh -c \
	  'apk add --no-cache build-base cmake git linux-headers samurai >/dev/null 2>&1 \
	   && git clone -q --depth 1 https://github.com/ggml-org/llama.cpp \
	   && cd llama.cpp && test "$$(git rev-parse HEAD)" = "$(LLAMA_REF)" || { echo SHA-MISMATCH; exit 1; } \
	   && cmake -B build -DGGML_OPENMP=OFF -DGGML_CPU_ARMV8_2=ON -DGGML_NATIVE=OFF \
	        -DBUILD_SHARED_LIBS=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
	        -DLLAMA_BUILD_SERVER=ON -DCMAKE_EXE_LINKER_FLAGS="-static" \
	   && cmake --build build --target llama-server -j4 \
	   && strip build/bin/llama-server \
	   && cp build/bin/llama-server /out/llama-server-aarch64 \
	   && echo LLAMA-AARCH64-OK'

# 下载走 hf-mirror(主站不通);curl -L 跟 302;先下临时文件,sha256 对上才改名
build/model.gguf:
	curl -L --fail -o build/model.gguf.tmp $(MODEL_URL)
	echo "$(MODEL_SHA256)  build/model.gguf.tmp" | shasum -a 256 -c -
	mv build/model.gguf.tmp build/model.gguf

# x86 模型盘:amd64 llama-server + 模型(打盘走容器内 staging,规避 macOS xattr)
build/model-disk.img: build/model.gguf build/llama-server-amd64
	docker run --rm --platform linux/amd64 -v $(CURDIR)/build:/out $(ALPINE) sh -c \
	  'apk add --no-cache e2fsprogs >/dev/null 2>&1 \
	   && rm -rf /staging && mkdir -p /staging/bin \
	   && cp /out/model.gguf /staging/model.gguf \
	   && cp /out/llama-server-amd64 /staging/bin/llama-server \
	   && mke2fs -t ext4 -O ^64bit,^metadata_csum -d /staging -L RONGOS-MODEL \
	        /out/model-disk.img $(MODEL_IMG_SIZE) \
	   && echo MODEL-DISK-OK'
	@echo "model-disk: build/model-disk.img 就绪"

build-aarch64/model.gguf: build/model.gguf
	cp build/model.gguf build-aarch64/model.gguf

build-aarch64/model-disk.img: build-aarch64/model.gguf build/llama-server-aarch64
	docker run --rm --platform linux/arm64 -v $(CURDIR)/build-aarch64:/out $(ALPINE) sh -c \
	  'apk add --no-cache e2fsprogs >/dev/null 2>&1 \
	   && rm -rf /staging && mkdir -p /staging/bin \
	   && cp /out/model.gguf /staging/model.gguf \
	   && cp /out/llama-server-aarch64 /staging/bin/llama-server \
	   && mke2fs -t ext4 -O ^64bit,^metadata_csum -d /staging -L RONGOS-MODEL \
	        /out/model-disk.img $(MODEL_IMG_SIZE) \
	   && echo MODEL-DISK-OK'
	@echo "model-disk-aarch64: build-aarch64/model-disk.img 就绪"

model-disk: build/model-disk.img
	@echo "model-disk: up to date"

model-disk-aarch64: build-aarch64/model-disk.img
	@echo "model-disk-aarch64: up to date"
```

同一补丁里在 `clean:` 行的 `rm -rf build build-aarch64` 后追加一句注释并**不修改**该行(clean 已覆盖两产物目录,model-disk 产物就在 build*/ 下,天然被清;`clean-model-disk` 是"只清模型盘"的精准入口)。

- [ ] **Step 2: 幂等验证(两臂各跑两遍)**

```sh
make model-disk && make model-disk-aarch64
make model-disk && make model-disk-aarch64
# 第二遍必须只输出 "model-disk: up to date" / "model-disk-aarch64: up to date"
# 不重新下载、不重新构建 llama-server
ls -la build/model-disk.img build-aarch64/model-disk.img
# 各 ~944MB(900MiB)
file build/model-disk.img build-aarch64/model-disk.img  # DOS/MBR boot sector 或 data 皆合理(ext4 头)
```

- [ ] **Step 3: sha256 校验命中验证(故意破坏法)**

```sh
cp build/model.gguf /tmp/m5-model-snapshot.gguf
printf 'x' | cat - /tmp/m5-model-snapshot.gguf > /tmp/m5-model-corrupt.gguf
mv /tmp/m5-model-corrupt.gguf build/model.gguf
make model-disk-aarch64 || echo "sha 失配被拦下(预期)"   # 必须非零退出,不落盘
cp /tmp/m5-model-snapshot.gguf build/model.gguf          # 还原
make model-disk-aarch64                                  # 幂等命中(磁盘未清时直接 up to date;若磁盘无 model.gguf.tmp 前态,重下→校验→重打)
```

- [ ] **Step 4: Commit**

```sh
git add Makefile
git commit -m "feat(m5): model-disk 幂等构建通路(hf-mirror 钉版 + llama.cpp 静态构建 + mke2fs 打盘)"
```

---

### Task 2: 内核 EXT4 + init.sh 模型盘检测/llama-server 拉起

**Files:**
- Modify: `kernel/rongos.cfg`(M5 探针追段)
- Modify: `kernel/rongos-arm64.cfg`(已有 EXT4_FS 追加段——工作区现状,**需 rebase 意识**:本任务在 M5 分支上首改,直接搬该 diff)
- Modify: `image/init.sh`(persist 挂载段之后插入 M5 段)
- Test: boot 冒烟(手工)

**Interfaces:**
- Consumes: Task 1 的 model-disk.img 产物(vda 或 vdb 逐盘探测与 M4 双盘并存兼容:persist-disk 在 `$(BUILDDIR)/persist-disk.img`,model-disk 在 `$(BUILDDIR)/model-disk.img`,两块都挂时 init 探测 vda/vdb 顺序无关)
- Produces: guest 内 llama-server 在 `http://127.0.0.1:8901` 服务(cmdline 不带 `rongos_test` 或 `rongos_test` 场景需要时都拉起;`rongos_llm=mock` 缺省时也拉起,mock 档不消费它但 health_demo 需要它已就绪);`/tmp` 目录存在(llama-server 写临时文件需要,M3b 教训第三现)

- [ ] **Step 1: x86 cfg 补 EXT4(rongos.cfg 尾行追加)**

```make
# M5:模型盘 ext4(容器/OrbStack 内核均有 ext4,mkfs/mount 拷贝零障碍;minix 被宿主
# 侧淘汰——OrbStack/容器内核均无 minix 模块,宿主侧 mkfs/mount 需要 loop 挂载)
CONFIG_EXT4_FS=y
```

注:`kernel/rongos-arm64.cfg` 尾部同样的两行(工作区 uncommitted diff)随本任务一并提交(合并提交说明里注明"探针产物顺手入正式分支")。

- [ ] **Step 2: init.sh 插入 M5 段(persist 挂载段结束、cgroup2 mount 之前)**

在 `image/init.sh` 的 `mkdir -p /var/lib/rongos/agents` 行(`if [ -b /dev/vda ]` 分支末尾)之后、`mount -t cgroup2 none /sys/fs/cgroup` 之前,插入:

```sh
# M5:本地智能层——检测模型盘(vda/vdb 顺序无关,Task 0 探针/实测形态两可)、
# 挂载、拉起 llama-server。检测失败的诚实面:系统其余能力面零变化(不阻塞 boot,
# 不打 dead-on-arrival 标签);llama-server 就绪即 /models/.ready 记号(供 agsh/health
# 观测——文件存在即"本地智能可用",文件不存在即降级,与 llama-server 实际存活
# 解耦:记号由 watch 循环在健康检查通过后创建,失败或退出时删除)。
mkdir -p /models /tmp
MODEL_DEVID=""
for D in vdb vda; do
  if [ -b /dev/$D ] && mount -t ext4 /dev/$D /models 2>/dev/null; then
    MODEL_DEVID=$D
    break
  fi
done
if [ -n "$MODEL_DEVID" ] && [ -f /models/model.gguf ]; then
  echo "rongos: model-disk ready (dev=$MODEL_DEVID)"
  (while :; do
     /models/bin/llama-server -m /models/model.gguf --host 127.0.0.1 --port 8901 -t 4 \
       >/llama.log 2>&1
     rm -f /models/.ready
     echo "rongos: llama-server died — restarting"
     sleep 1
   done) &
  # 就绪判据:/health HTTP 200(wget -q 拿到响应即 200;非 200 时 wget 非零)
  i=0
  while [ $i -lt 240 ]; do
    if wget -q -O- http://127.0.0.1:8901/health >/dev/null 2>&1; then
      echo ready > /models/.ready
      echo "rongos: llama-server ready"
      break
    fi
    i=$((i+1)); sleep 1
  done
  [ $i -lt 240 ] || echo "rongos: llama-server 未就绪(本地智能降级,系统其余照常)"
else
  echo "rongos: 模型盘缺席(本地智能降级,系统其余照常)"
fi
# M5:NL 三档 cmdline → env(cmdline rongos_nl → env RONGOS_NL,agsh 读 env;
# 缺省不解析也不导出——agsh 侧未读到即 mock,诚实缺省)
NL_VAL=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^rongos_nl=\([a-z]*\)$/\1/p' | head -1)
case "$NL_VAL" in on|off|mock) export RONGOS_NL=$NL_VAL ;; esac
```

要点(注释已含):`.ready` 记号是**文件协议**(Task 4 的 agsh NL 以 `/models/.ready` 存在性判"本地智能可用"——不 connect 探测,避免每轮解析都挂 TCP 探测;Task 6 health 不消费 .ready,mock 规则纯本地);watch 循环失败先 rm `.ready` 再 sleep(下一轮健康重建)。

- [ ] **Step 3: 双臂内核重编 + boot 冒烟**

```sh
make image && make image-aarch64
# x86 boot 冒烟(临时,不进 make test;带 model-disk)
rm -f /tmp/m5-smoke-x86.log
qemu-system-x86_64 -m 2048M \
  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
  -drive file=build/persist-disk.img,format=raw,if=virtio \
  -drive file=build/model-disk.img,format=raw,if=virtio \
  -append "console=ttyS0 panic=-1" \
  -display none -chardev "file,id=s0,path=/tmp/m5-smoke-x86.log,append=on" -serial chardev:s0 \
  -no-reboot < /dev/null &
i=0; while [ $i -lt 120 ]; do
  grep -q "llama-server ready" /tmp/m5-smoke-x86.log 2>/dev/null && break
  i=$((i+1)); sleep 1
done
kill %1 2>/dev/null
grep -E "model-disk ready|llama-server ready|llama-server 未就绪|模型盘缺席" /tmp/m5-smoke-x86.log
# 期望:前两行(模型盘 + llama ready),无第三/四行
# arm64 同型冒烟(QEMU_BIN=qemu-system-aarch64,-M virt -cpu host -smp 4 -accel hvf,
# /tmp/m5-smoke-a64.log,判据同)
```

注:x86 `-accel hvf` 不适用(hvf 是 Apple Silicon 专属;x86 臂 Task 3 用 `-accel tcg,multithread=on` 缺省即 tcg——**测试形态零回归**,演示形态才有 hvf);Task 3 的 run-qemu.sh 参数化把这一点写进注释。

- [ ] **Step 4: x86 臂 make test 全量回归(EXT4 加入后零回归闸)**

```sh
make test   # 八场景全 PASS(判据逐字不变,本任务未改任何测试面)
```

- [ ] **Step 5: Commit**

```sh
git add kernel/rongos.cfg kernel/rongos-arm64.cfg image/init.sh
git commit -m "feat(m5): EXT4 进 x86 cfg + init.sh 模型盘检测/llama-server 拉起(.ready 文件协议)"
```

---

### Task 3: run-qemu.sh 双臂参数化升级(hvf/smp/model-disk)+ make test-hvf + test 测试缺省形态零回归

**Files:**
- Modify: `tests/run-qemu.sh`(MODEL_DISK env 参数 + `-smp 4`/内存参数不变缺省 512M)
- Modify: `Makefile`(test-hvf / demo 前置说明,run-hvf 新目标)
- Test: `make test-hvf`(双场景冒烟)+ make test 八场景零回归

**Interfaces:**
- Consumes: Task 2 的 init.sh M5 段(boot 后 llama-server ready 可观测)
- Produces: `MODEL_DISK` env(run-qemu.sh 新增,缺省空);`make test-hvf`(演示形态,双场景);`make run-hvf` / `make run-hvf-x86`(本地推理交互演示,rongos_nl=on rongos_health=1)
- **x86 缺省 byte-identical 纪律**:MODEL_DISK 缺省空、`-smp`/`-m` 不变、判据字节不变——`make test` 在本任务后逐字重跑全 PASS(M4 T3 同款零回归闸)

- [ ] **Step 1: run-qemu.sh 加 MODEL_DISK(boot() 内,DRIVE_ARG 之后)**

在 `DRIVE_ARG=` 判定块之后追加:

```sh
# M5:模型盘透传(存在才挂;nl_demo/health_demo 场景需要,其余场景无盘自动走
# 无模型形态——与 persist-disk 同语义)。MODEL_DISK 缺省空,x86 零回归。
MODEL_DISK="${MODEL_DISK:-}"
MODEL_DRIVE_ARG=""
if [ -f "$MODEL_DISK" ]; then
  MODEL_DRIVE_ARG="-drive file=$MODEL_DISK,format=raw,if=virtio"
fi
```

`boot()` 的 `$QEMU_BIN -m 512M $MACHINE_ARGS $DRIVE_ARG` 行改为:

```sh
  $QEMU_BIN -m 512M $MACHINE_ARGS $DRIVE_ARG $MODEL_DRIVE_ARG \
```

(x86 既有八场景 MODEL_DISK 缺省空 → $MODEL_DRIVE_ARG 空 → 命令行 byte-identical。)

- [ ] **Step 2: Makefile 加 run-hvf / test-hvf 目标**

在 `run-aarch64:` 目标块之后追加:

```make
# M5 演示形态:hvf 直通 + 4 vCPU + 模型盘 + rongos_nl=on(自然语言入口真本地解析)
# + rongos_health=1(演示 health 现场处置)。
# 测试形态零回归:make test 沿 M4 缺省(512M/单 smp/hvf 不入测试路径)。
# x86 臂 TCG 慢但仍可跑(推理 5-10 tok/s 量级,演示价值有限;run-hvf 主推 arm64)
run-hvf: image-aarch64 model-disk-aarch64
	qemu-system-aarch64 -accel hvf -cpu host -smp 4 -m 2048M -M virt \
	  -kernel build-aarch64/Image -initrd build-aarch64/initramfs.cpio.gz \
	  -drive file=build-aarch64/persist-disk.img,format=raw,if=virtio \
	  -drive file=build-aarch64/model-disk.img,format=raw,if=virtio \
	  -append "console=ttyAMA0 rongos_nl=on rongos_health=1 panic=-1" -nographic -no-reboot

run-hvf-x86: image model-disk
	qemu-system-x86_64 -accel tcg -smp 4 -m 2048M \
	  -kernel build/bzImage -initrd build/initramfs.cpio.gz \
	  -drive file=build/persist-disk.img,format=raw,if=virtio \
	  -drive file=build/model-disk.img,format=raw,if=virtio \
	  -append "console=ttyS0 rongos_nl=on rongos_health=1 panic=-1" -nographic -no-reboot

# 演示形态冒烟(自动判据,双臂各跑一轮;demo 预演用,非测试闸)
test-hvf: image-aarch64 model-disk-aarch64
	MODEL_DISK=$(CURDIR)/build-aarch64/model-disk.img \
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	MACHINE_ARGS='-accel hvf -cpu host -smp 4 -m 2048M -M virt' \
	BUILDDIR=build-aarch64 \
	sh tests/run-qemu.sh lifecycle /tmp/rongos-lifecycle-hvf.log "hello-rongos"
	MODEL_DISK=$(CURDIR)/build-aarch64/model-disk.img \
	QEMU_BIN=qemu-system-aarch64 KIMG=build-aarch64/Image \
	INITRD=build-aarch64/initramfs.cpio.gz CONSOLE_DEV=ttyAMA0 \
	MACHINE_ARGS='-accel hvf -cpu host -smp 4 -m 2048M -M virt' \
	BUILDDIR=build-aarch64 \
	sh tests/run-qemu.sh nl_demo /tmp/rongos-nl-hvf.log "nl:"
```

注:`nl_demo` 场景 Task 4 交付;本任务先落 test-hvf 的 nl_demo 调用行(Task 4 完成 nl_demo.sh 前 `make test-hvf` 会报 nl_demo 场景文件缺失——属预期,Task 4 交付后 `make test-hvf` 补全;本任务验证步只用 lifecycle 单场景跑通 MODEL_DISK 通路)。**run-qemu.sh 的 MEMORY_MB/EXTRA_APPEND env 属 Task 6**(本任务不加,避免 Test 步与 Task 6 改动交叠)。

- [ ] **Step 3: x86 八场景 + arm64 八场景零回归闸**

```sh
make test && make test-aarch64   # 各 8 PASS,判据逐字(MODEL_DISK 缺省空通路)
```

- [ ] **Step 4: demo 形态冒烟(lifecycle 带 model-disk,hvf 臂)**

```sh
make test-hvf 2>&1 | head -5    # lifecycle 一场景 PASS(hvf 加速,boot+判据 ~2s)
# (nl_demo 行此时预期报场景文件缺失——Task 4 交付后补跑)
```

- [ ] **Step 5: Commit**

```sh
git add tests/run-qemu.sh Makefile
git commit -m "feat(m5): run-qemu.sh MODEL_DISK 透传 + run-hvf/test-hvf 演示形态目标"
```

---

### Task 4: agsh NL 入口(ureq 直连 llama-server,rongos_nl 三档)

**Files:**
- Modify: `agsh/Cargo.toml`(加 `ureq = { workspace = true }`)
- Modify: `agsh/src/lib.rs`(run_line NL 路由 + mock 映射表 + 降级提示;新增 #[cfg(test)] 4 个)
- Create: `tests/scenarios/nl_demo.sh`
- Test: cargo 单测 + nl_demo 场景(make test x86 臂)

**Interfaces:**
- Consumes: Task 2 init.sh(`/models/.ready` 文件协议、llama-server 8901)
- Produces: `nl_route(line, mode) -> NlOutcome`(单测面);`NlOutcome::{Bypass, MockReply(String), Real(String)}`(三变体;降级语义落在 `MockReply(NL_UNAVAILABLE)`,无独立 Unavailable 变体);cmdline 键 `rongos_nl=on|mock|off`(缺省 mock;init 解析为 env `RONGOS_NL`,agsh 读 env);判据字面 `nl: 智能功能不可用,确定性命令仍可用` / `nl: <cmd>`
- 消费方(Task 3 test-hvf 冒烟调 nl_demo 场景、Task 7 README)只消费判据字面与 cmdline 键名,不消费内部函数

- [ ] **Step 1: 写失败测试(agsh/src/lib.rs tests 模块末尾追加)**

```rust
    // M5:NL 入口三档路由。mock 档是缺省——测试确定性双轨(spec M5 §3.6)。
    // nl_route 纯函数测路由,不触网(ureq 调用在 Real 臂,单独集成)。
    #[test]
    fn nl_route_bypasses_agent_exit_help() {
        assert!(matches!(nl_route("agent spawn /agents/echo", NL_MOCK), NlOutcome::Bypass));
        assert!(matches!(nl_route("exit", NL_MOCK), NlOutcome::Bypass));
        assert!(matches!(nl_route("help", NL_MOCK), NlOutcome::Bypass));
        assert!(matches!(nl_route("  agent ls  ", NL_ON), NlOutcome::Bypass));
    }

    #[test]
    fn nl_route_mock_hits_fixed_table() {
        // 固定映射表:NL → agent 命令(可执行、受 agentd 全部机制约束)
        assert_eq!(
            nl_route("起一个计数器", NL_MOCK),
            NlOutcome::MockReply("agent spawn /agents/counter".into())
        );
        assert_eq!(
            nl_route("列出所有 agent", NL_MOCK),
            NlOutcome::MockReply("agent ls".into())
        );
    }

    #[test]
    fn nl_route_mock_miss_falls_to_hint() {
        // 未命中映射表:mock 档诚实输出固定提示(不是假推理),系统其余照常
        assert_eq!(
            nl_route("帮我写一首诗", NL_MOCK),
            NlOutcome::MockReply(NL_UNAVAILABLE.into())
        );
    }

    #[test]
    fn nl_route_off_is_deterministic_hint() {
        // off 档(显式关闭):任何非保留字输入都输出固定提示,零模型交互
        assert_eq!(
            nl_route("起一个计数器", NL_OFF),
            NlOutcome::MockReply(NL_UNAVAILABLE.into())
        );
    }
```

- [ ] **Step 2: 跑测试确认红**

```sh
docker run --rm --platform linux/amd64 -v $(pwd):/w \
  -v $HOME/.cargo/registry:/usr/local/cargo/registry -w /w rongos/build sh -c \
  'cargo test -p agsh --target x86_64-unknown-linux-musl --offline 2>&1 | tail -5'
# 预期:E0425 找不到 nl_route / NlOutcome / NL_MOCK(编译红)
```

- [ ] **Step 3: 实现(agsh/src/lib.rs 头部+run_line 路由)**

头部(常量与类型,`use abi::...` 行后):

```rust
// M5:NL 入口路由(spec M5 §3.3)。三档缺省 mock——测试确定性双轨;
// on 档 ureq 直连 llama-server(系统行为零记账);off 档显式关闭。
pub(crate) const NL_UNAVAILABLE: &str = "智能功能不可用,确定性命令仍可用";

/// 三档(缺省 mock);init 经 cmdline 解析注入环境变量 RONGOS_NL,agsh 读 env
pub(crate) const NL_ON: &str = "on";
pub(crate) const NL_MOCK: &str = "mock";
pub(crate) const NL_OFF: &str = "off";

pub(crate) enum NlOutcome {
    /// 保留字(agent/exit/help 开头):零改动走原路径
    Bypass,
    /// mock/off 档的固定输出(命中映射表 = 真命令;未命中 = 降级提示)
    MockReply(String),
    /// on 档真实解析出的命令文本(单轮 system prompt;执行语义与手敲一致)
    Real(String),
}

fn nl_mode() -> &'static str {
    static MODE: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    MODE.get_or_init(|| {
        match std::env::var("RONGOS_NL").ok().as_deref() {
            Some(NL_ON) => NL_ON,
            Some(NL_OFF) => NL_OFF,
            _ => NL_MOCK, // 缺省 mock(未设/非法值一并归 mock——诚实缺省)
        }
    })
}

/// 固定映射表(mock 档;测试确定性双轨——样例覆盖"可执行且判据可断言"的命令面)
fn nl_mock_lookup(line: &str) -> Option<&'static str> {
    match line {
        "起一个计数器" | "跑一个计数器" | "启动计数器" => Some("agent spawn /agents/counter"),
        "列出所有 agent" | "看看有哪些 agent" | "列出 agent" => Some("agent ls"),
        "退出" => Some("exit"),
        _ => None,
    }
}

/// NL 路由(spec M5 §3.3):保留字 bypass;mock/off 固定表;on 真实直连
fn nl_route(line: &str, mode: &str) -> NlOutcome {
    let t = line.trim();
    if t.starts_with("agent") || t == "exit" || t == "help" || t.is_empty() {
        return NlOutcome::Bypass;
    }
    match mode {
        NL_ON => match nl_local_infer(t) {
            Ok(cmd) => NlOutcome::Real(cmd),
            Err(_) => NlOutcome::MockReply(format!("nl: {NL_UNAVAILABLE}")),
        },
        // mock 档:命中映射表回显(带 nl: 前缀供判据),未命中降级提示
        _ => match nl_mock_lookup(t) {
            Some(cmd) => NlOutcome::MockReply(format!("nl: {cmd}")),
            None => NlOutcome::MockReply(format!("nl: {NL_UNAVAILABLE}")),
        },
    }
}

/// on 档真实解析:ureq 直连 llama-server /v1/chat/completions(OpenAI 兼容)。
/// 依赖 /models/.ready 文件协议(Task 2)——文件不存在时直接 Err(不发起 TCP)。
/// 单轮 system prompt 要求"只输出一条 agent 命令";模型输出非命令内容(为空或
/// 含换行截断后的空体)→ Err(调用方降级提示,不执行)。
fn nl_local_infer(line: &str) -> Result<String, String> {
    if !std::path::Path::new("/models/.ready").exists() {
        return Err("llama-server 未就绪".into());
    }
    let system = "你是 rongos 操作系统的命令解析器。把用户的自然语言翻译成一条 agent 命令。\
只输出命令本身,不要解释、不要标点。可用命令格式:\
agent spawn <bundle> [key=val ...] | agent kill <aid> [tree] | agent suspend <aid> [deep] | \
agent resume <aid> | agent ls | agent info <aid> | agent wait <aid> | agent self";
    let body = serde_json::json!({
        "model": "local",
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": line }
        ],
        "max_tokens": 64
    })
    .to_string();
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_per_call(Some(std::time::Duration::from_secs(60)))
            .build(),
    );
    // 环回明文(环回安全面=本机进程,spec M5 §3.3 已裁定;与 gateway mock 同型)
    let mut resp = agent
        .post("http://127.0.0.1:8901/v1/chat/completions")
        .header("content-type", "application/json")
        .send(&body)
        .map_err(|e| e.to_string())?;
    let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let cmd = v["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    // 模型可能输出 markdown 代码块或解释——只接受以 agent/exit 开头的纯命令形态
    if cmd.starts_with("agent") || cmd == "exit" {
        Ok(cmd)
    } else {
        Err(format!("模型输出非命令: {cmd}"))
    }
}
```

`run_line` 中、`for cmd in line.split(';')` 循环**之前**插入路由:

```rust
    // M5:NL 入口路由(spec M5 §3.3)——非保留字输入走 NL 分支,输出真实命令后
    // 同行执行;mock 档命中映射表的回显与执行同型(判据:nl: <cmd> 行 + 执行效果)
    if let NlOutcome::MockReply(msg) | NlOutcome::Real(msg) = nl_route(line, nl_mode()) {
        println!("{msg}");
        let cmd = msg
            .strip_prefix("nl: ")
            .map(|s| s.to_string())
            .unwrap_or(msg.clone());
        if cmd == NL_UNAVAILABLE {
            return abort_on_error_redirect(abort_on_error); // 降级提示,不执行
        }
        for c in cmd.split(';') {
            let c = c.trim();
            if c.is_empty() {
                continue;
            }
            match run_cmd(c) {
                Ok(false) => return Flow::Exit,
                Ok(true) => {}
                Err(e) => {
                    eprintln!("error: {e}");
                    if abort_on_error {
                        return Flow::Failed;
                    }
                }
            }
        }
        return Flow::Continue;
    }
```

(注:`abort_on_error_redirect` 不存在——此处应直接写 `return if abort_on_error { Flow::Failed } else { Flow::Continue };`,实现者按此落,不要发明新函数。)

`agsh/Cargo.toml` dependencies 段追加:

```toml
ureq = { workspace = true }
serde_json = { workspace = true }
```

- [ ] **Step 4: 跑测试确认绿 + 全量零回归**

```sh
docker run --rm --platform linux/amd64 -v $(pwd):/w \
  -v $HOME/.cargo/registry:/usr/local/cargo/registry -w /w rongos/build sh -c \
  'cargo test -p agsh --target x86_64-unknown-linux-musl --offline 2>&1 | tail -3'
# 预期:agsh 14 passed(10 旧 + 4 新),零 warning
```

- [ ] **Step 5: nl_demo 场景(tests/scenarios/nl_demo.sh,新建)**

```sh
#!/bin/sh
# M5 场景:NL 入口确定性双轨(rongos_nl 缺省 mock;spec M5 §3.6)。
# ① mock 档命中映射表:NL→"agent spawn /agents/counter"→执行效果可断言(tick)
# ② mock 档未命中:固定降级提示字面(nl-mock: 智能功能不可用,确定性命令仍可用)
#    ——"nl: " 前缀 + 提示文案,测试判据取完整 "nl: 智能功能不可用,确定性命令仍可用"
# ③ 保留字 bypass:agent ls 照常(零回归——非 NL 路径零改动)
# ④ on 档降级路径:RONGOS_NL=on + 无模型盘 → agsh 交互(不可自动化,场景只测 mock;
#    on 档的本地真实解析在 make test-hvf 冒烟与 make demo 人工验收)
fail() { echo "TEST-RESULT fail nl_demo: $1"; exit 1; }
out=$(agsh -c "起一个计数器")
echo "$out" | grep -qF "nl: agent spawn /agents/counter" || fail "① 映射命中: $out"
sleep 1
i=$(agsh -c "agent ls")
echo "$i" | grep -q "name=counter" || fail "① 执行效果: $i"
out=$(agsh -c "帮我写一首诗")
echo "$out" | grep -qF "nl: 智能功能不可用,确定性命令仍可用" || fail "② 降级提示: $out"
out=$(agsh -c "agent ls")
echo "$out" | grep -q "aid=" || fail "③ 保留字照常: $out"
echo "TEST-RESULT pass nl_demo"
```

- [ ] **Step 6: nl_demo 进 make test + 双臂全绿**

Makefile `test:` 目标末尾追加:

```make
# M5:NL 入口确定性双轨(mock 档全链;on 档在 test-hvf/demo 人工验收)
	sh tests/run-qemu.sh nl_demo /tmp/rongos-nl.log "nl:"
```

`test-aarch64:` 目标**不追加**(aarch64 测试面维持八场景;arm64 的 nl_demo 在 test-hvf 冒烟覆盖)。跑:

```sh
make test        # 九场景全 PASS(八 + nl_demo)
make test-aarch64  # 八场景全 PASS(零回归)
```

- [ ] **Step 7: Commit**

```sh
git add agsh/Cargo.toml agsh/src/lib.rs tests/scenarios/nl_demo.sh Makefile
git commit -m "feat(m5): agsh NL 入口(rongos_nl 三档/mock 映射表/ureq 直连降级)+ nl_demo 场景"
```

---

### Task 5: gateway local 第三上游 + RONGOS_LLM_FALLBACK_LOCAL

**Files:**
- Modify: `gateway/src/lib.rs`(Config 加 local_url 字段)
- Modify: `gateway/src/main.rs`(env 装配 + fallback 键)
- Modify: `gateway/src/upstream.rs`(call_openai 兼容函数)
- Modify: `gateway/src/ledger.rs`(handle 里 upstream Err→fallback 逻辑)
- Test: cargo 单测(ledger tests 扩展)

**Interfaces:**
- Consumes: llama-server OpenAI 兼容协议(Task 0/2 已证:`/v1/chat/completions`,响应形 `{"choices":[{"message":{"content":...}}],"usage":{"prompt_tokens":N,"completion_tokens":N}}`)
- Produces: `Config.local_url: Option<String>`;cmdline `rongos_fallback_local=1` 时 init 注入 env `RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8901/v1/chat/completions`(gateway 以此 env 的存在性为回落开关;`RONGOS_LLM_FALLBACK_LOCAL=1` 同批注入仅作观测面,gateway 不消费);`upstream::call_openai(cfg, system, prompt, max_tokens) -> Result<(String, u64, u64), String>`;ledger `handle_with_fallback` 的 LlmCall 臂 remote Err→local 回落(env 未设时零变化)
- 硬分层判据:**回落是 opt-in(env 键),缺省 anthropic 失败就是失败**(spec M5 §3.2)

- [ ] **Step 1: 写失败测试(gateway/src/ledger.rs tests 模块末尾追加)**

```rust
    // M5:local 第三上游——远端 Err 时 opt-in 回落(spec M5 §3.2 硬分层)。
    // handle_with_fallback 双上游注入:remote/local 各一,断言"两上游独立"。
    #[test]
    fn handle_falls_back_to_local_only_when_enabled() {
        let d = tmp_dir("fallback");
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("5"), "aid=5\nparent=0\nname=x\nstate=Running\npid=4242\n").unwrap();
        let led = d.join("ledger.json");
        let mut l = Ledger::default();
        l.register(5, 0, 130);
        let fail = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Err("http 500".into())
        };
        let ok = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Ok(("local-ok".into(), 10, 5))
        };
        // 未启用回落(local_url=None):remote 失败 → Err 原样向上(诚实降级,spec 裁定)
        let cfg_off = Config { local_url: None, ..cfg() };
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_off, &fail, &ok,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code: 0, .. }));
        assert_eq!(l.balance(5), Some(Some(130)), "未启用回落不扣账");
        // 启用回落(local_url=Some):remote 失败 → local 兜住 → LlmResult + 扣账 15
        let cfg_on = Config { local_url: Some("http://127.0.0.1:8901".into()), ..cfg() };
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_on, &fail, &ok,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::LlmResult { ok: true, ref text, input_tokens: 10, output_tokens: 5 } if text == "local-ok"));
        assert_eq!(l.balance(5), Some(Some(115)), "回落成功同样扣账");
        // 启用回落但 local 也失败:双错误拼合向上(不静默吞)
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_on, &fail, &fail,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code: 0, ref message } if message.contains("local")));
        std::fs::remove_dir_all(&d).ok();
    }
```

(注:上面测试直接按 `handle_with_fallback` 双函数参数面写——remote/local 各注一个闭包,三断言:None 不回落、Some 兜住扣账、Some 但 local 也败双错拼合。)

- [ ] **Step 2: 跑测试确认红**

```sh
docker run --rm --platform linux/amd64 -v $(pwd):/w \
  -v $HOME/.cargo/registry:/usr/local/cargo/registry -w /w rongos/build sh -c \
  'cargo test -p gateway --target x86_64-unknown-linux-musl --offline 2>&1 | tail -5'
# 预期:E0432/E0425(Config 无 local_url 字段;handle_with_fallback 未定义)
```

- [ ] **Step 3: 实现**

`gateway/src/lib.rs` Config 加字段:

```rust
    /// M5:local 第三上游(OpenAI 兼容;Some 才启用回落——显式 opt-in,spec §3.2)
    pub local_url: Option<String>,
```

`gateway/src/upstream.rs` 追加(与 call_messages 平级):

```rust
/// M5:OpenAI 兼容调用(llama-server /v1/chat/completions;local 上游专用)。
/// usage 字段名与 anthropic 不同(prompt_tokens/completion_tokens),双协议并存
/// 不合并——mock 形状(x.x 内环固定 usage)继续走 call_messages。
pub fn call_openai(cfg: &Config, system: &str, prompt: &str, max_tokens: u32) -> Result<(String, u64, u64), String> {
    let url = cfg.local_url.as_deref().ok_or("local 上游未配置")?;
    let agent = build_agent();
    let body = serde_json::json!({
        "model": "local",
        "max_tokens": max_tokens,
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": prompt }
        ]
    })
    .to_string();
    match agent.post(url).header("content-type", "application/json").send(&body) {
        Ok(mut resp) => {
            let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
            let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let content = v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
            let it = v["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
            let ot = v["usage"]["completion_tokens"].as_u64().unwrap_or(0);
            Ok((content, it, ot))
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}
```

`gateway/src/ledger.rs`:新增 `handle_with_fallback`(原 `handle` 全体逻辑搬入),签名在 `upstream: &dyn Fn...` 之后加 `local: &dyn Fn(&Config, &str, &str, u32) -> Result<(String, u64, u64), String>`,LlmCall 臂的上游调用处改:

```rust
                _ => match upstream(cfg, &system, &prompt, max_tokens) {
                    Err(e) => {
                        // M5:远端失败 opt-in 回落 local(spec §3.2)——cfg.local_url
                        // 为 None 时不回落(诚实降级:失败就是失败);回落成功同样扣账
                        if let Some(_) = &cfg.local_url {
                            match local(cfg, &system, &prompt, max_tokens) {
                                Err(e2) => GatewayResponse::Err { code: 0, message: format!("upstream: {e} / local: {e2}") },
                                Ok((text, it, ot)) => {
                                    ledger.debit(aid, it + ot);
                                    if let Err(e) = store(ledger_path, ledger) {
                                        eprintln!("gateway: 账本落盘失败: {e}");
                                    }
                                    GatewayResponse::LlmResult { ok: true, text, input_tokens: it, output_tokens: ot }
                                }
                            }
                        } else {
                            GatewayResponse::Err { code: 0, message: format!("upstream: {e}") }
                        }
                    }
                    Ok((text, it, ot)) => { /* 原路径不动 */ }
                },
```

旧 `handle` 名保留(测试既有 4 个不变),实现为:

```rust
pub fn handle(ledger: &mut Ledger, proc_dir: &Path, peer_pid: Option<u32>, ledger_path: &Path,
              cfg: &Config, upstream: &dyn Fn(&Config, &str, &str, u32) -> Result<(String, u64, u64), String>,
              req: GatewayRequest) -> GatewayResponse {
    handle_with_fallback(ledger, proc_dir, peer_pid, ledger_path, cfg, upstream, upstream, req)
}
```

`gateway/src/main.rs` 装配段追加(env 装配,init 注入):

```rust
    let local_url = std::env::var("RONGOS_LLM_LOCAL_UPSTREAM").ok().filter(|s| !s.is_empty());
```

Config 构造处加 `local_url`,accept 循环的 `ledger::handle(...)` 改为 `ledger::handle_with_fallback(..., &upstream::call_messages, &upstream::call_openai, req)`(闭包经 dyn Fn 引用,与 handle 既有 `&upstream::call_messages` 传法同型)。

`image/init.sh` 的 `GW_ENV` 装配行(cmdline `rongos_fallback_local=1` 时注入;缺省不注入):

```sh
grep -q rongos_fallback_local=1 /proc/cmdline && GW_ENV="$GW_ENV RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8901/v1/chat/completions RONGOS_LLM_FALLBACK_LOCAL=1"
```

(注:`RONGOS_LLM_FALLBACK_LOCAL=1` 本身不进 Config——env 键是**init→gateway 的装配约定**,gateway 只认 `RONGOS_LLM_LOCAL_UPSTREAM` 的存在性;`RONGOS_LLM_FALLBACK_LOCAL=1` 保留在 GW_ENV 里是为了 `env` 观测面(串口/ps 可见回落已启用),gateway 代码不消费它。)

- [ ] **Step 4: 跑测试确认绿**

```sh
docker run --rm --platform linux/amd64 -v $(pwd):/w \
  -v $HOME/.cargo/registry:/usr/local/cargo/registry -w /w rongos/build sh -c \
  'cargo test -p gateway --target x86_64-unknown-linux-musl --offline 2>&1 | tail -3'
# 预期:gateway 5 passed(4 旧 + 1 新)
```

- [ ] **Step 5: Commit**

```sh
git add gateway/src/lib.rs gateway/src/main.rs gateway/src/upstream.rs gateway/src/ledger.rs image/init.sh
git commit -m "feat(m5): gateway local 第三上游(OpenAI 兼容)+ opt-in 回落(rongos_fallback_local)"
```

---

### Task 6: health 特权 service agent(mock 固定规则 v0 + 现有 ABI 处置)

**Files:**
- Create: `agents/health/`(Cargo.toml + manifest.toml + src/main.rs)
- Modify: `Cargo.toml`(workspace members 加 `agents/health`)
- Modify: `Makefile`(image_recipe 的 agent 打包循环加 `health`)
- Modify: `image/init.sh`(agentd ready 后 spawn health)
- Create: `tests/scenarios/health_demo.sh`
- Modify: `Makefile`(test 目标加 health_demo)
- Test: cargo 单测(health crate 内,规则纯函数)+ health_demo 场景

**Interfaces:**
- Consumes: `librongos::{list, info, kill_tree, suspend, spawn, self_aid, install_suspend_handler, suspend_requested, checkpoint_suspend, checkpoint_path}`(现有 ABI,零改动);mock 判定规则硬编码
- Produces: agent 二进制 `health`(bundle `/agents/health`);init spawn 特权形态 = `agent spawn /agents/health`(agsh 同款,无特权后门——health 用与用户同款 spawn,agentd 机制面自动适用);判据字面(场景断言用):
  - 泄漏处置:`health: aid=N RSS 连涨超阈值 → kill_tree`
  - 低效处置:`health: aid=N 低 CPU 长运行 → suspend deep`
  - 待机:`health: cycle done(无异常)`
- manifest:`name = "health"` + `entry = "agent"`(quota_tokens=1000 防本地推理记账干扰——M5 v0 mock 规则不调模型,额度留 on 档模糊判定用)

- [ ] **Step 1: 写失败测试(agents/health/src/main.rs 内嵌 #[cfg(test)],先建骨架)**

`agents/health/Cargo.toml`:

```toml
[package]
name = "agent-health"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "health"
path = "src/main.rs"

[dependencies]
abi = { workspace = true }
librongos = { workspace = true }
```

`agents/health/manifest.toml`:

```toml
name = "health"
entry = "agent"
quota_tokens = 1000
```

`agents/health/src/main.rs` 骨架(测试先行——只写规则纯函数与测试,主循环桩位):

```rust
//! health:特权 service agent(spec M5 §3.4)——OS 的智能本身是被治理的 agent。
//! 循环:list 全量 → 采集 RSS/运行时长 → 判定(mock 档固定规则)→ 现有 ABI 处置
//! → sleep。判定规则 v0:RSS 连涨超阈值 → kill_tree;运行久 CPU 低 → suspend deep。
//! 处置与用户敲命令同权同责:自动过 agentd 状态机/配额/SO_PEERCRED,零特权后门。

use abi::AgentInfo;

/// 连续 N 次采样 RSS 单调上涨且末值超阈值 → kill_tree(spec M5 §3.4 规则①)
pub(crate) const RSS_RISE_N: usize = 3;
pub(crate) const RSS_RISE_BYTES: u64 = 8 * 1024 * 1024; // 8MiB
/// 运行超 wall_seconds 且 CPU 低(暂按 cpu_ms 占 wall 不足 10%)→ suspend deep
pub(crate) const IDLE_WALL_SECS: u64 = 10;
pub(crate) const IDLE_CPU_RATIO_NUM: u64 = 1; // cpu_ms / wall_ms < 1/10
pub(crate) const IDLE_CPU_RATIO_DEN: u64 = 10;

#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    /// 无异常;String 是待机理由(判据可见性)
    Ok(String),
    Kill { aid: u32, why: String },
    SuspendDeep { aid: u32, why: String },
}

/// 判定 v0(mock 档固定规则,spec M5 §3.4)——纯函数,单测面。
/// samples:该 agent 最近 RSS_RISE_N 次的 RSS 字节数(外层循环采集注入);
/// cpu_ms/wall_ms:聚合预算消耗(cgroup cpu.stat + spawn 时点的近似 wall)。
pub(crate) fn judge(a: &AgentInfo, rss_samples: &[u64], cpu_ms: u64, wall_ms: u64) -> Verdict {
    // 规则①:RSS 连涨超阈值(仅对 Running 判;DEEP/Suspended 条目进程已冻结,无泄漏面)
    if !matches!(a.state, abi::AgentState::Running) {
        return Verdict::Ok("非 Running,不判".into());
    }
    if rss_samples.len() >= RSS_RISE_N {
        let w = &rss_samples[rss_samples.len() - RSS_RISE_N..];
        let monotonic = w.windows(2).all(|p| p[1] > p[0]);
        if monotonic && w[w.len() - 1] > RSS_RISE_BYTES {
            return Verdict::Kill { aid: a.aid, why: "RSS 连涨超阈值".into() };
        }
    }
    // 规则②:运行超 wall 且 CPU 低(计数器/echo 类短命 agent 不进此规则:
    //   wall_ms 不足 IDLE_WALL_SECS*1000 直接 Ok)
    if wall_ms >= IDLE_WALL_SECS * 1000
        && cpu_ms * IDLE_CPU_RATIO_DEN < wall_ms * IDLE_CPU_RATIO_NUM
    {
        return Verdict::SuspendDeep { aid: a.aid, why: "低 CPU 长运行".into() };
    }
    Verdict::Ok("无异常".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::{AgentInfo, AgentState, Quota};

    fn running(aid: u32) -> AgentInfo {
        AgentInfo {
            aid, parent: 0, name: "x".into(), state: AgentState::Running,
            quota: Quota::unspecified(), pid: Some(100), exit: None,
        }
    }

    #[test]
    fn rss_monotonic_rise_beyond_threshold_kills() {
        // 8MiB 阈值:三连涨且末值 > 8MiB → Kill
        let v = judge(&running(7), &[1 << 20, 5 << 20, 9 << 20], 0, 0);
        assert!(matches!(v, Verdict::Kill { aid: 7, .. }));
    }

    #[test]
    fn rss_flat_or_below_threshold_is_ok() {
        // 平稳(有涨有跌)→ Ok
        let v = judge(&running(7), &[1 << 20, 5 << 20, 2 << 20], 0, 0);
        assert!(matches!(v, Verdict::Ok(_)));
        // 连涨但末值不超阈值 → Ok
        let v = judge(&running(7), &[1 << 20, 2 << 20, 3 << 20], 0, 0);
        assert!(matches!(v, Verdict::Ok(_)));
    }

    #[test]
    fn idle_low_cpu_long_run_suspends_deep() {
        // wall 20s,cpu 1s(<10%)→ SuspendDeep
        let v = judge(&running(9), &[1 << 20, 1 << 20, 1 << 20], 1000, 20000);
        assert!(matches!(v, Verdict::SuspendDeep { aid: 9, .. }));
    }

    #[test]
    fn busy_agent_not_idle() {
        // cpu 5s / wall 20s = 25% ≥ 10% → Ok
        let v = judge(&running(9), &[1 << 20, 1 << 20, 1 << 20], 5000, 20000);
        assert!(matches!(v, Verdict::Ok(_)));
    }

    #[test]
    fn suspended_deep_not_judged() {
        let mut a = running(9);
        a.state = AgentState::Suspended { deep: true };
        assert!(matches!(judge(&a, &[9 << 20, 10 << 20, 11 << 20], 0, 0), Verdict::Ok(_)));
    }
}
```

- [ ] **Step 2: 跑规则测试确认绿(规则先行单测)**

```sh
docker run --rm --platform linux/amd64 -v $(pwd):/w \
  -v $HOME/.cargo/registry:/usr/local/cargo/registry -w /w rongos/build sh -c \
  'cargo test -p agent-health --target x86_64-unknown-linux-musl --offline 2>&1 | tail -5'
# 预期:agent-health 5 passed 零 warning(judge 纯函数语义先行锁定;
#   主循环/采集/处置在 Step 3,不新增单测——主循环的处置效果由 health_demo 场景断言)
```

- [ ] **Step 3: 实现主循环(采集 + 处置 + sleep + checkpoint 协作)**

`agents/health/src/main.rs` 追加 main(文件末尾,tests 模块之后不行——Rust 允许 main 在任意模块位置,但**实现者把 main 放文件头部注释块之后、Verdict/judge 之前**更贴 llm-loop 惯例——以现状为准:main 放头部,judge/常量/tests 在后):

```rust
/// RSS 采集:读 /proc/<pid>/status 的 VmRSS 行(kB)→ 字节;pid 无/读失败 → None
/// (None 不入采样窗,防假单调——短命 agent 的 pid 会在两轮采样间消失)
fn rss_bytes(a: &AgentInfo) -> Option<u64> {
    let pid = a.pid?;
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            let kb: u64 = v.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// cpu_ms 采集:读 cgroup cpu.stat 的 usage_usec(同 M1 场景 quotas.sh 同源口径)
fn cpu_ms(a: &AgentInfo) -> u64 {
    let dir = format!("/sys/fs/cgroup/agents/{}", a.aid);
    std::fs::read_to_string(format!("{dir}/cpu.stat"))
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("usage_usec").and_then(|v| v.trim().parse::<u64>().ok())
            })
        })
        .map(|us| us / 1000)
        .unwrap_or(0)
}

fn main() {
    librongos::install_suspend_handler();
    let self_aid = librongos::self_aid().unwrap_or(0);
    println!("[aid={self_aid} health] service agent 启动");
    // 采样窗:aid → 最近 RSS_RISE_N 条 RSS(轮换窗口,VecDeque 语义但 yagni 固定长 Vec)
    let mut windows: std::collections::HashMap<u32, Vec<u64>> = std::collections::HashMap::new();
    loop {
        match librongos::list() {
            Ok(agents) => {
                for a in &agents {
                    if a.aid == self_aid {
                        continue; // 自身不判(自 kill 即自杀,规则外)
                    }
                    // RSS 采样入窗(采得到才入窗;None 出窗——短命 agent 清零防假单调)
                    match rss_bytes(a) {
                        Some(rss) => {
                            let w = windows.entry(a.aid).or_default();
                            w.push(rss);
                            let n = w.len();
                            if n > RSS_RISE_N {
                                w.drain(..n - RSS_RISE_N);
                            }
                        }
                        None => {
                            windows.remove(&a.aid);
                        }
                    }
                    // wall 近似:spawn 时刻无登记,取 quota_wall_ms 不可用;
                    // v0 用"本进程自启动以来见过的轮数 × 间隔"近似不可行(agent 起点不一),
                    // 改取 /proc/<pid>/stat 的 starttime?——YAGNI:v0 以 RSS 规则为主判,
                    // idle 规则只对" RSS 采样窗已满"的 agent 生效(窗满 = 至少 3 轮 ≈ 15s),
                    // wall_ms 用 采样轮数 × 轮询间隔 估算(诚实近似,注释写明)
                    let rounds = windows.get(&a.aid).map(|w| w.len()).unwrap_or(0) as u64;
                    let wall_ms = rounds * 5000; // 轮询间隔 5s
                    let cm = cpu_ms(a);
                    match judge(a, windows.get(&a.aid).map(|w| w.as_slice()).unwrap_or(&[]), cm, wall_ms) {
                        Verdict::Ok(why) => {
                            // 待机判据可见性(health_demo 场景 grep 用)
                            println!("health: aid={} ok({why})", a.aid);
                        }
                        Verdict::Kill { aid, why } => {
                            println!("health: aid={aid} RSS 连涨超阈值 → kill_tree");
                            let _ = librongos::kill_tree(aid); // 失败随下轮重判(幂等)
                        }
                        Verdict::SuspendDeep { aid, why } => {
                            println!("health: aid={aid} 低 CPU 长运行 → suspend deep");
                            let _ = librongos::suspend(aid, true);
                        }
                    }
                }
                println!("health: cycle done(全量 {} 个)", agents.len());
            }
            Err(e) => println!("health: list 失败: {e:?}"),
        }
        // SUSPEND_FLAG 置位:checkpoint(轮数)深挂起——health 也受治理(spec M5 §3.4)
        if librongos::suspend_requested() {
            if let Err(e) = librongos::checkpoint_suspend(b"health-v0") {
                eprintln!("health: checkpoint 失败: {e:?}");
            }
            librongos::clear_suspend_requested();
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}
```

注意:`Verdict::Kill { why, .. }` / `SuspendDeep { why }` 的 `why` 字段在处置臂里**未消费**——判据行直接写死字面(上面代码已如此);why 留在 Verdict 里是为单测断言便利,不是死代码。`use abi::AgentInfo;` 保留(签名用)。

- [ ] **Step 4: workspace/members、Makefile 打包、init 拉起**

`Cargo.toml`(workspace)members 追加 `agents/health`(放 `agents/llm-loop` 之后):

```toml
    "agents/llm-demo", "agents/llm-loop", "agents/health",
```

Makefile image_recipe 的 agent 打包循环:

```make
	for a in echo counter longrun memhog spin parent ckpt llm-demo llm-loop health; do \
```

image/init.sh:agentd ready 之后、watchdog 段之前插入(cmdline 键 `rongos_health=1` 门控——**缺省不拉起**:

```sh
# M5:health 特权 service agent(spec M5 §3.4)——OS 的智能本身是被治理的 agent。
# spawn 与用户同款(经 agentd/agsh 同一通路),零特权后门;死亡不重启系统
# (service agent 非 agentd,v0 不做 watch 循环——诚实声明,与 gateway watch 同型的后续项)。
# 缺省不拉起:八场景 aid=1 锚点不动(lifecycle 等场景 spawn 输出 spawned aid=1 是判据;
# health 演示/测试经 cmdline rongos_health=1 显式启用)
grep -q rongos_health=1 /proc/cmdline && /agsh -c "agent spawn /agents/health" >/dev/null 2>&1
```

裁定说明(计划分解决策):spec §3.4 说"init 启动段拉起",但八场景 aid=1 锚点(lifecycle `spawned aid=1`、family、quotas、llm_tokens 三腿全依赖 aid 编号)会被一个常驻 health 挤掉——**演示形态 make run-hvf 的 append 行加 `rongos_health=1`(Task 3 已含),测试形态 health_demo 场景自己的 run-qemu.sh 调用传 `rongos_health=1`**。不新增任何注入机制,门控复用 cmdline 解析惯例(rongos_llm/rongos_test 同款)。)

- [ ] **Step 5: health_demo 场景(tests/scenarios/health_demo.sh,新建)**

```sh
#!/bin/sh
# M5 场景:health service agent 全链(mock 固定规则;spec M5 §3.4)。
# ① 启动可见:health spawn 后在 agent ls 有名字
# ② 处置① kill_tree:spawn memhog(RSS 必连涨过 8MiB,3 采样 ≈15s)→ health kill
# ③ 处置② suspend deep:spawn counter(低 CPU:500ms tick 间歇,cpu 占比 <10%)→
#    health suspend deep → info 显示 SUSPENDED deep=1
# ④ 待机判据:health: cycle done 行存在
# 时序确定性:health 5s 轮询;memhog OOM 阈值 8MiB 但 quota_mem_bytes 未设——
# memhog 不设 cgroup memory.max 时吃满宿主内存,QEMU 2G 内存在 3 采样窗内安全
# (3×5s×50ms/1MiB ≈ 每 5s +100MiB,15s 共 +300MiB,2G 预算内),health 在 4 轮内判 kill。
fail() { echo "TEST-RESULT fail health_demo: $1"; exit 1; }
# 隔离:health 自身来自 init spawn(aid=1 系统首号),清除前次场景残留
rm -f /var/lib/rongos/agents/.health_demo_done
i=0; while ! agsh -c "agent ls" | grep -q "name=health"; do
  i=$((i+1)); [ $i -gt 100 ] && fail "health 未启动"
  sleep 0.1
done
# ① memhog 无配额上限,health 应 kill_tree(等判据行,180s 预算)
out=$(agsh -c "agent spawn /agents/memhog")
echo "$out" | grep -q "spawned" || fail "① spawn memhog: $out"
i=0
while ! grep -q "RSS 连涨超阈值" /llama.log 2>/dev/null; do
  # 判据不在 llama.log——health 的 stdout 是串口;改判 agent ls 中 memhog 消失
  ! agsh -c "agent ls" | grep -q "name=memhog" && break
  i=$((i+1)); [ $i -gt 60 ] && fail "① health 未处置 memhog(60s)"
  sleep 1
done
# ② counter 低 CPU 长运行 → suspend deep(等 SUSPENDED deep=1)
out=$(agsh -c "agent spawn /agents/counter")
echo "$out" | grep -q "spawned" || fail "② spawn counter: $out"
i=0
while true; do
  info=$(agsh -c "agent ls" | grep "name=counter")
  echo "$info" | grep -q "SUSPENDED deep=1" && break
  i=$((i+1)); [ $i -gt 60 ] && fail "② health 未深挂 counter(60s): $info"
  sleep 1
done
# ③ 待机判据:cycle done 在串口(场景脚本无法 grep 串口——判据退化为
# health 进程仍活 + agent ls 含 health)
kill -0 $(pidof health) 2>/dev/null || fail "③ health 进程不在"
echo "TEST-RESULT pass health_demo"
```

——**实现者注意:上面第一版场景代码块有一处判据错误(health stdout 进串口,场景脚本也在串口流里,自 grep 不可行;`grep ... /llama.log` 行是错的,删除;`cycle done` 不进自动判据,记 Minor)。直接按下面的最终版落,第一版不进仓库。**

最终版(实现者按此落):

```sh
#!/bin/sh
# M5 场景:health service agent 全链(mock 固定规则;spec M5 §3.4)。
# 判据(全部经 ABI 可观测面,零串口 grep——health stdout 进串口,场景脚本也在
# 串口流里,自 grep 不可行):
# ① health 已启动且在表(name=health)
# ② 处置①:memhog(RSS 必连涨过 8MiB)在 60s 内从表中消失(kill_tree 效果反证;
#    场景内无第二个 kill 调用方,init/agsh 均未动 memhog)
# ③ 处置②:counter(低 CPU 长运行)在 60s 内 SUSPENDED deep=1(场景内无第二个
#    deep 调用方,SUSPENDED deep=1 只能来自 health 的 suspend deep)
# ④ health 进程存活(pidof health)
# 时序:health 5s 轮询;memhog 50ms/1MiB → 每 5s 轮 +~100MiB,3 采样窗(≈15s)
# 内 RSS 连涨超 8MiB 必成立(1024M guest 预算内);counter 低 CPU(500ms tick)
# cpu 占比 <10%,wall 近似 15s(3 轮)后 idle 规则必命中。
fail() { echo "TEST-RESULT fail health_demo: $1"; exit 1; }
i=0; while ! agsh -c "agent ls" | grep -q "name=health"; do
  i=$((i+1)); [ $i -gt 100 ] && fail "health 未启动"
  sleep 0.1
done
out=$(agsh -c "agent spawn /agents/memhog")
echo "$out" | grep -q "spawned" || fail "① spawn memhog: $out"
i=0
while agsh -c "agent ls" | grep -q "name=memhog"; do
  i=$((i+1)); [ $i -gt 60 ] && fail "① health 未处置 memhog(60s)"
  sleep 1
done
out=$(agsh -c "agent spawn /agents/counter")
echo "$out" | grep -q "spawned" || fail "② spawn counter: $out"
i=0
ok=""
while [ -z "$ok" ]; do
  info=$(agsh -c "agent ls" | grep "name=counter")
  case "$info" in *SUSPENDED*deep=1*) ok=1 ;; esac
  i=$((i+1)); [ $i -gt 60 ] && fail "② health 未深挂 counter(60s): $info"
  sleep 1
done
kill -0 $(pidof health) 2>/dev/null || fail "③ health 进程不在"
echo "TEST-RESULT pass health_demo"
```

**rongos_health=1 注入通路**:health 由 init 的 cmdline 门控拉起(Task 6 Step 4),run-qemu.sh 的 append 行是字面量——场景必须能传 cmdline 键。run-qemu.sh 加 `EXTRA_APPEND` env(缺省空,append 行插在 `rongos_llm=mock` 之后;八场景缺省空 → byte-identical 零回归):

```sh
EXTRA_APPEND="${EXTRA_APPEND:-}"
```

append 行改为:

```sh
    -append "console=$CONSOLE_DEV rongos_test=$SC rongos_llm=mock $EXTRA_APPEND panic=-1" \
```

Makefile health_demo 调用行(Task 6 Step 6)带上门控:

```make
	MEMORY_MB=1024M EXTRA_APPEND="rongos_health=1" sh tests/run-qemu.sh health_demo /tmp/rongos-health.log
```

注:health 自身 spawn 占 aid=1(场景 boot 即 init 拉起,先于场景内任何 spawn)——health_demo 场景**不依赖 aid 编号锚点**(判据全用 name= 与状态,不用 aid=),与八场景零冲突。

- [ ] **Step 6: health_demo 进 make test + run-qemu.sh 双 env(MEMORY_MB/EXTRA_APPEND;缺省零回归)**

Makefile `test:` 目标 nl_demo 行后追加:

```make
# M5:health service agent 全链(mock 规则;RSS kill + idle deep 处置)。
# 1024M 内存:memhog 无 cgroup 上限,512M 下 3 采样窗(~15s)吃 ~300MiB 偏近 OOM
# 兜底线——OOM 先杀会让"memhog 消失"判据失真(不是 health 判的);升 1024M 消除歧义。
# rongos_health=1:health 由 init cmdline 门控拉起(缺省不拉起,八场景 aid 锚点不动)。
	MEMORY_MB=1024M EXTRA_APPEND="rongos_health=1" \
	  sh tests/run-qemu.sh health_demo /tmp/rongos-health.log
```

run-qemu.sh 两处改(缺省值不变,x86/aarch64 既有场景 byte-identical):

boot() 行 `$QEMU_BIN -m 512M $MACHINE_ARGS ...` 改:

```sh
  $QEMU_BIN -m "${MEMORY_MB:-512M}" $MACHINE_ARGS $DRIVE_ARG $MODEL_DRIVE_ARG \
```

append 行(变量区加 `EXTRA_APPEND="${EXTRA_APPEND:-}"`)改:

```sh
    -append "console=$CONSOLE_DEV rongos_test=$SC rongos_llm=mock $EXTRA_APPEND panic=-1" \
```

(其余场景缺省 512M/空 EXTRA_APPEND byte-identical;x86/aarch64 零回归闸重跑。)

- [ ] **Step 7: 全量测试 + Commit**

```sh
make test        # 十场景全 PASS(八 + nl_demo + health_demo)
make test-aarch64  # 八场景零回归(health_demo 不进 arm64 测试面,理由同 nl_demo)
make test-cargo && make test-cargo-aarch64   # 双 target ≥ 60 全绿零 warning
git add Cargo.toml agents/health Makefile image/init.sh tests/scenarios/health_demo.sh tests/run-qemu.sh
git commit -m "feat(m5): health 特权 service agent(mock 固定规则 v0)+ health_demo 场景"
```

---

### Task 7: README/父文档衔接 + fresh-clone 终验

**Files:**
- Modify: `README.md`(M5 段:本地智能演示)
- Modify: `docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md`(§12 M5 行 + §14 排除项)

**Interfaces:**
- Consumes: Task 1-6 全部产物(命令行形态以 Task 3/5/6 落定的为准)
- Produces: README 演示段(命令可直接粘贴);父文档 §12/§14 同步

- [ ] **Step 1: README 追加 M5 段(在 OrbStack 演示段之后)**

README 新增 `## 本地智能(M5)` 二级节,内容按下列段与代码块组织(**不要外层 fence 包整段**——README 里就是顶层 markdown):

段落一(正文):

> 系统自带本地模型(Qwen3-0.6B,落 ext4 模型盘),`rongos_nl=on` 时 agsh 自然语言入口直连 guest 内 llama-server,零远端依赖;agent LLM 任务默认远端,`rongos_fallback_local=1` 显式 opt-in 回落本地(硬分层路由)。缺省 `rongos_nl=mock`:固定映射表,全确定性。

sh 代码块(命令可粘贴):

```sh
# 1. 构建模型盘(幂等;HF 下载走 hf-mirror,~610MB)
make model-disk-aarch64

# 2. 双盘启动(hvf 直通 + 4 vCPU + 2G 内存,实测 generation ~120 tok/s)
make run-hvf
# 系统内:
#   起一个计数器          → nl: agent spawn /agents/counter(真实本地解析,自动执行)
#   列出所有 agent        → nl: agent ls
#   agent ls             → 保留字照常(NL 入口不劫持确定性命令)
```

段落二(正文):

> 无模型盘(或 llama-server 未就绪)时:`nl: 智能功能不可用,确定性命令仍可用`——系统其余能力面零变化(诚实降级)。health service agent(cmdline `rongos_health=1` 启用,make run-hvf 已带)循环扫描:RSS 连涨超阈值 → kill_tree;低 CPU 长运行 → suspend deep。处置经现有 ABI,与用户敲命令同权同责(零特权后门)。

- [ ] **Step 2: README make demo 段标注降级形态 + 父文档 §12/§14**

README 的 M4 OrbStack demo 段追加一行诚实标注(spec §3.5:OrbStack 通路降级为"无模型 mock 兜底"):

```markdown
> 注(M5 起):OrbStack machine 通路为**无模型 mock 兜底**形态——模型盘/hvf/本地推理
> 走宿主直跑 `make run-hvf`(见"本地智能"段);VM 内 TCG 形态 NL 恒 mock。
```

父文档 §12 末尾追加 M5 行:

```markdown
- **M5**:本地智能层——OS 自带模型(ext4 模型盘 + llama-server guest 内推理,hvf 直通 ~118 tok/s)、agsh 自然语言入口(rongos_nl 三档,缺省 mock 确定性)、health 特权 service agent(mock 固定规则处置)、gateway local 第三上游(opt-in 回落);硬分层路由:系统行为只走本地,agent 任务默认远端
```

父文档 §14 末尾追加:

```markdown
- 多上游自动 fallback 路由(单本地+单远端;回落是显式 opt-in env 键)
- 模型权重进 initramfs(落盘原则:模型是数据不是系统镜像)
- kernel 内推理(llama-server 跑用户态)
- hint 文件协议 / agentd 内嵌智能(智能是调用者,agentd 是唯一裁决者)
- agsh 对话式多轮交互(单轮解析,不保持上下文)
- 模型选择自动化(钉死 Qwen3-0.6B Q8)
```

- [ ] **Step 3: fresh-clone 终验(worktree 内跳过 kernel 冷下载沿用 M4 纪律)**

```sh
# worktree 里 make build-image-aarch64 已完成(M4 纪律:worktree 首步先烤 arm64 镜像)
# T7 按序:
make test-cargo && make test-cargo-aarch64     # 双 target ≥60 全绿零 warning
make test                                       # 十场景全 PASS
make test-aarch64                               # 八场景全 PASS
make test-hvf 2>&1 | head -3                    # 演示形态冒烟(lifecycle+nl_demo 双场景)
ls -la build-aarch64/model-disk.img             # 模型盘产物在(git 确认不在 index)
git status --short                              # 干净(模型盘被 ignore 覆盖)
```

- [ ] **Step 4: Commit**

```sh
git add README.md docs/superpowers/specs/2026-11-18-rongos-agent-os-design.md
git commit -m "docs(m5): README 本地智能演示段 + 父文档 §12 M5 行/§14 排除项"
```

- [ ] **Step 5: 终审汇报(按 SDD 流程,终审 opus)**

全部证据(十个 make test 行 + cargo 双臂计数 + test-hvf 冒烟 + git status 干净)记录 SDD 台账,终审按 SDD 流程(fresh-clone 证据 + spec §4 测试策略逐条对照)。

---

## 附录 A:派发顺序与依赖

```
T1(model-disk)→ T2(内核 EXT4 + init 拉起)→ T3(run-qemu 参数化)→ T4(agsh NL)→ T5(gateway local)→ T6(health)→ T7(README/终验)
```

- T2 依赖 T1(boot 冒烟要 model-disk);T3 依赖 T2;T4 依赖 T2(.ready 协议);T5 独立于 T4(可与 T4 并行派发,SDD 串行纪律下按序);T6 依赖 T2(llama.log 无关,但 health init 段插在 init.sh 的 M5 段之后);T7 收口
- 风险表余项(spec §5):C 与 agentd 竞态(C kill 正在 spawn 的链)在 T6 场景实测;2GB 内存下八场景稳定性在 T3 test-hvf 冒烟核;Qwen3-0.6B 质量不进自动判据(make demo 人工验收)

## 附录 B:验证速查(实现者逐任务复用)

```sh
# 模型盘(Task 1)
make model-disk && make model-disk-aarch64
ls -la build*/model-disk.img

# boot 冒烟(Task 2;双臂)
# x86: qemu-system-x86_64 -m 2048M -kernel build/bzImage -initrd build/initramfs.cpio.gz \
#       -drive build/persist-disk.img -drive build/model-disk.img -append "console=ttyS0"
# arm64: qemu-system-aarch64 -accel hvf -M virt -cpu host -smp 4 -m 2048M ...

# 双架构全量(Task 3-6)
make test && make test-aarch64
make test-cargo && make test-cargo-aarch64

# 演示形态(Task 3/7)
make test-hvf
make run-hvf
```

## 附录 C:计划期探针实证(Task 0,2026-11-21)

| # | 探针 | 结论 |
|---|---|---|
| 1 | llama-server x86_64 静态 musl | 通过(GGML_OPENMP=OFF + GGML_CPU_ALL_VARIANTS=OFF + GGML_NATIVE=OFF);stripped x86-64 静态 ELF |
| 2 | llama.cpp master e412c6f arm64 可复现构建 | 通过;**BUILD_SHARED_LIBS=OFF 硬前提**(漏它 → libllama-server-impl.so → "attempted static link of dynamic object");[Task1 实测修正] ARMV8_2=ON 在 amd64 容器复测段错误(SIGSEGV)——探针期"零 trap"结论不成立,改双臂统一通用核配方(GGML_CPU_ALL_VARIANTS=OFF+GGML_NATIVE=OFF),该配方即探针 6 的 126.6 tok/s 端到端重验配方(盘内二进制逐字节比对一致) |
| 3 | mke2fs 1.47 `-d` 免挂载打盘 | 通过(alpine e2fsprogs);staging 必须容器内路径(bind mount 目录 xattr 失败);staging 含目标盘自身必炸 |
| 4 | ext4 特性对齐 | alpine mke2fs 默认 64bit+metadata_csum,6.12.8 tinyconfig ext4 内核不带 → `-O ^64bit,^metadata_csum` 主动对齐 |
| 5 | hf-mirror 完整性 | 三档 range hash 与本地探针文件一致;URL `https://hf-mirror.com/Qwen/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q8_0.gguf`(302→206);639446688 字节;sha256 9465e63a…bb031 |
| 6 | 端到端重验(mke2fs 盘 + repro llama-server + 真模型 → hvf smp4 推理) | generation **126.6 tok/s** / prompt 238.7 tok/s(全链自打盘重验;LLAMA-FAILED→修正→LLAMA-READY 的错误注入法证明判据有效) |
| 7 | x86_64 臂 llama-server | 静态构建产物 `llama-server-x64-repro`(Rosetta 下构建,产物原生 x86-64) |

## 附录 D:已知不做与衔接

- 不做(spec §2 YAGNI):多上游自动 fallback(单本地+单远端+opt-in 回落)、模型权重进 initramfs、kernel 内推理、hint 文件协议、agsh 多轮对话、模型选择自动化
- 衔接:真板卡(M5 板卡线)只剩板级引导一步——板卡形态 llama-server 跑 rongos 用户态原生(无 QEMU);model-disk.img 即真机 data 分区烧写物
- backlog 承接(M3b/M4 遗留):Register 鉴权/孤儿户头/hook 收敛/出清顺序/probe watch 重复探发/真实 key 三连——均不进 M5 范围
- M5 内遗留(台账记 Minor):health 死亡不重启(init 拉起一次,再死不拉——v0 无 service agent watch 循环);health wall 近似(首见轮起算×5s,非真 wall);nl_demo 的 on 档真实解析不进自动判据(on 档不进自动判据,make run-hvf/demo 人工验收;test-hvf 的 nl_demo 跑 mock 档——test-hvf 未传 EXTRA_APPEND,即无 rongos_nl 键,缺省 mock)
