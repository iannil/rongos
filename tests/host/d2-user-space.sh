#!/usr/bin/env bash
# tests/host/d2-user-space.sh — 门禁 D2-1c + D2-2b:用户态(容器)里的模型供给与四条路由。
# 用法: d2-user-space.sh <dist_dir> <version> <arch:x86_64|aarch64>
# 远端由宿主上原生编译的 mock-openai-upstream 顶替(--listen <$BIND>:8390,控制端口 8391),
# 容器经 host.docker.internal 访问;本地是 rongos-model 的 test 档(19 MB)。
# 门禁不产生任何付费调用;mock 不进镜像、不进 deb / rpm、不进 tarball。
# 被测侧(d2-inside.sh)的时限由容器里的 coreutils timeout 把关,默认 900 秒,可用 D2_TIMEOUT 覆盖。
set -euo pipefail
DIST="${1:?dist_dir}"; VERSION="${2:?version}"; ARCH="${3:?arch}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/packaging/containers.env"
case "$ARCH" in
  x86_64) DEB_ARCH=amd64; PLATFORM=linux/amd64 ;;
  aarch64) DEB_ARCH=arm64; PLATFORM=linux/arm64 ;;
  *) echo "error: arch 只能是 x86_64 或 aarch64" >&2; exit 2 ;;
esac
IMG="$UBUNTU_2204_IMAGE"
# route_checks.sh(Task 5 的步骤库)用 busybox wget 读 mock 的 /count 与 /control/*;钉住的 ubuntu 镜像装完 systemd 仍没有 wget(裁定 R-7-1)。
SETUP='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd wget'
DIST_ABS="$(cd "$DIST" && pwd)"
NAME="rongos-d2-$ARCH"
MOCK_PORT=8390
MOCK_CTL_PORT=8391
MOCK_BASE="http://host.docker.internal:$MOCK_PORT"
MOCK_CTL="http://host.docker.internal:$MOCK_CTL_PORT"
MOCK_BIN="$ROOT/target/debug/mock-openai-upstream"
MOCK_PID=""
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
docker rm -f "$NAME" >/dev/null 2>&1 || true

# 1. 宿主上原生编 mock(裁定 P-8:非 Linux 宿主上 peer_cred 返回 None,只为能编出这个门禁二进制)
( cd "$ROOT" && cargo build -p gateway --bin mock-openai-upstream --offline ) \
  || { echo "FAIL D2: mock-openai-upstream 编不过" >&2; exit 1; }
[ -x "$MOCK_BIN" ] || { echo "FAIL D2: 找不到 $MOCK_BIN" >&2; exit 1; }
# M-8:不再绑 0.0.0.0(门禁期间不把假 OpenAI 端点露给局域网)。
# macOS(OrbStack)上容器经 host.docker.internal 能访问宿主的 127.0.0.1;原生 Linux Docker 的
# host-gateway 是网桥地址,只绑回环会连不上,所以 Linux 上绑网桥网关 IP。
case "$(uname -s)" in
  Linux)
    BIND=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || true)
    [ -n "$BIND" ] || BIND=127.0.0.1 ;;
  *) BIND=127.0.0.1 ;;
esac
"$MOCK_BIN" --listen "$BIND:$MOCK_PORT" >/tmp/rongos-d2-mock.log 2>&1 &
MOCK_PID=$!
i=0
while [ "$i" -lt 60 ]; do
  # T7-1:应答的必须是本门禁自己起的 mock(/count 带 pid=<本进程 pid>),端口上残留的旧 mock 不算就绪。
  if curl -sf "http://$BIND:$MOCK_CTL_PORT/count" 2>/dev/null | grep -q "pid=$MOCK_PID"; then break; fi
  i=$((i+1)); sleep 1
done
[ "$i" -lt 60 ] || { echo "FAIL D2: mock 控制端口 60 秒内没应答,或应答的不是本门禁起的 mock(pid=$MOCK_PID): $(cat /tmp/rongos-d2-mock.log 2>/dev/null || true)" >&2; exit 1; }
echo "mock 已起(宿主 $BIND:$MOCK_PORT,控制 $MOCK_CTL_PORT)"

# 2. 起 systemd 容器;route_checks.sh 是 Task 5 的产物,缺了直接失败(不许跳过)
[ -f "$ROOT/tests/scenarios/route_checks.sh" ] \
  || { echo "FAIL D2: 缺 tests/scenarios/route_checks.sh(Task 5 的产物);门禁不许跳过" >&2; exit 1; }
docker run -d --name "$NAME" --platform "$PLATFORM" --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
  -v "$DIST_ABS":/dist:ro \
  -v "$ROOT/tests/host/d2-inside.sh":/d2-inside.sh:ro \
  -v "$ROOT/tests/scenarios/route_checks.sh":/route_checks.sh:ro \
  --add-host host.docker.internal:host-gateway \
  "$IMG" sh -c "$SETUP && exec /usr/lib/systemd/systemd" >/dev/null
pid1=""; i=0
while [ "$i" -lt 300 ]; do
  pid1=$(docker exec "$NAME" timeout 30 cat /proc/1/comm 2>/dev/null || true)
  [ "$pid1" = systemd ] && break
  i=$((i+1)); sleep 1
done
if [ "$pid1" != systemd ]; then
  echo "FAIL D2: 容器内 PID 1 不是 systemd(${pid1:-无})" >&2
  docker logs "$NAME" 2>&1 | tail -40 || true
  exit 1
fi

# 3. 跑被测侧(容器里的 coreutils timeout 把关;宿主是 macOS,没有 timeout)
if docker exec "$NAME" timeout "${D2_TIMEOUT:-900}" sh /d2-inside.sh "$VERSION" "$DEB_ARCH" "$MOCK_BASE" "$MOCK_CTL"; then
  echo "PASS D2-1c + D2-2b ($ARCH)"
else
  rc=$?
  if [ "$rc" -eq 124 ]; then
    echo "FAIL D2-1c + D2-2b ($ARCH): 被测侧超过 ${D2_TIMEOUT:-900} 秒没结束(timeout 124)" >&2
  else
    echo "FAIL D2-1c + D2-2b ($ARCH): 被测侧退出码 $rc" >&2
  fi
  docker exec "$NAME" timeout 60 sh -c 'systemctl --failed --no-pager || true; journalctl -n 120 --no-pager || true' || true
  exit 1
fi
