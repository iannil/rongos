#!/usr/bin/env bash
# tests/host/d1-3-packages.sh — 门禁 D1-3:用户态包在 systemd 容器里安装、起停、卸载、重装。
# 用法: d1-3-packages.sh <distro> <dist_dir> <version> <arch> [kind]
#   distro ∈ ubuntu2204|ubuntu2404|debian12|rocky9|alma9|arch;kind 缺省由 distro 决定,第 5 个参数可覆盖
set -euo pipefail
DISTRO="${1:?distro}"; DIST="${2:?dist_dir}"; VERSION="${3:?version}"; ARCH="${4:?arch}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/packaging/containers.env"
case "$ARCH" in
  x86_64) DEB_ARCH=amd64; PLATFORM=linux/amd64 ;;
  aarch64) DEB_ARCH=arm64; PLATFORM=linux/arm64 ;;
  *) echo "error: arch 只能是 x86_64 或 aarch64" >&2; exit 2 ;;
esac
# SETUP:官方镜像里没有 systemd 的那几个,容器启动时先装上发行版自己的 systemd 再 exec 成 PID 1
# (实测 debian:bookworm-slim / ubuntu:22.04 / ubuntu:24.04 / rockylinux:9 都不带 /usr/lib/systemd/systemd)。
case "$DISTRO" in
  ubuntu2204) IMG="$UBUNTU_2204_IMAGE"; KIND=deb; SETUP='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd' ;;
  ubuntu2404) IMG="$UBUNTU_2404_IMAGE"; KIND=deb; SETUP='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd' ;;
  debian12) IMG="$DEBIAN_IMAGE"; KIND=deb; SETUP='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd' ;;
  rocky9) IMG="$ROCKY_IMAGE"; KIND=rpm; SETUP='dnf install -y -q systemd' ;;
  alma9) IMG="$ALMA_IMAGE"; KIND=rpm; SETUP=':' ;;
  arch) IMG="$ARCH_IMAGE"; KIND=tar; SETUP=':' ;;
  *) echo "error: 未知 distro: $DISTRO" >&2; exit 2 ;;
esac
if [ -n "${5:-}" ]; then KIND="$5"; fi
DIST_ABS="$(cd "$DIST" && pwd)"
NAME="rongos-d13-$DISTRO-$ARCH-$KIND"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

# 负例一:PID 1 不是 systemd 的普通容器
docker run --rm --platform "$PLATFORM" -v "$DIST_ABS":/dist:ro \
  -v "$ROOT/tests/host/d1-3-negative.sh":/d1-3-negative.sh:ro \
  "$IMG" sh /d1-3-negative.sh "$KIND" "$VERSION" "$ARCH" "$DEB_ARCH" \
  || { echo "FAIL D1-3 $DISTRO: 负例一未按预期失败" >&2; exit 1; }

docker run -d --name "$NAME" --platform "$PLATFORM" --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
  -v "$DIST_ABS":/dist:ro -v "$ROOT/tests/host/d1-3-inside.sh":/d1-3-inside.sh:ro \
  "$IMG" sh -c "$SETUP && exec /usr/lib/systemd/systemd" >/dev/null
pid1=""; i=0
while [ "$i" -lt 300 ]; do
  pid1=$(docker exec "$NAME" cat /proc/1/comm 2>/dev/null || true)
  [ "$pid1" = systemd ] && break
  i=$((i+1)); sleep 1
done
if [ "$pid1" != systemd ]; then
  echo "FAIL D1-3 $DISTRO: 容器内 PID 1 不是 systemd(${pid1:-无})" >&2
  docker logs "$NAME" 2>&1 | tail -40 || true
  exit 1
fi
# Rosetta 模拟下的 MemoryDenyWriteExecute:systemd ≥ 255 会用 PR_SET_MDWE 钉住整个进程,
# Rosetta 翻译器需要 W+X 内存,静态的 rongos-toolsvc 会被 SIGTRAP 反复杀掉
# (ubuntu2404 必现、arch 偶发;systemd ≤ 252 只用 seccomp 过滤,不受影响)。
# 只在"arm64 宿主上跑 amd64 容器、且容器内 systemd ≥ 255"这一种情况下,用 /run 下的
# 运行时 drop-in 关掉这一项;包内的 unit 文件不动,原生架构上不写这个文件。
if [ "$PLATFORM" = linux/amd64 ] && [ "$(uname -m)" = arm64 ]; then
  sdver=$(docker exec "$NAME" systemctl --version 2>/dev/null | awk 'NR==1{print $2}' || true)
  sdmajor="${sdver%%.*}"
  case "$sdmajor" in
    ''|*[!0-9]*) ;;
    *) if [ "$sdmajor" -ge 255 ]; then
         # /proc/1/comm 刚变成 systemd 时系统总线可能还没建好(arch 必现),daemon-reload 会连不上;
         # 整条命令重试到成功为止,最多 60 秒。重试会原样重写同一个 drop-in 文件,无副作用。
         wrote=0; j=0
         while [ "$j" -lt 60 ]; do
           if docker exec "$NAME" sh -c 'mkdir -p /run/systemd/system/rongos-toolsvc.service.d && printf "[Service]\nMemoryDenyWriteExecute=no\n" > /run/systemd/system/rongos-toolsvc.service.d/zz-rosetta-mdwe.conf && systemctl daemon-reload' >/dev/null 2>&1; then
             wrote=1; break
           fi
           j=$((j+1)); sleep 1
         done
         [ "$wrote" = 1 ] || { echo "FAIL D1-3 $DISTRO: 写 Rosetta drop-in 失败" >&2; exit 1; }
         echo "NOTE D1-3 $DISTRO: Rosetta 模拟 + systemd $sdver,已用运行时 drop-in 关闭 rongos-toolsvc 的 MemoryDenyWriteExecute"
       fi ;;
  esac
fi
if docker exec "$NAME" sh /d1-3-inside.sh "$KIND" "$VERSION" "$ARCH" "$DEB_ARCH"; then
  echo "PASS D1-3 $DISTRO ($KIND, $ARCH)"
else
  echo "FAIL D1-3 $DISTRO ($KIND, $ARCH)" >&2
  docker exec "$NAME" sh -c 'systemctl --failed --no-pager || true; journalctl -n 80 --no-pager || true' || true
  exit 1
fi
