#!/bin/sh
# 门禁 D1-3 负例一:在 PID 1 不是 systemd 的容器里安装,安装前检查必须失败,包不得装上。
# 用法: d1-3-negative.sh <kind:deb|rpm|tar> <version> <arch> <deb_arch>
set -eu
KIND="$1"; VERSION="$2"; ARCH="$3"; DEB_ARCH="$4"
fail() { echo "NEG-1 FAIL [$KIND]: $*" >&2; exit 1; }
case "$KIND" in
  deb)
    if dpkg -i "/dist/rongos_${VERSION}_${DEB_ARCH}.deb" >/tmp/neg.log 2>&1; then
      fail "非 systemd 环境下 dpkg -i 竟成功"
    fi
    grep -q "PID 1 不是 systemd" /tmp/neg.log || fail "失败原因不对: $(cat /tmp/neg.log)"
    dpkg-query -W -f='${Status}' rongos 2>/dev/null | grep -q "install ok installed" \
      && fail "包仍被登记为已安装"
    [ ! -e /usr/bin/rongos-agentd ] || fail "二进制已落盘"
    ;;
  rpm)
    # --nodeps:有的基础镜像(rockylinux:9)不带 systemd,rpm 的依赖解析会抢在 %pre 之前拒绝,
    # 那样测到的就不是安装前检查本身。--nodeps 让 %pre 一定跑到,判据不变:它必须失败且包不得装上。
    if rpm -i --nodeps "/dist/rongos-${VERSION}-1.${ARCH}.rpm" >/tmp/neg.log 2>&1; then
      fail "非 systemd 环境下 rpm -i 竟成功"
    fi
    grep -q "PID 1 不是 systemd" /tmp/neg.log || fail "失败原因不对: $(cat /tmp/neg.log)"
    if rpm -q rongos >/dev/null 2>&1; then fail "包仍被登记为已安装"; fi
    [ ! -e /usr/bin/rongos-agentd ] || fail "二进制已落盘"
    ;;
  tar)
    rm -rf /tmp/neg && mkdir -p /tmp/neg
    tar -xzf "/dist/rongos-${VERSION}-linux-${ARCH}.tar.gz" -C /tmp/neg
    if ( cd "/tmp/neg/rongos-${VERSION}-linux-${ARCH}" && ./deploy/install-host.sh ./bin ) >/tmp/neg.log 2>&1; then
      fail "非 systemd 环境下 install-host.sh 竟成功"
    fi
    grep -q "PID 1 不是 systemd" /tmp/neg.log || fail "失败原因不对: $(cat /tmp/neg.log)"
    [ ! -e /usr/local/bin/rongos-agentd ] || fail "二进制已落盘"
    ;;
  *) fail "未知 kind: $KIND" ;;
esac
echo "NEG-1 OK ($KIND)"
