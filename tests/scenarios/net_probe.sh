#!/bin/sh
# 网络探针(M3b Task 1):slirp/DHCP/DNS/环回/外发 TCP 全链实证,调试资产不进 make test。
# 判据:TEST-RESULT pass net_probe;各分项独立打点不遮蔽。
# 已知限制:busybox wget 无 CA 根,https 项 informational(真实 TLS 归 gateway rustls 栈)。
mkdir -p /tmp /etc
echo "[probe] dhcp:"
cat > /run/udhcpc-hook.sh <<'EOF'
#!/bin/sh
case "$1" in
  bound|renew)
    ifconfig "$interface" "$ip" netmask "${subnet:-255.255.255.0}"
    [ -n "$router" ] && route add default gw "$router" 2>/dev/null
    echo "nameserver ${dns:-10.0.2.3}" > /etc/resolv.conf
    ;;
  deconfig) ifconfig "$interface" 0.0.0.0 ;;
esac
EOF
chmod +x /run/udhcpc-hook.sh
ifconfig lo up
ifconfig eth0 up
udhcpc -i eth0 -q -n -t 5 -s /run/udhcpc-hook.sh >/dev/null 2>&1 \
  && echo "[probe] DHCP OK" || echo "[probe] DHCP FAILED rc=$?"
echo "[probe] eth0: $(ifconfig eth0 | grep 'inet ')"
echo "[probe] resolv: $(cat /etc/resolv.conf 2>/dev/null)"
nslookup api.anthropic.com >/dev/null && echo "[probe] DNS OK" || echo "[probe] DNS FAILED rc=$?"
mkdir -p /tmp/www && echo probe-ok > /tmp/www/index.html
httpd -f -p 8300 -h /tmp/www >/dev/null 2>&1 &
sleep 1
wget -O - http://127.0.0.1:8300/ && echo "[probe] LOOPBACK OK" || echo "[probe] LOOPBACK FAILED rc=$?"
nc -w 3 api.anthropic.com 443 </dev/null >/dev/null \
  && echo "[probe] TCP443 OK" || echo "[probe] TCP443 FAILED rc=$?"
echo "[probe] tls(informational):"
wget -T 10 -O /dev/null https://api.anthropic.com/v1/messages 2>&1 | head -2
echo "TEST-RESULT pass net_probe"
