"""核对 rongos-model/manifest.toml 的每一档在每个镜像站上可达、大小与 etag(SHA-256)一致。
不下载文件体,只发 HEAD。用法: python3 -I tests/host/check-manifest.py rongos-model/manifest.toml
退出码 0 = 全档通过;1 = 有档不符。只打印 id、状态与大小,不打印模型名。
"""
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


def parse_manifest(path):
    """极简 TOML 子集:mirrors = [...] 与若干 [[model]] 表;值只有字符串、整数、字符串数组。
    数组可以跨行;整数允许 1_000 这样的下划线分组。"""
    mirrors, models, cur, in_mirrors = [], [], None, False
    for raw in open(path, encoding="utf-8"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if in_mirrors:
            if line.startswith("]"):
                in_mirrors = False
            else:
                mirrors.append(line.strip(",").strip('"'))
            continue
        if line == "[[model]]":
            cur = {}
            models.append(cur)
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if not m or (cur is None and m.group(1) != "mirrors"):
            raise SystemExit("无法解析的行: %r" % raw)
        key, val = m.group(1), m.group(2).strip()
        if val.startswith("["):
            items = [x.strip().strip('"') for x in val.strip("[]").split(",") if x.strip()]
            if cur is None:
                mirrors.extend(items)
                in_mirrors = not val.endswith("]")
            else:
                cur[key] = items
        elif val.startswith('"'):
            cur[key] = val.strip('"')
        else:
            cur[key] = int(val.replace("_", ""))
    return mirrors, models


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def head(url):
    """手动跟随重定向,合并沿途的 x-linked-* 头(它们可能只出现在 302 上)。"""
    seen = {}
    for _ in range(6):
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "rongos-manifest-check"})
        try:
            r = _opener.open(req, timeout=60)
            status, hdrs = r.status, r.headers
        except urllib.error.HTTPError as e:
            status, hdrs = e.code, e.headers
        except Exception as e:  # noqa: BLE001
            return 0, {"error": str(e)[:80]}
        for k, v in hdrs.items():
            seen[k.lower()] = v
        loc = hdrs.get("Location") if 300 <= status < 400 else None
        if not loc:
            return status, seen
        url = urllib.parse.urljoin(url, loc)
    return 0, {"error": "重定向过多"}


def main():
    mirrors, models = parse_manifest(sys.argv[1])
    bad = 0
    for m in models:
        for base in mirrors:
            st, hdr = head("%s/%s" % (base.rstrip("/"), m["path"]))
            size = hdr.get("x-linked-size", "-")
            etag = hdr.get("x-linked-etag", "").strip('"')
            ok = st == 200 and size == str(m["size"]) and etag == m["sha256"]
            print("%-5s %-24s status=%s size=%s sha256=%s %s" % (
                m["id"], base.split("//")[1], st, size,
                "ok" if etag == m["sha256"] else "MISMATCH", "OK" if ok else "FAIL"))
            bad += 0 if ok else 1
    print("MANIFEST-CHECK %s (%d 档 × %d 镜像站)" % ("OK" if bad == 0 else "FAIL", len(models), len(mirrors)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
