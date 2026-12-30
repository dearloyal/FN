# -*- coding: utf-8 -*-
"""GitHub Actions 侧同源筛选引擎（与 free_node_app/filter_cn.py 一致）。

机制为唯一事实来源，本机国内实测与 GitHub 兜底共用同一份代码：
  TCP 探活 → mihomo 拨测 → 多站点真实验证(>=2) → 速度排序
  → 地区/机房/协议配额 → 意大利硬屏蔽 → 生成 4 个订阅文件
"""
import base64
import concurrent.futures
import json
import os
import re
import socket
import subprocess
import time
import urllib.request
from urllib.parse import quote

CORE_NAME = "mihomo"  # 随包携带的 linux amd64 内核

# ── 综合排序（2026-12-05 二次修正：速度优先）─────────────
# 用户实测反馈：纯延迟排序把真正快的节点埋没了（延迟最低的德国 SS 真实
# 下载直接 SSL 失败；排名靠后的 202.50.253.x 反而 200KB/s）。
#  protocols 与可用性无稳定关系，因此**取消协议惩罚**，改为：
#    排序分 = 实测下载速度(KB/s) 为主 + 延迟(ms) 为辅 + 极轻协议微调
#  速度是用户真正在乎的「网速快」，延迟只作同档节点的次级区分。
SPEED_WEIGHT = 1.0         # 速度权重：1 KB/s = 1 分
DELAY_WEIGHT = 0.06        # 延迟权重：1000ms 才扣 60 分（远小于速度）
RANK_PENALTY = {           # 仅极轻微，避免某协议在同等速度下霸占前排
    "ss": 0, "ssr": 0,
    "hysteria2": 5, "tuic": 5, "vless": 5,
    "vmess": 8, "trojan": 8,
}
PROTO_CAP = {               # 仅防单一协议刷屏，上限宽松
    "ss": 40, "ssr": 20,
    "hysteria2": 15, "tuic": 15,
    "vless": 35,
    "vmess": 20, "trojan": 20,
}

# 拨测参数（2026-12-26 为适配沙箱 ~200s 生存期收紧：TCP 400/1.5s、测速只跑前 40 条）
TCP_WORKERS = int(os.environ.get("FN_TCP_WORKERS", "400"))
TCP_TIMEOUT = float(os.environ.get("FN_TCP_TIMEOUT", "1.5"))         # 1.5s 够判断端口通断，压缩全量探活耗时
PROBE_WORKERS = int(os.environ.get("FN_PROBE_WORKERS", "250"))        # 拨测并发提高，压缩耗时（TCP 探活已筛过，负载可控）
PROBE_TIMEOUT_MS = int(os.environ.get("FN_PROBE_TIMEOUT_MS", "4500"))    # 2026-12-26 实测：gstatic 2500ms 只过 5 条，cf/generate_204 + 4500ms 明显更多
PROBE_URL = "http://cp.cloudflare.com/generate_204"  # Cloudflare 204，国内拨测更稳（实测命中 16 vs gstatic 5）
PUBLISH_MAX = 120          # 最多发布条数
CONTROLLER_PORT = 7899

# ── 真实下载测速参数（2026-12-05 提速版）────────────────
# 关键教训：256KB 太小，TCP+TLS 握手占大头，实测同一节点 256KB 只测出 64KB/s，
# 而 20MB 能测出 638KB/s —— 差 10 倍。要测出真实高速必须下大文件。
# Cloudflare __down?bytes=N 大于 1MB 会 429 限流 → 改用 OVH 不限流端点 + Range。
SPEED_URL = "https://proof.ovh.net/files/10Mb.dat"  # OVH 官方测速文件，不限流
SPEED_BYTES = int(os.environ.get("FN_SPEED_BYTES", str(1536 * 1024)))   # 1.5MB：够跨过握手期（握手期主要是前 256KB），又不至于太慢
SPEED_TIMEOUT = float(os.environ.get("FN_SPEED_TIMEOUT", "15"))         # 单节点超时（秒）；1.5MB/15s = 100KB/s 下限
SPEED_WORKERS = int(os.environ.get("FN_SPEED_WORKERS", "6"))          # 并发 6：避免 20x4=80 并发触发站点限流误杀
SPEED_PORT_BASE = 20000    # listener 起始端口
SPEED_MAX_NODES = int(os.environ.get("FN_SPEED_MAX_NODES", "100"))      # 本机全量测速拨测通过节点（沙箱由 CLOUD_FILTER_ENV 单独限 16）
# 多连接测速参数：单连接严重低估带宽（实测单连 116~384KB/s，8 连 1042~1601KB/s）
MULTI_CONN = int(os.environ.get("FN_MULTI_CONN", "8"))            # 每个节点内部并发下载连接数
CONN_BYTES = int(os.environ.get("FN_CONN_BYTES", str(512 * 1024)))   # 每连接 512KB，8 连接共 4MB（2026-12-26 压缩沙箱耗时）

# ── 真实可用性验证（2026-12-05 关键修复 v2）────────────
# 血泪教训：gstatic /delay 对 429 也算通过，真实 google.com 首页 429 不代表打不开。
# 实测：返回 429 的节点反而能通 YouTube/GitHub/Cloudflare/Wikipedia。
# 判据改为多站点：主要站点至少 2 个通，且每站点 = HTTP 200 + 内容含对应标记。
# 单站（google）判定过于激进，误杀好节点。
SITE_CHECKS = [
    ("youtube", "https://www.youtube.com/"),
    ("github", "https://github.com/"),
    ("h=", "https://www.cloudflare.com/cdn-cgi/trace"),
    ("wikipedia", "https://en.wikipedia.org/wiki/Main_Page"),
]
MIN_SITE_OK = int(os.environ.get("FN_MIN_SITE_OK", "2"))
GOOGLE_TEST_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
SITE_TIMEOUT = float(os.environ.get("FN_SITE_TIMEOUT", "8"))
SPEED_DEAD = -2            # 多站点验证不足 2 个 → 剔除

# 地区屏蔽：意大利必剔（gemini 不可用）；美加为软屏蔽，仅在剔除后仍有足够节点时剔除，
# 否则保留作为后备并排在非美加节点之后，避免「为了地区规则把可用节点删光」。
BLOCK_REGIONS = {"意大利", "美国", "加拿大"}
HARD_BLOCK_REGIONS = {"意大利"}
SOFT_BLOCK_REGIONS = {"美国", "加拿大"}
MIN_NODES_AFTER_SOFT = int(os.environ.get("FN_MIN_NODES_AFTER_SOFT", "3"))


def region_blocked(it, soft=False):
    r = str(it.get("_region") or "")
    blocks = HARD_BLOCK_REGIONS | (SOFT_BLOCK_REGIONS if soft else set())
    return any(b in r for b in blocks)


def to_uri(it):
    """把 pool.json 的 proxy 字典反向序列化成节点 URI（供 v2rayN/Shadowrocket 等用）。"""
    p = it.get("proxy", {})
    typ = str(p.get("type", "")).lower()
    name = str(it.get("name", "") or "")
    host, port = p.get("server", ""), p.get("port", "")
    if not host or not port:
        return None
    frag = "#" + quote(name, safe="")
    try:
        if typ == "ss":
            method, pwd = p.get("cipher", ""), p.get("password", "")
            userinfo = base64.urlsafe_b64encode(("%s:%s" % (method, pwd)).encode()).decode().rstrip("=")
            return "ss://%s@%s:%s%s" % (userinfo, host, port, frag)
        if typ == "vmess":
            obj = {
                "v": "2", "ps": name, "add": host, "port": str(port),
                "id": p.get("uuid", ""), "aid": str(p.get("alterId", 0) or 0),
                "scy": p.get("cipher", "auto"), "net": p.get("network", "tcp"),
                "type": "none", "host": p.get("servername", "") or "",
                "tls": "tls" if p.get("tls") else "",
                "sni": p.get("servername", "") or "",
            }
            return "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()
        if typ == "vless":
            q = "encryption=none&security=%s&type=%s" % (
                "reality" if p.get("reality-opts") else ("tls" if p.get("tls") else "none"),
                p.get("network", "tcp"))
            if p.get("servername"):
                q += "&sni=" + quote(str(p["servername"]), safe="")
            if p.get("flow"):
                q += "&flow=" + quote(str(p["flow"]), safe="")
            if p.get("client-fingerprint"):
                q += "&fp=" + quote(str(p["client-fingerprint"]), safe="")
            ro = p.get("reality-opts") or {}
            if ro.get("public-key"):
                q += "&pbk=" + quote(str(ro["public-key"]), safe="")
            if ro.get("short-id"):
                q += "&sid=" + quote(str(ro["short-id"]), safe="")
            return "vless://%s@%s:%s?%s%s" % (p.get("uuid", ""), host, port, q, frag)
        if typ == "trojan":
            q = "security=tls"
            if p.get("sni"):
                q += "&sni=" + quote(str(p["sni"]), safe="")
            if p.get("skip-cert-verify"):
                q += "&allowInsecure=1"
            return "trojan://%s@%s:%s?%s%s" % (p.get("password", ""), host, port, q, frag)
        if typ == "hysteria2":
            q = ""
            if p.get("sni"):
                q = "?sni=" + quote(str(p["sni"]), safe="")
            return "hysteria2://%s@%s:%s%s%s" % (p.get("password", ""), host, port, q, frag)
    except Exception:
        return None
    return None

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _log(msg):
    print("[filter] " + msg, flush=True)


def tcp_filter(items):
    """第 1 层：国内 TCP 探活。"""
    def test(it):
        p = it.get("proxy", {})
        host, port = p.get("server"), p.get("port")
        if not host or not port:
            return False
        s = socket.socket()
        s.settimeout(TCP_TIMEOUT)
        try:
            s.connect((host, int(port)))
            return True
        except Exception:
            return False
        finally:
            s.close()

    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=TCP_WORKERS) as ex:
        for it, ok in zip(items, ex.map(test, items)):
            if ok:
                alive.append(it)
    return alive


def _controller_get(port, path, timeout):
    try:
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path))
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "ignore")
    except Exception:
        return 0, ""


def mihomo_filter(items, core_path, workdir):
    """第 2 层：mihomo 真实代理拨测。返回 [(item, delay_ms), ...]。"""
    if not items:
        return []
    os.makedirs(workdir, exist_ok=True)
    # 统一改名，避免原始名字里的特殊字符影响 API 路径
    named = []
    for i, it in enumerate(items):
        named.append({"name": "F%d" % i, "proxy": it.get("proxy", {})})

    cfg = {
        "mixed-port": 0,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "error",
        "ipv6": False,
        "external-controller": "127.0.0.1:%d" % CONTROLLER_PORT,
        "unified-delay": True,
        "proxies": [{"name": x["name"], **x["proxy"]} for x in named],
        "proxy-groups": [{
            "name": "PROBE", "type": "select",
            "proxies": [x["name"] for x in named],
        }],
        "rules": ["MATCH,PROBE"],
    }
    cfg_path = os.path.join(workdir, "filter_config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False)

    try:
        os.chmod(core_path, 0o755)
    except Exception:
        pass
    proc = subprocess.Popen([core_path, "-d", workdir, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        ready = False
        deadline = time.time() + 40
        while time.time() < deadline:
            s, _ = _controller_get(CONTROLLER_PORT, "/version", 1)
            if s == 200:
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            _log("内核启动失败")
            return []
        _log("内核就绪，开始真实拨测 %d 条（并发 %d）" % (len(named), PROBE_WORKERS))

        def test(x):
            q = "/proxies/%s/delay?timeout=%d&url=%s" % (
                x["name"], PROBE_TIMEOUT_MS, quote(PROBE_URL, safe=""))
            s, body = _controller_get(CONTROLLER_PORT, q, PROBE_TIMEOUT_MS / 1000 + 3)
            if s == 200:
                try:
                    d = json.loads(body)
                    if isinstance(d.get("delay"), int) and d["delay"] > 0:
                        return x, d["delay"]
                except Exception:
                    pass
            return x, None

        ok = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=PROBE_WORKERS) as ex:
            for x, delay in ex.map(test, named):
                if delay is not None:
                    # x["name"] -> 原 item
                    idx = int(x["name"][1:])
                    ok.append((items[idx], delay))
        return ok
    finally:
        try:
            proc.kill()
        except Exception:
            pass


def speed_probe(verified, core_path, workdir):
    """第 3 层：真实下载测速。

    给每条节点一个独立 http listener 端口，走代理实际下载 1MB，
    算出 KB/s。返回 [(item, delay, speed_kb), ...]。
    测速失败的节点 speed=0（不剔除，排序自然后置）。
    """
    if not verified:
        return []
    targets = verified[:SPEED_MAX_NODES]
    named = [{"name": "S%d" % i, "proxy": it["proxy"]} for i, (it, _d) in enumerate(targets)]
    listeners = [{"name": "LS%d" % i, "type": "http",
                  "port": SPEED_PORT_BASE + i, "proxy": "S%d" % i}
                 for i in range(len(named))]
    cfg = {
        "mode": "rule", "log-level": "error", "ipv6": False,
        "external-controller": "127.0.0.1:%d" % (CONTROLLER_PORT + 1),
        "proxies": [dict(name=x["name"], **x["proxy"]) for x in named],
        "proxy-groups": [{"name": "DIRECT-G", "type": "select", "proxies": ["DIRECT"]}],
        "rules": ["MATCH,DIRECT-G"],
        "listeners": listeners,
    }
    speed_home = os.path.join(workdir, "speed")
    os.makedirs(speed_home, exist_ok=True)
    cfg_path = os.path.join(speed_home, "speed_config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False)
    try:
        os.chmod(core_path, 0o755)
    except Exception:
        pass
    proc = subprocess.Popen([core_path, "-d", speed_home, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        ready = False
        deadline = time.time() + 40
        while time.time() < deadline:
            s, _ = _controller_get(CONTROLLER_PORT + 1, "/version", 1)
            if s == 200:
                ready = True
                break
            time.sleep(0.4)
        if not ready:
            _log("测速内核启动失败，速度全部置 0")
            return [(it, d, 0) for it, d in verified]
        _log("测速内核就绪，开始真实下载测速 %d 条（并发 %d）" % (len(named), SPEED_WORKERS))

        def site_ok(opener, url, marker):
            """单个站点：HTTP 200 且内容含 marker → 通。失败/超时 → 不通。"""
            try:
                with opener.open(urllib.request.Request(url,
                        headers={"User-Agent": GOOGLE_TEST_UA}), timeout=SITE_TIMEOUT) as r:
                    body = r.read(8192).decode("utf-8", "ignore").lower()
                    return r.status == 200 and marker in body
            except Exception:
                return False

        def test(i):
            port = SPEED_PORT_BASE + i
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({
                "http": "http://127.0.0.1:%d" % port,
                "https": "http://127.0.0.1:%d" % port,
            }))
            # ① 多站点可用性验证：任主要站点 ≥ MIN_SITE_OK 个通才算可用。
            #   （google 首页 429 不代表打不开——YouTube/GitHub/Cloudflare/Wikipedia 可通）
            ok_n = 0
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(SITE_CHECKS)) as ex:
                    oks = list(ex.map(lambda s: site_ok(opener, s[1], s[0]), SITE_CHECKS))
                ok_n = sum(1 for x in oks if x)
            except Exception:
                pass
            if ok_n < MIN_SITE_OK:
                return i, SPEED_DEAD   # 多站不足阈值 → 剔除
            # ② 多连接并发测速：MULTI_CONN 连接 × CONN_BYTES，速度=总带宽
            def dl(_):
                try:
                    req = urllib.request.Request(SPEED_URL, headers={
                        "User-Agent": "Mozilla/5.0",
                        "Range": "bytes=0-%d" % (CONN_BYTES - 1),
                    })
                    with opener.open(req, timeout=SPEED_TIMEOUT) as r:
                        t_data = time.time()   # 收到响应头=握手完成，从此处计时
                        n = len(r.read(CONN_BYTES))
                    return n, time.time() - t_data
                except Exception:
                    return 0, None
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=MULTI_CONN) as ex:
                    res = list(ex.map(dl, range(MULTI_CONN)))
                good = [(n, dt) for n, dt in res if dt is not None]
                total_n = sum(n for n, _ in good)
                total_t = sum(dt for _, dt in good)
                if total_n < MULTI_CONN * CONN_BYTES // 2:
                    return i, 0
                return i, round(total_n / 1024 / max(total_t, 0.01), 1)
            except Exception:
                return i, 0

        speeds = {}
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=SPEED_WORKERS) as ex:
            for i, kb in ex.map(test, range(len(named))):
                speeds[i] = kb
        dead = sum(1 for v in speeds.values() if v == SPEED_DEAD)
        _log("真实谷歌验证+测速完成 %.0fs：谷歌打不开 %d 条（429/SSL），有速度 %d/%d 条" % (
            time.time() - t0, dead, sum(1 for v in speeds.values() if v > 0), len(speeds)))

        out = []
        for i, (it, d) in enumerate(verified):
            kb = speeds.get(i, SPEED_DEAD) if i < SPEED_MAX_NODES else SPEED_DEAD
            out.append((it, d, kb))
        return out
    finally:
        try:
            proc.kill()
        except Exception:
            pass


def speed_label(kb):
    """速度档文案，写入节点名让用户一眼看出快慢。KB/s。"""
    if kb >= 1024:
        return "🚀极快"
    if kb >= 300:
        return "⚡快"
    if kb >= 100:
        return "▶中"
    if kb > 0:
        return "·慢"
    return "×弱"


# ── 地区标注 ─────────────────────────────────────────────
# 给节点名加国家/地区前缀，方便用户辨认线路来自哪里。
# 用 ip-api.com 免费接口（无需 key），并发查询 + 短超时；域名按关键词猜。
_REGION_CACHE = {}
_DOMAIN_HINT = [
    ("seoul", "🇰🇷韩国"), ("tokyo", "🇯🇵日本"), ("osaka", "🇯🇵日本"),
    ("japan", "🇯🇵日本"), ("korea", "🇰🇷韩国"), ("sg", "🇸🇬新加坡"),
    ("singapore", "🇸🇬新加坡"), ("hk", "🇭🇰香港"), ("hongkong", "🇭🇰香港"),
    ("tw", "🇹🇼台湾"), ("taipei", "🇹🇼台湾"),
    ("us", "🇺🇸美国"), ("la", "🇺🇸美国"), ("ny", "🇺🇸美国"),
    ("de", "🇩🇪德国"), ("frankfurt", "🇩🇪德国"), ("nl", "🇳🇱荷兰"),
    ("uk", "🇬🇧英国"), ("london", "🇬🇧英国"),
]


def _guess_region_domain(host):
    h = host.lower()
    for kw, label in _DOMAIN_HINT:
        if kw in h:
            return label
    return None


def _query_region(host):
    """查 IP/域名归属地，返回简短中文标签；失败返回 None。"""
    if host in _REGION_CACHE:
        return _REGION_CACHE[host]
    label = None
    is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host))
    if is_ip:
        for attempt in range(3):  # ip-api 免费版限流，重试
            try:
                u = "http://ip-api.com/json/%s?fields=country,status&lang=zh-CN" % host
                req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
                with OPENER.open(req, timeout=5) as r:
                    d = json.loads(r.read().decode("utf-8", "ignore"))
                if d.get("status") == "success":
                    c = d.get("country", "")
                    label = _COUNTRY_FLAG.get(c, c[:4] if c else None)
                    break
                # 限流：稍等重试
                time.sleep(1.2 * (attempt + 1))
            except Exception:
                time.sleep(0.8)
    else:
        label = _guess_region_domain(host)
    _REGION_CACHE[host] = label
    return label


_COUNTRY_FLAG = {
    "日本": "🇯🇵日本", "美国": "🇺🇸美国", "新加坡": "🇸🇬新加坡",
    "香港": "🇭🇰香港", "台湾": "🇹🇼台湾", "韩国": "🇰🇷韩国",
    "德国": "🇩🇪德国", "英国": "🇬🇧英国", "法国": "🇫🇷法国",
    "荷兰": "🇳🇱荷兰", "意大利": "🇮🇹意大利", "加拿大": "🇨🇦加拿大",
    "澳大利亚": "🇦🇺澳洲", "俄罗斯": "🇷🇺俄罗斯", "中国": "🇨🇳大陆",
    "瑞典": "🇸🇪瑞典", "瑞士": "🇨🇭瑞士", "西班牙": "🇪🇸西班牙",
    "波兰": "🇵🇱波兰", "法国": "🇫🇷法国", "乌克兰": "🇺🇦乌克兰",
}

def annotate_regions(items):
    """给入选节点预查地区，写回 item['_region']。并发、带超时。"""
    hosts = []
    for it in items:
        h = str(it["proxy"].get("server", ""))
        if h and h not in hosts:
            hosts.append(h)
    if not hosts:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:  # 低并发避免限流
        list(ex.map(_query_region, hosts))
    for it in items:
        it["_region"] = _REGION_CACHE.get(str(it["proxy"].get("server", "")))
    _log("地区标注完成：%d 个不同服务器" % len(hosts))


def yaml_str(s):
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def emit_proxy(p, out, indent="    "):
    ks = list(p.keys())
    for i, k in enumerate(ks):
        v = p[k]
        prefix = "- " if i == 0 and indent.endswith("  ") else ""
        pad = indent + ("" if i == 0 else "  ")
        if isinstance(v, str):
            out.append("%s%s%s: %s" % (pad, prefix, k, yaml_str(v)))
        elif isinstance(v, bool):
            out.append("%s%s%s: %s" % (pad, prefix, k, str(v).lower()))
        elif isinstance(v, list):
            out.append("%s%s%s:" % (pad, prefix, k))
            for x in v:
                out.append("%s  - %s" % (pad, yaml_str(x) if isinstance(x, str) else x))
        elif isinstance(v, dict):
            out.append("%s%s%s:" % (pad, prefix, k))
            for kk, vv in v.items():
                if isinstance(vv, list):
                    out.append("%s  %s:" % (pad, kk))
                    for x in vv:
                        out.append("%s    - %s" % (pad, yaml_str(x) if isinstance(x, str) else x))
                else:
                    out.append("%s  %s: %s" % (pad, kk, yaml_str(vv) if isinstance(vv, str) else vv))
        else:
            out.append("%s%s%s: %s" % (pad, prefix, k, v))


def build_clash_yaml(verified, gen_time):
    """verified: [(item, delay, speed_kb), ...]，已按综合分（速度优先）排序。"""
    items = verified[:PUBLISH_MAX]
    names = []
    out = [
        "# Clash Meta · 国内实测可用节点",
        "# %s 北京时间" % gen_time,
        "# 共 %d 条，国内真实拨测可翻墙 + 实测下载速度，按网速优先排序" % len(items),
        "# 速度档：🚀极快(≥1MB/s) ⚡快(≥300KB/s) ▶中(≥100) ·慢(>0) ×弱(失败)",
        "# 生成方式：GitHub 候选池 → 国内 TCP 探活 → mihomo 拨测 → 真实下载测速",
        "",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "ipv6: false",
        "unified-delay: true",
        "tcp-concurrent: true",
        "external-controller: 127.0.0.1:9090",
        "",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        '  enhanced-mode: "fake-ip"',
        '  fake-ip-range: "198.18.0.1/16"',
        "  nameserver:",
        '    - "223.5.5.5"',
        '    - "119.29.29.29"',
        "",
        "proxies:",
    ]
    for i, (it, delay, kb) in enumerate(items):
        typ = str(it["proxy"].get("type", "?")).upper()
        region = it.get("_region") or ""
        name = "%02d. %s %s%s" % (i + 1, speed_label(kb), (region + " ") if region else "", typ)
        proxy = dict(it["proxy"])
        proxy["skip-cert-verify"] = True
        names.append(name)
        out.append("  - name: %s" % yaml_str(name))
        for k, v in proxy.items():
            pad = "    "
            if isinstance(v, str):
                out.append("%s%s: %s" % (pad, k, yaml_str(v)))
            elif isinstance(v, bool):
                out.append("%s%s: %s" % (pad, k, str(v).lower()))
            elif isinstance(v, list):
                out.append("%s%s:" % (pad, k))
                for x in v:
                    out.append("%s  - %s" % (pad, yaml_str(x) if isinstance(x, str) else x))
            elif isinstance(v, dict):
                out.append("%s%s:" % (pad, k))
                for kk, vv in v.items():
                    if isinstance(vv, list):
                        out.append("%s  %s:" % (pad, kk))
                        for x in vv:
                            out.append("%s    - %s" % (pad, yaml_str(x) if isinstance(x, str) else x))
                    else:
                        out.append("%s  %s: %s" % (pad, kk, yaml_str(vv) if isinstance(vv, str) else vv))
            else:
                out.append("%s%s: %s" % (pad, k, v))
        out.append("")

    # 策略组：手动选择 + 自动 url-test（客户端后台自动选最快，不卡用户）
    out += ["proxy-groups:",
            '  - name: "🚀 节点选择"',
            "    type: select",
            "    proxies:",
            '      - "♻️ 自动选择"',
            '      - "DIRECT"']
    for n in names:
        out.append("      - %s" % yaml_str(n))
    out += ["",
            '  - name: "♻️ 自动选择"',
            "    type: url-test",
            "    url: http://www.gstatic.com/generate_204",
            "    interval: 600",
            "    tolerance: 100",
            "    lazy: true",
            "    proxies:"]
    for n in names:
        out.append("      - %s" % yaml_str(n))
    out += ["", "rules:",
            '  - "GEOIP,CN,DIRECT"',
            '  - "MATCH,🚀 节点选择"', ""]
    return "\n".join(out)


def run_filter(pool_bytes, core_path, workdir, gen_time):
    """主入口。pool_bytes = pool.json 的原始字节。返回 dict of 文件名->bytes。"""
    items = json.loads(pool_bytes.decode("utf-8"))
    _log("候选池 %d 条" % len(items))
    if not items:
        raise RuntimeError("候选池为空")

    t0 = time.time()
    tcp_alive = tcp_filter(items)
    _log("国内 TCP 可达 %d/%d（%.0fs）" % (len(tcp_alive), len(items), time.time() - t0))

    t1 = time.time()
    verified = mihomo_filter(tcp_alive, core_path, workdir)
    _log("国内真实可翻墙 %d 条（%.0fs）" % (len(verified), time.time() - t1))

    if not verified:
        raise RuntimeError("国内拨测全灭，保留旧数据")

    by_proto = {}
    for it, delay in verified:
        typ = str(it["proxy"].get("type", "?")).lower()
        by_proto.setdefault(typ, []).append((it, delay))
    _log("拨测通过协议分布: " + ", ".join("%s=%d" % (k, len(v))
         for k, v in sorted(by_proto.items(), key=lambda kv: -len(kv[1]))))

    # ── 第 3 层：真实谷歌验证 + 下载测速 ──
    # 关键：不再均匀抽样！抽样会漏掉「延迟高但真实能开谷歌」的节点。
    # 拨测通过的全部（通常 50~70 条）逐一真实 GET google.com，429/SSL 的直接剔除。
    # 这才是用户要的「真实从国内往出走」验证。耗时：59条约50s，本地/沙箱可控。
    t2 = time.time()
    candidates = sorted(verified, key=lambda x: x[1])
    _log("真实谷歌验证候选 %d 条（拨测通过全量，延迟 %d~%dms）" % (
        len(candidates), candidates[0][1], candidates[-1][1]))
    measured = speed_probe(candidates, core_path, workdir)
    # 未参与测速的节点速度记 -1（区别于测速失败的 0），排序时按延迟参与但不优先
    measured_ids = {id(it) for it, _d, _kb in measured}
    for it, d in verified:
        if id(it) not in measured_ids:
            measured.append((it, d, -1))
    _log("三层完成（%.0fs）" % (time.time() - t2))

    # 同 C 段（前 3 段 IP）限条数，避免一个廉价机房刷屏、地区单一
    SEG_CAP = int(os.environ.get("FN_SEG_CAP", "2"))        # 同 /24 机房最多 2 条，防单机房刷屏
    REGION_CAP = int(os.environ.get("FN_REGION_CAP", "2"))  # 同国家最多 2 条，强制多地区
    MIN_PUBLISH = int(os.environ.get("FN_MIN_PUBLISH", "8"))  # 第一轮后不足则放宽国家上限补足
    seg_count = {}
    region_count = {}
    proto_count = {}
    selected = []

    # 综合评分：**速度为主，延迟为辅**。分数越高越靠前。
    #   speed_kb 直接加分，delay_ms 打 0.06 折扣（1000ms 只扣 60 分）
    def score(x):
        it, delay, kb = x
        typ = str(it["proxy"].get("type", "?")).lower()
        return kb * SPEED_WEIGHT - delay * DELAY_WEIGHT - RANK_PENALTY.get(typ, 10)

    # 铁律：只发布「多站点真实验证通过」的节点。
    #   SPEED_DEAD(-2)=站点验证不足，-1=未参与验证 —— 两者都不发布。
    #   测速（OVH 下载）只用于排序，不作为生死判据：能开网页但 OVH 限流的节点仍可发布。
    # 必须在国家配额筛选前标注地区，否则 _region 全为 None、REGION_CAP 失效
    try:
        annotate_regions([it for it, _d, _kb in measured])
    except Exception as e:
        _log("地区标注失败（不影响筛选）: %s" % e)
        for it, _d, _kb in measured:
            it["_region"] = None

    ranked = sorted(measured, key=score, reverse=True)
    verified_ok = [x for x in ranked if x[2] >= 0]
    dropped = len(measured) - len(verified_ok)
    has_speed = [x for x in verified_ok if x[2] > 0]
    ranked = verified_ok
    _log("剔除 %d 条（站点验证不足/未验证），可用 %d 条（其中有速度 %d 条）" % (
        dropped, len(verified_ok), len(has_speed)))

    def pick(rows, region_limit):
        for it, delay, kb in rows:
            typ = str(it["proxy"].get("type", "?")).lower()
            if proto_count.get(typ, 0) >= PROTO_CAP.get(typ, 10):
                continue
            host = str(it["proxy"].get("server", ""))
            m = re.match(r"^(\d+\.\d+\.\d+)\.\d+$", host)
            seg = m.group(1) if m else host
            if seg_count.get(seg, 0) >= SEG_CAP:
                continue
            reg = str(it.get("_region") or "未知")
            if region_blocked(it):   # 意大利必剔，不占用地区/协议配额
                continue
            if region_limit and region_count.get(reg, 0) >= region_limit:
                continue
            seg_count[seg] = seg_count.get(seg, 0) + 1
            region_count[reg] = region_count.get(reg, 0) + 1
            proto_count[typ] = proto_count.get(typ, 0) + 1
            selected.append((it, delay, kb))

    pick(ranked, REGION_CAP)
    if len(selected) < MIN_PUBLISH:
        # 地区配额导致数量不足时放宽国家上限，从剩余节点补足（同 /24 上限仍生效）
        picked_ids = {id(x[0]) for x in selected}
        pick([x for x in ranked if id(x[0]) not in picked_ids], 0)
    # 保护：若抽样测速后一条有速度的都没有（端点故障/本机网络波动），
    # 说明这轮结果不可信，直接抛错让 server 保留旧 seed，绝不发布一堆 ×弱。
    if not selected:
        raise RuntimeError("本轮所有候选真实谷歌都打不开（429/限流），判定为瞬时故障，保留旧数据")
    if not any(kb > 0 for _it, _d, kb in selected):
        raise RuntimeError("本轮测速全灭（0 条有速度），判定为瞬时故障，保留旧数据")
    _log("速度优先排序后入选 %d 条: " % len(selected) + ", ".join(
        "%s=%d" % (k, v) for k, v in sorted(proto_count.items())))
    rocket = sum(1 for _, _, kb in selected if kb >= 1024)
    fast = sum(1 for _, _, kb in selected if 300 <= kb < 1024)
    mid = sum(1 for _, _, kb in selected if 100 <= kb < 300)
    _log("速度档分布: 🚀极快 %d / ⚡快 %d / ▶中 %d / 慢+弱 %d" % (
        rocket, fast, mid, len(selected) - fast - mid - rocket))
    if not selected:
        raise RuntimeError("筛选后为空，保留旧数据")

    # 剔除屏蔽地区：意大利必剔；美加仅在剔除后仍有 >= MIN_NODES_AFTER_SOFT 条时剔除
    before = len(selected)
    selected = [x for x in selected if not region_blocked(x[0])]
    non_soft = [x for x in selected if not region_blocked(x[0], soft=True)]
    soft = [x for x in selected if region_blocked(x[0], soft=True)]
    if len(non_soft) >= MIN_NODES_AFTER_SOFT and soft:
        selected = non_soft
    elif soft:
        selected = non_soft + soft   # 后备保留，排序靠后
    _log("地区剔除 %d 条 → 剩余 %d 条（意大利必剔，美加不足 %d 条时保留为后备）" % (
        before - len(selected), len(selected), MIN_NODES_AFTER_SOFT))

    clash = build_clash_yaml(selected, gen_time)
    raw_lines = []
    for it, _d, _kb in selected:
        uri = to_uri(it)
        if uri:
            raw_lines.append(uri)
    raw_txt = "\n".join(raw_lines) + ("\n" if raw_lines else "")
    raw_b64 = base64.b64encode(raw_txt.encode("utf-8")).decode("utf-8")
    proto_count = {}
    for x, _d, _kb in selected:
        t = str(x["proxy"].get("type", "?")).lower()
        proto_count[t] = proto_count.get(t, 0) + 1
    speeds = sorted(kb for _, _d, kb in selected)
    meta = {
        "count": len(selected),
        "poolTotal": len(items),
        "tcpAlive": len(tcp_alive),
        "verified": len(verified),
        "published": min(len(selected), PUBLISH_MAX),
        "fastestMs": min(d for _, d, _kb in selected) if selected else None,
        "medianMs": sorted(d for _, d, _kb in selected)[len(selected) // 2] if selected else None,
        "slowestMs": max(d for _, d, _kb in selected) if selected else None,
        "speedMaxKB": speeds[-1] if speeds else None,
        "speedMedianKB": speeds[len(speeds) // 2] if speeds else None,
        "speedRocketCount": sum(1 for kb in speeds if kb >= 1024),
        "speedFastCount": sum(1 for kb in speeds if kb >= 300),
        "speedMidCount": sum(1 for kb in speeds if 100 <= kb < 300),
        "protoCount": proto_count,
        "generatedAtBJ": gen_time,
        "cnFilter": True,
        "method": "CN TCP + mihomo dial + REAL multi-site check (>=2 of yt/gh/cf/wiki) + low-concurrency speed rank + region caps",
    }
    return {
        "clash.yaml": clash.encode("utf-8"),
        "sub.txt": raw_txt.encode("utf-8"),
        "sub.base64.txt": raw_b64.encode("utf-8"),
        "meta.json": json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8"),
    }


def ensure_core():
    """Linux runner 上自动准备 mihomo 内核，返回可执行路径。"""
    import shutil, stat, subprocess, urllib.request, gzip as _gz
    cache = os.path.join(os.path.expanduser("~"), ".cache", "fn-mihomo")
    os.makedirs(cache, exist_ok=True)
    target = os.path.join(cache, "mihomo-linux-amd64-compatible")
    if os.path.exists(target) and os.access(target, os.X_OK):
        return target
    for name in ("mihomo", "mihomo-linux-amd64-compatible"):
        p = shutil.which(name)
        if p:
            return p
    tag = "v1.19.36"
    try:
        with urllib.request.urlopen(
            urllib.request.Request("https://api.github.com/repos/MetaCubeX/mihomo/releases/latest",
                                   headers={"User-Agent": "fn-actions"}), timeout=20) as r:
            tag = json.loads(r.read().decode())["tag_name"]
    except Exception:
        pass
    asset = "mihomo-linux-amd64-compatible-%s.gz" % tag
    urls = [
        "https://github.com/MetaCubeX/mihomo/releases/download/%s/%s" % (tag, asset),
        "https://ghproxy.net/https://github.com/MetaCubeX/mihomo/releases/download/%s/%s" % (tag, asset),
    ]
    for u in urls:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "fn-actions"})
            with urllib.request.urlopen(req, timeout=90) as r:
                raw = _gz.decompress(r.read())
            tmp = target + ".tmp"
            with open(tmp, "wb") as f:
                f.write(raw)
            os.chmod(tmp, os.stat(tmp).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            os.replace(tmp, target)
            _log("已下载 mihomo Linux 内核 %d 字节" % len(raw))
            return target
        except Exception as e:
            _log("内核下载失败 %s: %s" % (u, e))
    raise RuntimeError("无法准备 mihomo Linux 内核")
