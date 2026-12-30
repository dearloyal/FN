# -*- coding: utf-8 -*-
"""GitHub Actions 自动刷新入口（无需对话、无需本机开机）。

两级机制，全部代码与判据固定在本仓库：
  1. 优先通道：读取 cn_verified.json（由本机 Windows 计划任务每 6 小时
     自动执行同一份 filter 机制并推送的国内实测结果）。若新鲜（<=12h）
     且条数/地区达标，直接采用其产物 —— 国内真实可用性最高。
  2. 兜底通道：若国内实测通道离线或过期，GitHub Actions 用同源 filter.py
     在 runner 上完整跑一遍「TCP → mihomo 拨测 → 多站点验证 → 速度排序
     → 地区/机房/协议配额 → 意大利硬屏蔽」，自动产出 4 个订阅文件，
     保证订阅不断更、地区不集中、意大利永不出现。

两条通道都走同一套机制；用户不需要手动校正，也不需要发起对话。
"""
import base64
import datetime
import gzip
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import filter as engine

FILES = ("clash.yaml", "sub.txt", "sub.base64.txt", "meta.json")
CN_VERIFIED_MAX_AGE_H = int(os.environ.get("FN_CN_MAX_AGE_H", "12"))
CN_MIN_COUNT = int(os.environ.get("FN_CN_MIN_COUNT", "5"))
CN_MIN_REGIONS = int(os.environ.get("FN_CN_MIN_REGIONS", "2"))


def bj_now():
    return datetime.datetime.utcnow() + datetime.timedelta(hours=8)


def read_pool():
    raw = open(os.path.join(HERE, "pool.json"), "rb").read().strip()
    try:
        return gzip.decompress(base64.b64decode(raw))
    except Exception:
        return raw


def load_cn_verified():
    """返回 (是否可直接使用, 产物 dict, 说明)。"""
    if os.environ.get("FN_FORCE_GITHUB", "0") == "1":
        return False, None, "已指定强制 GitHub 自筛（验证兜底通道）"
    p = os.path.join(HERE, "cn_verified.json")
    if not os.path.exists(p):
        return False, None, "无国内实测回写文件"
    try:
        d = json.load(open(p, encoding="utf-8"))
        at = datetime.datetime.strptime(d["generatedAtBJ"], "%Y-%m-%d %H:%M:%S")
        age_h = (bj_now() - at).total_seconds() / 3600.0
        if age_h < -0.5 or age_h > CN_VERIFIED_MAX_AGE_H:
            return False, None, "国内实测结果已过期 (%.1fh)" % age_h
        files = d.get("files") or {}
        if not all(k in files for k in FILES):
            return False, None, "国内实测产物不完整"
        out = {k: base64.b64decode(files[k]) for k in FILES}
        meta = json.loads(out["meta.json"].decode("utf-8"))
        if (meta.get("count") or 0) < CN_MIN_COUNT:
            return False, None, "国内实测条数不足 (%s)" % meta.get("count")
        regions = set()
        for line in out["clash.yaml"].decode("utf-8").splitlines():
            if line.startswith("  - name: \""):
                nm = line.split('"')[1]
                for flag in ("🇩🇪", "🇸🇪", "🇳🇱", "🇫🇮", "🇬🇧", "🇷🇺", "🇯🇵", "🇫🇷", "🇧🇪", "🇨🇭", "🇸🇬", "🇦🇺", "🇵🇱", "🇧🇬"):
                    if flag in nm:
                        regions.add(flag)
        if len(regions) < CN_MIN_REGIONS:
            return False, None, "国内实测地区过于集中 (%d)" % len(regions)
        return True, out, "采用国内实测产物 (%.1fh 前, %s 条, %d 地区)" % (age_h, meta.get("count"), len(regions))
    except Exception as e:
        return False, None, "国内实测产物解析失败: %s" % e


def atomic_write(out):
    for k in FILES:
        tmp = os.path.join(HERE, k + ".tmp")
        with open(tmp, "wb") as f:
            f.write(out[k])
        os.replace(tmp, os.path.join(HERE, k))


def main():
    gen = bj_now().strftime("%Y-%m-%d %H:%M:%S")
    ok, out, reason = load_cn_verified()
    source = "cn-verified"
    if ok:
        print("[fn-refresh]", reason, flush=True)
    else:
        print("[fn-refresh]", reason, "→ 启用 GitHub Actions 同源机制兜底", flush=True)
        pool = read_pool()
        # GitHub runner 上全量 13k 端点经 TCP 后仍有 7000+ 代理，mihomo 加载配置
        # 会超过 25s 就绪窗口。兜底通道均匀抽样到 FN_GH_POOL_CAP 条再跑同源三层机制。
        cap = int(os.environ.get("FN_GH_POOL_CAP", "1500"))
        try:
            import random
            items = json.loads(pool.decode("utf-8"))
            if len(items) > cap:
                pool = json.dumps(random.sample(items, cap), ensure_ascii=False).encode("utf-8")
                print("[fn-refresh] 兜底抽样 %d/%d 条进入同源筛选" % (cap, len(items)), flush=True)
        except Exception as e:
            print("[fn-refresh] 抽样跳过: %s" % e, flush=True)
        core = engine.ensure_core()
        work = os.path.join(HERE, "_filter_home")
        os.makedirs(work, exist_ok=True)
        out = engine.run_filter(pool, core, work, gen)
        source = "github-actions"
    if os.environ.get("FN_DRY_RUN", "0") == "1":
        print("[fn-refresh] DRY_RUN：跳过写文件，仅验证机制", flush=True)
        return
    atomic_write(out)
    meta = json.loads(out["meta.json"].decode("utf-8"))
    if source == "github-actions":
        meta["generatedAtBJ"] = gen
        meta["source"] = source
        with open(os.path.join(HERE, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
    else:
        meta["source"] = source
        with open(os.path.join(HERE, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
    names = [ln.split('"')[1] for ln in out["clash.yaml"].decode("utf-8").splitlines()
             if ln.startswith('  - name: "')]
    summary = {
        "source": source, "generatedAtBJ": meta.get("generatedAtBJ"),
        "count": meta.get("count"), "protoCount": meta.get("protoCount"),
        "speedMaxKB": meta.get("speedMaxKB"), "names": names[:30],
    }
    with open(os.environ.get("GITHUB_STEP_SUMMARY", os.devnull), "a", encoding="utf-8") as f:
        f.write("### FN 自动刷新\n\n- 机制来源：`%s`\n- 生成时间：%s\n- 发布节点：**%s** 条\n- 协议分布：`%s`\n- 最高速度：%s KB/s\n\n```\n%s\n```\n" % (
            source, meta.get("generatedAtBJ"), meta.get("count"),
            json.dumps(meta.get("protoCount"), ensure_ascii=False),
            meta.get("speedMaxKB"), "\n".join(names[:30])))
    print("[fn-refresh] DONE " + json.dumps(summary, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
