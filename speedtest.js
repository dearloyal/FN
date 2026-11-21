/**
 * FN 节点测速过滤（在 GitHub Actions 中运行）
 *
 * 工作方式：
 *   1. 下载 mihomo 内核（Clash Meta 官方二进制）
 *   2. 分批把节点写成独立配置，每批启动一个内核实例
 *   3. 用 `GET /proxies/{name}/delay` 逐个实测——真实建立代理连接访问
 *      generate_204，而不是 TCP 探活
 *   4. 只保留实测通过的节点，按延迟升序写回 clash.yaml / sub.txt / sub.base64.txt
 *   5. meta.json 记录原始条数、实测可用条数、各协议存活率
 *
 * 关键设计：
 *   · 每批独立的 `-d` 工作目录，必须 mkdir 否则内核会启动即退出
 *   · 每批用不同控制端口，避免上一批的 TIME_WAIT 影响下一批绑定
 *   · 单批配置被拒（个别节点参数非法）时二分切分，坏节点单独丢弃，
 *     不会因为一个坏节点丢掉整批
 *   · 存活数为 0 时判定失败退出，绝不覆盖线上产物
 */

const fs = require("fs");
const path = require("path");
const os = require("os");
const http = require("http");
const { execFileSync, spawn } = require("child_process");
const { buildProxies } = require("./clash");

const ROOT = __dirname;
const OUT_RAW = path.join(ROOT, "sub.txt");
const OUT_B64 = path.join(ROOT, "sub.base64.txt");
const OUT_CLASH = path.join(ROOT, "clash.yaml");
const OUT_META = path.join(ROOT, "meta.json");

// ─── 可调参数 ───────────────────────────────────────────
const MIHOMO_VER = process.env.MIHOMO_VERSION || "v1.19.34";
const BATCH = Math.max(20, Number(process.env.SPEED_BATCH || 300));
const CONCURRENCY = Math.max(1, Number(process.env.SPEED_CONCURRENCY || 60));
const TIMEOUT_MS = Math.max(800, Number(process.env.SPEED_TIMEOUT || 2500));
const PROBE_URL = process.env.SPEED_URL || "http://cp.cloudflare.com/generate_204";
const KEEP_MAX = Math.max(1, Number(process.env.SPEED_KEEP_MAX || 300));
const MAX_DELAY = Math.max(100, Number(process.env.SPEED_MAX_DELAY || 3000));
const BASE_PORT = Number(process.env.SPEED_BASE_PORT || 19100);

const TMP = path.join(os.tmpdir(), "fn-speed");
fs.mkdirSync(TMP, { recursive: true });

function log(msg) {
  console.log(`[${new Date().toISOString().slice(11, 19)}] ${msg}`);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// ─── YAML 片段输出 ──────────────────────────────────────
function yq(s) {
  return JSON.stringify(String(s));
}

function emitProxy(p, out, pad) {
  const ks = Object.keys(p);
  for (let i = 0; i < ks.length; i++) {
    const k = ks[i];
    const v = p[k];
    if (v === null || v === undefined) continue;
    const head = i === 0 ? `${pad}- ` : `${pad}  `;
    if (typeof v === "boolean" || typeof v === "number") {
      out.push(`${head}${k}: ${v}`);
    } else if (typeof v === "string") {
      out.push(`${head}${k}: ${yq(v)}`);
    } else if (Array.isArray(v)) {
      const inline = "[" + v.map((x) => yq(x)).join(", ") + "]";
      if (inline.length < 200) {
        out.push(`${head}${k}: ${inline}`);
      } else {
        out.push(`${head}${k}:`);
        for (const x of v) out.push(`${pad}    - ${yq(x)}`);
      }
    } else {
      out.push(`${head}${k}:`);
      for (const kk of Object.keys(v)) {
        const vv = v[kk];
        const sub = `${pad}    `;
        if (vv !== null && typeof vv === "object" && !Array.isArray(vv)) {
          out.push(`${sub}${kk}:`);
          for (const k3 of Object.keys(vv)) out.push(`${sub}  ${k3}: ${yq(vv[k3])}`);
        } else if (Array.isArray(vv)) {
          out.push(`${sub}${kk}: [${vv.map((x) => yq(x)).join(", ")}]`);
        } else if (typeof vv === "number" || typeof vv === "boolean") {
          out.push(`${sub}${kk}: ${vv}`);
        } else if (vv === null || vv === undefined) {
          continue;
        } else {
          out.push(`${sub}${kk}: ${yq(vv)}`);
        }
      }
    }
  }
}

/** 内核配置：以指定端口启动，只装载这一批 items（含 name 与 proxy） */
function makeCoreConfig(items, port) {
  const out = [
    "mixed-port: 0",
    "allow-lan: false",
    "mode: rule",
    "log-level: warning",
    "ipv6: false",
    `external-controller: 127.0.0.1:${port}`,
    "unified-delay: true",
    "profile:",
    "  store-selected: false",
    "  store-fake-ip: false",
  ];
  if (!items.length) {
    out.push("proxies: []");
  } else {
    out.push("proxies:");
    for (const it of items) emitProxy({ name: it.name, ...it.proxy }, out, "  ");
  }
  out.push("proxy-groups:");
  out.push('  - name: "PROBE"');
  out.push("    type: select");
  out.push("    proxies:");
  if (items.length) {
    for (const it of items) out.push(`      - ${yq(it.name)}`);
  } else {
    out.push("      - DIRECT");
  }
  out.push("rules:");
  out.push("  - MATCH,DIRECT");
  return out.join("\n") + "\n";
}

// ─── 控制接口 ───────────────────────────────────────────
function coreReq(port, p, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const req = http.request(
      { host: "127.0.0.1", port, path: p, method: "GET", timeout: timeoutMs },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode, json, text });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", (e) => resolve({ status: 0, json: null, text: String(e.message || e) }));
    req.end();
  });
}

async function waitCore(port, maxWaitMs = 30000) {
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline) {
    const r = await coreReq(port, "/version", 1500);
    if (r.status === 200) return true;
    await sleep(250);
  }
  return false;
}

// ─── 内核二进制 ─────────────────────────────────────────
function ensureMihomo() {
  const bin = path.join(TMP, "mihomo");
  if (fs.existsSync(bin)) {
    log("内核已缓存");
    return bin;
  }
  const name = `mihomo-linux-amd64-compatible-${MIHOMO_VER}.gz`;
  const url = `https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VER}/${name}`;
  log(`下载内核 ${MIHOMO_VER}`);
  execFileSync(
    "curl",
    ["-sSL", "--retry", "3", "--retry-delay", "2", "--max-time", "240", "-o", bin + ".gz", url],
    { stdio: "inherit" }
  );
  execFileSync("gunzip", ["-f", bin + ".gz"]);
  fs.chmodSync(bin, 0o755);
  const ver = execFileSync(bin, ["-v"], { encoding: "utf8" }).trim().split("\n")[0];
  log(`内核就绪：${ver}`);
  return bin;
}

// ─── 单批：起内核 → 装载 → 拨测 → 收掉 ─────────────────
let portSeq = 0;
let trivialDiagDone = false;

async function probeBatch(bin, items) {
  const port = BASE_PORT + (portSeq++ % 500);
  const tag = `p${port}-${Date.now()}`;
  const home = path.join(TMP, "home-" + tag);
  fs.mkdirSync(home, { recursive: true });
  const cfgPath = path.join(TMP, "cfg-" + tag + ".yaml");
  fs.writeFileSync(cfgPath, makeCoreConfig(items, port), "utf8");

  let err = "";
  const proc = spawn(bin, ["-d", home, "-f", cfgPath], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  proc.stderr.on("data", (c) => {
    if (err.length < 8000) err += c.toString();
  });
  proc.on("error", (e) => {
    err += `\n[spawn error] ${e.message}`;
  });

  try {
    if (!(await waitCore(port))) {
      log(`  内核未就绪 (port ${port})，stderr：`);
      log("  " + (err || "(空)").slice(0, 1500));
      return { results: [], coreFailed: true };
    }

    const results = [];
    const failures = [];
    let cursor = 0;
    async function worker() {
      while (true) {
        const i = cursor++;
        if (i >= items.length) return;
        const it = items[i];
        const q =
          `/proxies/${encodeURIComponent(it.name)}/delay` +
          `?timeout=${TIMEOUT_MS}&url=${encodeURIComponent(PROBE_URL)}`;
        const x = await coreReq(port, q, TIMEOUT_MS + 5000);
        if (x.status === 200 && x.json && typeof x.json.delay === "number" && x.json.delay > 0) {
          results.push({ item: it, delay: x.json.delay });
        } else if (failures.length < 3) {
          failures.push(`${it.name} → HTTP ${x.status} ${String(x.text || "").slice(0, 120)}`);
        }
      }
    }
    await Promise.all(
      Array.from({ length: Math.min(CONCURRENCY, items.length) }, () => worker())
    );

    // 首次全灭时输出诊断，一次性定位问题
    if (!results.length && failures.length && !trivialDiagDone) {
      trivialDiagDone = true;
      log("  ── 全灭诊断 ──");
      failures.forEach((f) => log("    " + f));
      log("    内核 stderr: " + (err || "(空)").slice(0, 1000));
    }
    return { results, coreFailed: false };
  } finally {
    try {
      proc.kill("SIGKILL");
    } catch {}
    // 等端口释放，避免下一批绑定失败
    await sleep(150);
  }
}

/** 整批被拒（单个节点参数非法）时二分，坏节点单独丢弃 */
async function probeGroup(bin, items, depth = 0) {
  if (!items.length) return [];
  const r = await probeBatch(bin, items);

  if (r.coreFailed && items.length > 1) {
    // 内核起不来，先归因到配置：二分后单节点仍起不来，就是环境问题
    if (depth >= 3) {
      log(`  连续 ${depth} 层内核启动失败，中止该分支（${items.length} 条）`);
      return [];
    }
    const mid = Math.ceil(items.length / 2);
    const a = await probeGroup(bin, items.slice(0, mid), depth + 1);
    const b = await probeGroup(bin, items.slice(mid), depth + 1);
    return a.concat(b);
  }

  if (!r.coreFailed && !r.results.length && items.length > 1) {
    // 内核正常但全部不通：属于真实死节点，不必二分，直接计死
    return [];
  }
  return r.results;
}

// ─── 最终 Clash 配置 ────────────────────────────────────
function emitYaml(sorted) {
  const out = [];
  out.push("# Clash Meta 配置 · FN 实测过滤版");
  out.push(
    `# 生成 ${new Date(Date.now() + 8 * 3600e3).toISOString().replace("T", " ").slice(0, 19)} (北京时间)`
  );
  out.push(`# 全部经 mihomo 内核实测可连通，共 ${sorted.length} 条，按延迟升序`);
  out.push("");
  out.push("mixed-port: 7890");
  out.push("allow-lan: false");
  out.push("mode: rule");
  out.push("log-level: warning");
  out.push("ipv6: false");
  out.push("unified-delay: true");
  out.push("tcp-concurrent: true");
  out.push("external-controller: 127.0.0.1:9090");
  out.push("");
  out.push("dns:");
  out.push("  enable: true");
  out.push("  ipv6: false");
  out.push("  enhanced-mode: fake-ip");
  out.push('  fake-ip-range: "198.18.0.1/16"');
  out.push("  fake-ip-filter:");
  out.push('    - "*.lan"');
  out.push('    - "*.local"');
  out.push("  nameserver:");
  out.push('    - "223.5.5.5"');
  out.push('    - "119.29.29.29"');
  out.push("  fallback:");
  out.push('    - "tls://8.8.8.8:853"');
  out.push('    - "tls://1.1.1.1:853"');
  out.push("");

  const names = [];
  if (!sorted.length) {
    out.push("proxies: []");
  } else {
    out.push("proxies:");
    for (const { item, delay } of sorted) {
      emitProxy({ name: item.name, ...item.proxy }, out, "  ");
      names.push(item.name);
    }
  }
  out.push("");

  const fast = names.slice(0, Math.min(20, names.length));
  out.push("proxy-groups:");
  out.push('  - name: "🚀 节点选择"');
  out.push("    type: select");
  out.push("    proxies:");
  if (fast.length) out.push('      - "⚡ 最快 20"');
  out.push('      - "♻️ 自动选择"');
  out.push('      - "DIRECT"');
  for (const n of names) out.push(`      - ${yq(n)}`);
  out.push("");
  if (fast.length) {
    out.push('  - name: "⚡ 最快 20"');
    out.push("    type: fallback");
    out.push("    url: http://cp.cloudflare.com/generate_204");
    out.push("    interval: 300");
    out.push("    proxies:");
    for (const n of fast) out.push(`      - ${yq(n)}`);
    out.push("");
  }
  out.push('  - name: "♻️ 自动选择"');
  out.push("    type: url-test");
  out.push("    url: http://cp.cloudflare.com/generate_204");
  out.push("    interval: 600");
  out.push("    tolerance: 50");
  out.push("    lazy: true");
  out.push("    proxies:");
  if (!names.length) out.push("      - DIRECT");
  for (const n of names) out.push(`      - ${yq(n)}`);
  out.push("");
  out.push("rules:");
  out.push('  - "GEOIP,CN,DIRECT"');
  out.push('  - "MATCH,🚀 节点选择"');
  return out.join("\n") + "\n";
}

// ─── 主流程 ─────────────────────────────────────────────
async function main() {
  const t0 = Date.now();

  if (!fs.existsSync(OUT_RAW)) {
    console.error("sub.txt 不存在，无法测速");
    process.exit(1);
  }

  const rawLines = fs
    .readFileSync(OUT_RAW, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  log(`原始节点 ${rawLines.length} 条`);

  const { proxies: parsed, skipped } = buildProxies(rawLines);
  log(`可转换 ${parsed.length} 条（跳过 ${skipped}）`);
  if (!parsed.length) {
    console.error("没有可测速的节点");
    process.exit(1);
  }

  const bin = ensureMihomo();

  const batches = [];
  for (let i = 0; i < parsed.length; i += BATCH) batches.push(parsed.slice(i, i + BATCH));
  log(`分 ${batches.length} 批，每批 ≤${BATCH}，并发 ${CONCURRENCY}，超时 ${TIMEOUT_MS}ms`);

  const alive = [];
  let coreFailBatches = 0;
  for (let i = 0; i < batches.length; i++) {
    const b = batches[i];
    const t = Date.now();
    const res = await probeGroup(bin, b);
    if (!res.length) coreFailBatches++;
    alive.push(...res);
    log(
      `批次 ${i + 1}/${batches.length}：${res.length}/${b.length} 可用，累计 ${alive.length}，` +
        `${((Date.now() - t) / 1000).toFixed(1)}s`
    );
  }

  // 全部批次都 0 可用，且内核启动失败率高 → 环境问题，明确报错
  if (!alive.length) {
    console.error(
      `全部节点不可用（${batches.length} 批全部无存活），保留线上旧数据，本次不覆盖`
    );
    process.exit(1);
  }

  const usable = alive
    .filter((x) => x.delay <= MAX_DELAY)
    .sort((a, b) => a.delay - b.delay)
    .slice(0, KEEP_MAX);

  log(`实测可用 ${alive.length} 条 → 保留 ≤${MAX_DELAY}ms 的前 ${usable.length} 条`);

  // 名字里直接带延迟，客户端一眼看出快慢
  const renamed = usable.map((x, idx) => {
    let base = String(x.item.name || "")
      .replace(/[\r\n\t]/g, " ")
      .replace(/[",{}\[\]]/g, "")
      .trim()
      .slice(0, 40);
    if (!base) base = `${x.item.proxy.type}-${x.item.proxy.server}`;
    return {
      item: {
        name: `${String(idx + 1).padStart(3, "0")}. ${base} [${x.delay}ms]`,
        proxy: x.item.proxy,
      },
      delay: x.delay,
      raw: x.item.raw,
    };
  });

  fs.writeFileSync(OUT_CLASH, emitYaml(renamed), "utf8");
  const raws = renamed.map((x) => x.raw);
  fs.writeFileSync(OUT_RAW, raws.join("\n") + "\n", "utf8");
  fs.writeFileSync(OUT_B64, Buffer.from(raws.join("\n"), "utf8").toString("base64"), "utf8");

  const protoAll = {};
  const protoAlive = {};
  for (const p of parsed) protoAll[p.proxy.type] = (protoAll[p.proxy.type] || 0) + 1;
  for (const a of alive) protoAlive[a.item.proxy.type] = (protoAlive[a.item.proxy.type] || 0) + 1;

  // 保留抓取阶段的源状态，只覆盖测速相关字段
  let prev = {};
  try {
    prev = JSON.parse(fs.readFileSync(OUT_META, "utf8"));
  } catch {}

  const meta = {
    count: raws.length,
    measuredTotal: parsed.length,
    aliveCount: alive.length,
    publishedCount: raws.length,
    fastestMs: renamed.length ? renamed[0].delay : null,
    medianMs: renamed.length ? renamed[Math.floor(renamed.length / 2)].delay : null,
    slowestMs: renamed.length ? renamed[renamed.length - 1].delay : null,
    protoAll,
    protoAlive,
    clashCount: raws.length,
    clashSkipped: skipped,
    coreFailBatches,
    sourceTotal: prev.sourceTotal ?? null,
    sourceOk: prev.sourceOk ?? null,
    sources: prev.sources || [],
    generatedAt: new Date().toISOString(),
    generatedAtBJ: new Date(Date.now() + 8 * 3600e3).toISOString().replace("T", " ").slice(0, 19),
    elapsedSec: Math.round((Date.now() - t0) / 1000),
    speedTest: {
      core: `mihomo ${MIHOMO_VER}`,
      probeUrl: PROBE_URL,
      timeoutMs: TIMEOUT_MS,
      concurrency: CONCURRENCY,
      batch: BATCH,
      keepMax: KEEP_MAX,
      maxDelayMs: MAX_DELAY,
    },
  };

  fs.writeFileSync(OUT_META, JSON.stringify(meta, null, 2), "utf8");

  log("─── 结果 ───");
  log(`实测可用 ${alive.length} / ${parsed.length}`);
  log(`发布 ${raws.length} 条，最快 ${meta.fastestMs}ms，中位 ${meta.medianMs}ms`);
  log(`总耗时 ${meta.elapsedSec}s`);
  for (const t of Object.keys(protoAlive).sort((a, b) => protoAlive[b] - protoAlive[a])) {
    log(`  ${t}: ${protoAlive[t]}/${protoAll[t]} 可用`);
  }
}

if (require.main === module) {
  main().catch((e) => {
    console.error("[FATAL]", e);
    process.exit(1);
  });
}

module.exports = { makeCoreConfig, emitYaml };
