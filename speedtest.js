/**
 * FN 节点测速过滤（在 GitHub Actions 中运行）
 *
 * 工作方式：
 *   1. 下载 mihomo 内核（Clash Meta 官方二进制）
 *   2. 把 sub.txt 里的节点分批喂给 mihomo，用 `/proxies/{name}/delay` 接口
 *      逐个实测——即真实建立代理连接并访问 generate_204，而不是 TCP 探活
 *   3. 只保留实测通过的节点，按延迟升序写回 clash.yaml / sub.txt / sub.base64.txt
 *   4. meta.json 记录原始条数、存活条数、各协议存活率
 *
 * 关键设计：
 *   · 分批（默认 400/批）是为了避免 1 万多个 proxy 一次加载把内核压垮，
 *     同时让单批配置非法时只影响这一批
 *   · 测速并发（默认 80）与单节点超时（默认 2500ms）直接决定总耗时，
 *     可通过环境变量调整
 *   · 存活节点数为 0 时判定失败退出，绝不覆盖线上产物
 */

const fs = require("fs");
const path = require("path");
const os = require("os");
const http = require("http");
const { execFileSync, spawn } = require("child_process");
const { buildProxies } = require("./clash");

const ROOT = __dirname;
const IN_RAW = path.join(ROOT, "sub.txt");
const OUT_RAW = path.join(ROOT, "sub.txt");
const OUT_B64 = path.join(ROOT, "sub.base64.txt");
const OUT_CLASH = path.join(ROOT, "clash.yaml");
const OUT_META = path.join(ROOT, "meta.json");

// ─── 可调参数 ───────────────────────────────────────────
const MIHOMO_VER = process.env.MIHOMO_VERSION || "v1.19.34";
const BATCH = Math.max(50, Number(process.env.SPEED_BATCH || 400));
const CONCURRENCY = Math.max(1, Number(process.env.SPEED_CONCURRENCY || 80));
const TIMEOUT_MS = Math.max(800, Number(process.env.SPEED_TIMEOUT || 2500));
const PROBE_URL = process.env.SPEED_URL || "http://cp.cloudflare.com/generate_204";
const KEEP_MAX = Math.max(1, Number(process.env.SPEED_KEEP_MAX || 300));
const MAX_DELAY = Math.max(100, Number(process.env.SPEED_MAX_DELAY || 3000));
const CORE_PORT = 19090;

const TMP = path.join(os.tmpdir(), "fn-speed");
fs.mkdirSync(TMP, { recursive: true });

function log(msg) {
  console.log(`[${new Date().toISOString().slice(11, 19)}] ${msg}`);
}

// ─── 1. 准备内核 ────────────────────────────────────────
function ensureMihomo() {
  const bin = path.join(TMP, "mihomo");
  if (fs.existsSync(bin)) {
    log(`内核已存在 ${bin}`);
    return bin;
  }
  const name = `mihomo-linux-amd64-compatible-${MIHOMO_VER}.gz`;
  const url = `https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VER}/${name}`;
  log(`下载内核 ${url}`);
  execFileSync("curl", ["-sSL", "--retry", "3", "--max-time", "180", "-o", bin + ".gz", url], {
    stdio: "inherit",
  });
  execFileSync("gunzip", ["-f", bin + ".gz"]);
  fs.chmodSync(bin, 0o755);
  const ver = execFileSync(bin, ["-v"], { encoding: "utf8" }).trim().split("\n")[0];
  log(`内核就绪：${ver}`);
  return bin;
}

// ─── 2. HTTP 调用内核控制接口 ──────────────────────────
function coreGet(p, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const req = http.request(
      { host: "127.0.0.1", port: CORE_PORT, path: p, method: "GET", timeout: timeoutMs },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let body = null;
          try {
            body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch {}
          resolve({ status: res.statusCode, body });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", () => resolve({ status: 0, body: null }));
    req.end();
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitCore(maxWaitMs = 20000) {
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline) {
    const r = await coreGet("/version", 1500);
    if (r.status === 200) return true;
    await sleep(250);
  }
  return false;
}

// ─── 3. 单批测速 ────────────────────────────────────────
function makeBatchConfig(proxies) {
  // 只给内核最精简的配置：不需要任何入站口，delay 测试会直接 dial 该 proxy
  const lines = [
    "mixed-port: 17890",
    "allow-lan: false",
    "mode: rule",
    "log-level: silent",
    "ipv6: false",
    `external-controller: 127.0.0.1:${CORE_PORT}`,
    "proxies:",
  ];
  for (const p of proxies) {
    const ks = Object.keys(p);
    for (let i = 0; i < ks.length; i++) {
      const k = ks[i];
      const v = p[k];
      const pad = i === 0 ? "  - " : "    ";
      if (v === null || v === undefined) continue;
      if (typeof v === "boolean" || typeof v === "number") {
        lines.push(`${pad}${k}: ${v}`);
      } else if (typeof v === "string") {
        lines.push(`${pad}${k}: ${JSON.stringify(v)}`);
      } else if (Array.isArray(v)) {
        lines.push(`${pad}${k}:`);
        for (const x of v) lines.push(`${pad}  - ${JSON.stringify(String(x))}`);
      } else {
        lines.push(`${pad}${k}:`);
        for (const kk of Object.keys(v)) {
          const vv = v[kk];
          const sub = `${pad}  `;
          if (vv !== null && typeof vv === "object" && !Array.isArray(vv)) {
            lines.push(`${sub}${kk}:`);
            for (const k3 of Object.keys(vv)) {
              lines.push(`${sub}  ${k3}: ${JSON.stringify(String(vv[k3]))}`);
            }
          } else if (Array.isArray(vv)) {
            lines.push(`${sub}${kk}:`);
            for (const x of vv) lines.push(`${sub}  - ${JSON.stringify(String(x))}`);
          } else if (typeof vv === "number" || typeof vv === "boolean") {
            lines.push(`${sub}${kk}: ${vv}`);
          } else {
            lines.push(`${sub}${kk}: ${JSON.stringify(String(vv))}`);
          }
        }
      }
    }
  }
  lines.push("proxy-groups: []");
  lines.push("rules:");
  lines.push("  - MATCH,DIRECT");
  return lines.join("\n") + "\n";
}

async function testBatch(bin, items, batchIndex) {
  const cfgPath = path.join(TMP, `cfg-${batchIndex}.yaml`);
  fs.writeFileSync(cfgPath, makeBatchConfig(items.map((x) => x.proxy)), "utf8");

  const proc = spawn(bin, ["-d", path.join(TMP, `d-${batchIndex}`), "-f", cfgPath], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  proc.stderr.on("data", (c) => {
    if (stderr.length < 4000) stderr += c.toString();
  });

  try {
    if (!(await waitCore())) {
      log(`批次 ${batchIndex} 内核未就绪，整批判不可用`);
      return [];
    }

    const results = [];
    let cursor = 0;
    async function worker() {
      while (true) {
        const i = cursor++;
        if (i >= items.length) return;
        const it = items[i];
        const q = `/proxies/${encodeURIComponent(it.name)}/delay?timeout=${TIMEOUT_MS}&url=${encodeURIComponent(PROBE_URL)}`;
        const r = await coreGet(q, TIMEOUT_MS + 4000);
        if (r.status === 200 && r.body && typeof r.body.delay === "number" && r.body.delay > 0) {
          results.push({ item: it, delay: r.body.delay });
        }
      }
    }
    await Promise.all(
      Array.from({ length: Math.min(CONCURRENCY, items.length) }, () => worker())
    );
    return results;
  } catch (e) {
    log(`批次 ${batchIndex} 异常：${e.message}`);
    return [];
  } finally {
    try {
      proc.kill("SIGKILL");
    } catch {}
    await sleep(120);
  }
}

// ─── 4. 输出 ────────────────────────────────────────────
function yq(s) {
  return JSON.stringify(String(s));
}

function emitYaml(sorted) {
  const out = [];
  out.push("# Clash Meta 配置 · FN 实测过滤版");
  out.push(`# 生成 ${new Date(Date.now() + 8 * 3600e3).toISOString().replace("T", " ").slice(0, 19)} (北京时间)`);
  out.push(`# 实测可用 ${sorted.length} 条（按延迟升序，方括号内为实测延迟）`);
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
  out.push("proxies:");

  const names = [];
  for (const { item, delay } of sorted) {
    const p = { name: item.name, ...item.proxy };
    const ks = Object.keys(p);
    for (let i = 0; i < ks.length; i++) {
      const k = ks[i];
      const v = p[k];
      if (v === null || v === undefined) continue;
      const pad = i === 0 ? "  - " : "    ";
      if (typeof v === "boolean" || typeof v === "number") {
        out.push(`${pad}${k}: ${v}`);
      } else if (typeof v === "string") {
        out.push(`${pad}${k}: ${yq(v)}`);
      } else if (Array.isArray(v)) {
        out.push(`${pad}${k}: [${v.map((x) => yq(x)).join(", ")}]`);
      } else {
        out.push(`${pad}${k}:`);
        for (const kk of Object.keys(v)) {
          const vv = v[kk];
          if (vv !== null && typeof vv === "object" && !Array.isArray(vv)) {
            out.push(`${pad}  ${kk}:`);
            for (const k3 of Object.keys(vv)) {
              out.push(`${pad}    ${k3}: ${yq(vv[k3])}`);
            }
          } else if (Array.isArray(vv)) {
            out.push(`${pad}  ${kk}: [${vv.map((x) => yq(x)).join(", ")}]`);
          } else if (typeof vv === "number" || typeof vv === "boolean") {
            out.push(`${pad}  ${kk}: ${vv}`);
          } else {
            out.push(`${pad}  ${kk}: ${yq(vv)}`);
          }
        }
      }
    }
    names.push(item.name);
  }
  out.push("");

  const fast = names.slice(0, Math.min(20, names.length));
  out.push("proxy-groups:");
  out.push('  - name: "🚀 节点选择"');
  out.push("    type: select");
  out.push("    proxies:");
  out.push('      - "⚡ 最快 20"');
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
  for (const n of names) out.push(`      - ${yq(n)}`);
  out.push("");
  out.push("rules:");
  out.push('  - "GEOIP,CN,DIRECT"');
  out.push('  - "MATCH,🚀 节点选择"');
  return out.join("\n") + "\n";
}

// ─── 5. 主流程 ──────────────────────────────────────────
async function main() {
  const t0 = Date.now();
  if (!fs.existsSync(IN_RAW)) {
    console.error("sub.txt 不存在，无法测速");
    process.exit(1);
  }

  const rawLines = fs
    .readFileSync(IN_RAW, "utf8")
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

  // 分批
  const batches = [];
  for (let i = 0; i < parsed.length; i += BATCH) batches.push(parsed.slice(i, i + BATCH));
  log(`分 ${batches.length} 批，每批 ≤${BATCH}，并发 ${CONCURRENCY}，超时 ${TIMEOUT_MS}ms`);

  const alive = [];
  for (let i = 0; i < batches.length; i++) {
    const b = batches[i];
    const t = Date.now();
    const res = await testBatch(bin, b, i);
    alive.push(...res);
    log(
      `批次 ${i + 1}/${batches.length}：${res.length}/${b.length} 可用，累计 ${alive.length}，` +
        `${((Date.now() - t) / 1000).toFixed(1)}s`
    );
  }

  if (!alive.length) {
    console.error("全部节点测速失败，保留线上旧数据，本次不覆盖");
    process.exit(1);
  }

  // 过滤 + 排序
  const usable = alive
    .filter((x) => x.delay <= MAX_DELAY)
    .sort((a, b) => a.delay - b.delay)
    .slice(0, KEEP_MAX);

  log(`可用 ${alive.length} 条 → 保留延迟 ≤${MAX_DELAY}ms 的前 ${usable.length} 条`);

  // 重命名为「原名 [延迟]」，让用户一眼看出快的
  const renamed = usable.map((x, idx) => {
    let base = String(x.item.name || "")
      .replace(/[\r\n\t]/g, " ")
      .replace(/[",{}\[\]]/g, "")
      .trim()
      .slice(0, 42);
    if (!base) base = `${x.item.proxy.type}-${x.item.proxy.server}`;
    return {
      item: { name: `${String(idx + 1).padStart(3, "0")}. ${base} [${x.delay}ms]`, proxy: x.item.proxy },
      delay: x.delay,
      raw: x.item.raw,
    };
  });

  // 写产物
  fs.writeFileSync(OUT_CLASH, emitYaml(renamed), "utf8");

  const raws = renamed.map((x) => x.raw);
  fs.writeFileSync(OUT_RAW, raws.join("\n") + "\n", "utf8");
  fs.writeFileSync(OUT_B64, Buffer.from(raws.join("\n"), "utf8").toString("base64"), "utf8");

  // 统计
  const protoAlive = {};
  const protoAll = {};
  for (const p of parsed) {
    const t = p.proxy.type;
    protoAll[t] = (protoAll[t] || 0) + 1;
  }
  for (const a of alive) {
    const t = a.item.proxy.type;
    protoAlive[t] = (protoAlive[t] || 0) + 1;
  }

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

module.exports = { makeBatchConfig, emitYaml };


