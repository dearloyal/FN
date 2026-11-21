/**
 * FN 节点测速过滤 · 两阶段漏斗
 *
 * 为什么要漏斗：一万多条节点全部真实拨测，在 GitHub Actions 上要跑 40 分钟，
 * 而且绝大部分是死节点，白烧时间。所以先用 TCP 探活把范围压下来。
 *
 * 阶段 1 · TCP 探活（廉价）
 *   直接对 server:port 建 TCP 连接，500 并发，1.2 秒超时。
 *   这一步只能证明"端口开着"，不能证明代理能用，但足以剔除 80% 以上的死节点。
 *
 * 阶段 2 · mihomo 真实拨测（准确）
 *   只对阶段 1 存活的节点真实建立代理连接、访问 generate_204。
 *   这一步才是"能不能上外网"的判定，并按实测延迟排序。
 *
 * 阶段 3 · 发布
 *   取最快 N 条（默认 50），名字里直接写延迟，用户装进去就是能用的。
 *
 * 若阶段 2 存活数低于下限（默认 30），自动回退到"全量真实拨测"的部分批次，
 * 保证不会因为探活误杀而给出一个空订阅。
 */

const fs = require("fs");
const path = require("path");
const os = require("os");
const net = require("net");
const http = require("http");
const { execFileSync, spawn } = require("child_process");
const { buildProxies } = require("./clash");

const ROOT = __dirname;
const OUT_RAW = path.join(ROOT, "sub.txt");
const OUT_B64 = path.join(ROOT, "sub.base64.txt");
const OUT_CLASH = path.join(ROOT, "clash.yaml");
const OUT_META = path.join(ROOT, "meta.json");

// ─── 参数 ───────────────────────────────────────────────
const MIHOMO_VER = process.env.MIHOMO_VERSION || "v1.19.34";

// 阶段 1：TCP 探活
const TCP_CONCURRENCY = Number(process.env.TCP_CONCURRENCY || 500);
const TCP_TIMEOUT = Number(process.env.TCP_TIMEOUT || 1200);

// 阶段 2：真实拨测
const PROBE_CONCURRENCY = Number(process.env.PROBE_CONCURRENCY || 300);
const PROBE_TIMEOUT = Number(process.env.PROBE_TIMEOUT || 1800);
const PROBE_URL = process.env.PROBE_URL || "http://cp.cloudflare.com/generate_204";
const PROBE_BATCH = Number(process.env.PROBE_BATCH || 800);

// 阶段 3：发布
const PUBLISH_COUNT = Number(process.env.PUBLISH_COUNT || 50);
const MAX_DELAY = Number(process.env.MAX_DELAY_MS || 3000);
// 跨境物理延迟下限：低于此值说明节点就在测速机（美国）旁边，国内用不了
const MIN_DELAY = Number(process.env.MIN_DELAY_MS || 30);
// 同一来源（凭证相同）最多保留几条，防止整个订阅被单源拖垮
const MAX_PER_CRED = Number(process.env.MAX_PER_CRED || 3);
// 优先地区关键字（节点名里出现即加分）
const PREFER_REGIONS = (process.env.PREFER_REGIONS ||
  "JP,Japan,日本,Japan,SG,Singapore,新加坡,KR,Korea,Korea,韩国,韩国,HK,Hong,Kong,香港,香港,TW,Taiwan,台湾,台湾,CN,China")
  .split(",")
  .map((x) => x.trim())
  .filter(Boolean);
// 排除地区：美加节点离 runner 近、延迟低，但国内用不了
const BLOCK_REGIONS = (process.env.BLOCK_REGIONS || "US,United States,美国,CA,Canada,加拿大")
  .split(",")
  .map((x) => x.trim())
  .filter(Boolean);
const MIN_ALIVE = Number(process.env.MIN_ALIVE || 30);
// 拨测提前停止阈值：攒够这么多可用节点就不再测后续批次（大幅压缩耗时）
const PROBE_TARGET = Number(process.env.PROBE_TARGET || 220);
// 同一端点（协议+地址+端口+凭证）只保留一条，避免同一节点换个名字重复出现
function endpointKey(p) {
  return [p.type, p.server, p.port, p.password || p.uuid || ""].join("|").toLowerCase();
}
// 地区打分：优先亚洲，排除美加，未知居中
function regionScoreOf(name) {
  const n = String(name || "").toUpperCase();
  for (const r of PREFER_REGIONS) if (n.includes(r.toUpperCase())) return 10;
  for (const r of BLOCK_REGIONS) if (n.includes(r.toUpperCase())) return -10;
  return 0;
}

const BASE_PORT = Number(process.env.CORE_BASE_PORT || 19100)
const TMP = path.join(os.tmpdir(), "fn-speed");
fs.mkdirSync(TMP, { recursive: true });

const t0 = Date.now();
function log(m) {
  console.log(`[${new Date().toISOString().slice(11, 19)}] [${((Date.now() - t0) / 1000).toFixed(0)}s] ${m}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ─── YAML 输出 ──────────────────────────────────────────
const yq = (s) => JSON.stringify(String(s));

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
      const inline = "[" + v.map(yq).join(", ") + "]";
      if (inline.length < 200) out.push(`${head}${k}: ${inline}`);
      else {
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
          out.push(`${sub}${kk}: [${vv.map(yq).join(", ")}]`);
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
  if (!items.length) out.push("proxies: []");
  else {
    out.push("proxies:");
    for (const it of items) emitProxy({ name: it.name, ...it.proxy }, out, "  ");
  }
  out.push("proxy-groups:");
  out.push('  - name: "PROBE"');
  out.push("    type: select");
  out.push("    proxies:");
  if (items.length) for (const it of items) out.push(`      - ${yq(it.name)}`);
  else out.push("      - DIRECT");
  out.push("rules:");
  out.push("  - MATCH,DIRECT");
  return out.join("\n") + "\n";
}

// ─── 阶段 1：TCP 探活 ───────────────────────────────────
function tcpProbe(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      try {
        sock.destroy();
      } catch {}
      resolve(ok);
    };
    sock.setTimeout(timeoutMs);
    sock.once("connect", () => finish(true));
    sock.once("timeout", () => finish(false));
    sock.once("error", () => finish(false));
    try {
      sock.connect(port, host);
    } catch {
      finish(false);
    }
  });
}

async function stage1(items) {
  const alive = [];
  let cursor = 0;
  let done = 0;
  const total = items.length;

  async function worker() {
    while (true) {
      const i = cursor++;
      if (i >= total) return;
      const it = items[i];
      const ok = await tcpProbe(it.proxy.server, it.proxy.port, TCP_TIMEOUT);
      if (ok) alive.push(it);
      if (++done % 1000 === 0) {
        log(`  探活进度 ${done}/${total}，存活 ${alive.length}`);
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(TCP_CONCURRENCY, total) }, () => worker()));
  return alive;
}

// ─── 阶段 2：mihomo 真实拨测 ────────────────────────────
function coreGet(port, p, timeoutMs) {
  return new Promise((resolve) => {
    const req = http.request(
      { host: "127.0.0.1", port, path: p, method: "GET", timeout: timeoutMs },
      (res) => {
        const c = [];
        res.on("data", (x) => c.push(x));
        res.on("end", () => {
          const text = Buffer.concat(c).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode, json, text });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", () => resolve({ status: 0, json: null, text: "" }));
    req.end();
  });
}

async function waitCore(port, maxMs = 25000) {
  const end = Date.now() + maxMs;
  while (Date.now() < end) {
    const r = await coreGet(port, "/version", 1200);
    if (r.status === 200) return true;
    await sleep(200);
  }
  return false;
}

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
  log(`内核就绪：${execFileSync(bin, ["-v"], { encoding: "utf8" }).trim().split("\n")[0]}`);
  return bin;
}

let portSeq = 0;

async function probeBatch(bin, items) {
  const port = BASE_PORT + (portSeq++ % 400);
  const tag = `p${port}-${portSeq}`;
  const home = path.join(TMP, "h-" + tag);
  fs.mkdirSync(home, { recursive: true });
  const cfg = path.join(TMP, "c-" + tag + ".yaml");
  fs.writeFileSync(cfg, makeCoreConfig(items, port), "utf8");

  let err = "";
  const proc = spawn(bin, ["-d", home, "-f", cfg], { stdio: ["ignore", "ignore", "pipe"] });
  proc.stderr.on("data", (c) => {
    if (err.length < 6000) err += c.toString();
  });

  try {
    if (!(await waitCore(port))) {
      log(`  内核启动失败（端口 ${port}）：${(err || "(无输出)").slice(0, 600)}`);
      return null; // null = 内核问题，交给调用方二分
    }

    const results = [];
    let cursor = 0;
    async function worker() {
      while (true) {
        const i = cursor++;
        if (i >= items.length) return;
        const it = items[i];
        const q =
          `/proxies/${encodeURIComponent(it.name)}/delay` +
          `?timeout=${PROBE_TIMEOUT}&url=${encodeURIComponent(PROBE_URL)}`;
        const r = await coreGet(port, q, PROBE_TIMEOUT + 4000);
        if (r.status === 200 && r.json && typeof r.json.delay === "number" && r.json.delay > 0) {
          results.push({ item: it, delay: r.json.delay });
        }
      }
    }
    await Promise.all(
      Array.from({ length: Math.min(PROBE_CONCURRENCY, items.length) }, () => worker())
    );
    return results;
  } finally {
    try {
      proc.kill("SIGKILL");
    } catch {}
    await sleep(100);
  }
}

async function stage2(bin, items, depth = 0) {
  if (!items.length) return [];
  const r = await probeBatch(bin, items);

  if (r === null) {
    // 内核起不来：二分定位坏配置
    if (items.length === 1 || depth >= 4) return [];
    const mid = Math.ceil(items.length / 2);
    const a = await stage2(bin, items.slice(0, mid), depth + 1);
    const b = await stage2(bin, items.slice(mid), depth + 1);
    return a.concat(b);
  }
  return r;
}

// ─── 最终配置 ───────────────────────────────────────────
function emitYaml(list) {
  const o = [];
  o.push("# Clash Meta · FN 实测可用节点");
  o.push(`# ${new Date(Date.now() + 8 * 3600e3).toISOString().replace("T", " ").slice(0, 19)} 北京时间`);
  o.push(`# 共 ${list.length} 条，全部经内核实测可连通，按延迟升序编号`);
  o.push("");
  o.push("mixed-port: 7890");
  o.push("allow-lan: false");
  o.push("mode: rule");
  o.push("log-level: warning");
  o.push("ipv6: false");
  o.push("unified-delay: true");
  o.push("tcp-concurrent: true");
  o.push("external-controller: 127.0.0.1:9090");
  o.push("");
  o.push("dns:");
  o.push("  enable: true");
  o.push("  ipv6: false");
  o.push("  enhanced-mode: fake-ip");
  o.push('  fake-ip-range: "198.18.0.1/16"');
  o.push("  fake-ip-filter:");
  o.push('    - "*.lan"');
  o.push('    - "*.local"');
  o.push("  nameserver:");
  o.push('    - "223.5.5.5"');
  o.push('    - "119.29.29.29"');
  o.push("");

  const names = [];
  if (!list.length) o.push("proxies: []");
  else {
    o.push("proxies:");
    for (const { item } of list) {
      emitProxy({ name: item.name, ...item.proxy }, o, "  ");
      names.push(item.name);
    }
  }
  o.push("");

  const fastest = names.slice(0, Math.min(10, names.length));
  o.push("proxy-groups:");
  o.push('  - name: "🚀 节点选择"');
  o.push("    type: select");
  o.push("    proxies:");
  if (fastest.length) o.push('      - "⚡ 最快 10"');
  o.push('      - "♻️ 自动选择"');
  o.push('      - "DIRECT"');
  for (const n of names) o.push(`      - ${yq(n)}`);
  o.push("");
  if (fastest.length) {
    o.push('  - name: "⚡ 最快 10"');
    o.push("    type: fallback");
    o.push("    url: http://cp.cloudflare.com/generate_204");
    o.push("    interval: 300");
    o.push("    proxies:");
    for (const n of fastest) o.push(`      - ${yq(n)}`);
    o.push("");
  }
  o.push('  - name: "♻️ 自动选择"');
  o.push("    type: url-test");
  o.push("    url: http://cp.cloudflare.com/generate_204");
  o.push("    interval: 600");
  o.push("    tolerance: 50");
  o.push("    lazy: true");
  o.push("    proxies:");
  if (!names.length) o.push("      - DIRECT");
  for (const n of names) o.push(`      - ${yq(n)}`);
  o.push("");
  o.push("rules:");
  o.push('  - "GEOIP,CN,DIRECT"');
  o.push('  - "MATCH,🚀 节点选择"');
  return o.join("\n") + "\n";
}

// ─── 主流程 ─────────────────────────────────────────────
async function main() {
  if (!fs.existsSync(OUT_RAW)) {
    console.error("sub.txt 不存在");
    process.exit(1);
  }

  const lines = fs
    .readFileSync(OUT_RAW, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  log(`原始节点 ${lines.length}`);

  const { proxies: parsedRaw, skipped } = buildProxies(lines);

  // 端点去重：同一协议+地址+端口+凭证只留一条
  const seenEp = new Set();
  const parsed = [];
  for (const p of parsedRaw) {
    const k = endpointKey(p.proxy);
    if (seenEp.has(k)) continue;
    seenEp.add(k);
    parsed.push(p);
  }
  // 按地区排序：亚洲节点先进队列，拨测就能最早攒够目标并提前停止
  parsed.sort((a, b) => regionScoreOf(b.name) - regionScoreOf(a.name));

  log(`可解析 ${parsedRaw.length}（端点去重后 ${parsed.length}，跳过 ${skipped}）`);
  if (!parsed.length) process.exit(1);

  // ── 阶段 1 ──
  log(`阶段 1 · TCP 探活（并发 ${TCP_CONCURRENCY}，超时 ${TCP_TIMEOUT}ms）`);
  const t1 = Date.now();
  const tcpAlive = await stage1(parsed);
  log(`阶段 1 完成：${tcpAlive.length}/${parsed.length} 端口可达，${((Date.now() - t1) / 1000).toFixed(0)}s`);

  if (!tcpAlive.length) {
    console.error("TCP 探活全灭，疑似 runner 网络异常，保留旧数据");
    process.exit(1);
  }

  // ── 阶段 2 ──
  const bin = ensureMihomo();
  // 按地区重排：亚洲优先入测，能最早攒够 PROBE_TARGET 提前收工
  const candidates = [...tcpAlive].sort(
    (a, b) => regionScoreOf(b.name) - regionScoreOf(a.name)
  );
  log(`阶段 2 · 真实拨测 ${candidates.length} 条（并发 ${PROBE_CONCURRENCY}，超时 ${PROBE_TIMEOUT}ms，目标 ${PROBE_TARGET}）`);
  const t2 = Date.now();

  const batches = [];
  for (let i = 0; i < candidates.length; i += PROBE_BATCH) {
    batches.push(candidates.slice(i, i + PROBE_BATCH));
  }

  let alive = [];
  for (let i = 0; i < batches.length; i++) {
    const res = await stage2(bin, batches[i]);
    alive.push(...res);
    log(`  批次 ${i + 1}/${batches.length}：${res.length}/${batches[i].length} 可用，累计 ${alive.length}`);
    if (alive.length >= PROBE_TARGET) {
      log(`  已达目标 ${PROBE_TARGET} 条，跳过剩余 ${batches.length - i - 1} 批（省时）`);
      break;
    }
  }

  // 回退：探活误杀导致太少时，对原始列表做抽样真实拨测补量
  if (alive.length < MIN_ALIVE) {
    log(`实测仅 ${alive.length} 条（低于 ${MIN_ALIVE}），启动回退补测`);
    const seen = new Set(alive.map((x) => x.item.name));
    const rest = parsed.filter((p) => !seen.has(p.name)).slice(0, 3000);
    log(`  回退补测 ${rest.length} 条`);
    const reBatches = [];
    for (let i = 0; i < rest.length; i += PROBE_BATCH) reBatches.push(rest.slice(i, i + PROBE_BATCH));
    for (let i = 0; i < reBatches.length; i++) {
      const res = await stage2(bin, reBatches[i]);
      alive.push(...res);
      log(`  补测 ${i + 1}/${reBatches.length}：+${res.length}，累计 ${alive.length}`);
      if (alive.length >= MIN_ALIVE * 3) {
        log("  已达补测目标，提前结束");
        break;
      }
    }
  }

  log(`阶段 2 完成：${alive.length} 条实测可用，${((Date.now() - t2) / 1000).toFixed(0)}s`);

  if (!alive.length) {
    console.error("真实拨测全灭，保留旧数据");
    process.exit(1);
  }

  // ── 阶段 3：多样性 + 地理优先选择 ──
  // 问题：所有节点都在 GitHub runner（美国）测速，延迟最低的永远是美加节点。
  // 但美加节点从国内连不上，用户看到的就是"全部不能用"。
  // 所以不能按延迟排序，而是：
  //   1. 排除延迟异常低（< MIN_DELAY）的节点（runner 本地/同区域）
  //   2. 排除地区在 BLOCK_REGIONS 里的节点（美加）
  //   3. 优先地区在 PREFER_REGIONS 里的节点（亚洲）
  //   4. 同一凭证最多保留 MAX_PER_CRED 条（防止单源拖垮）
  //   5. 在剩余节点中按延迟升序取前 PUBLISH_COUNT 条
  function credKey(x) {
    return ((x.item.proxy.password || x.item.proxy.uuid || "") + "").slice(0, 24) || "none";
  }
  function regionScore(x) {
    const n = String(x.item.name || "");
    for (const r of PREFER_REGIONS) if (n.includes(r)) return 10;
    for (const r of BLOCK_REGIONS) if (n.includes(r)) return -10;
    return 0;
  }

  const stage3Candidates = alive
    .filter((x) => x.delay >= MIN_DELAY && x.delay <= MAX_DELAY)
    .sort((a, b) => {
      const sa = regionScore(a);
      const sb = regionScore(b);
      if (sa !== sb) return sb - sa; // 优先地区在前
      return a.delay - b.delay;
    });

  // 同凭证限流 + 同端点去重
  const credCount = {};
  const seenFinal = new Set();
  const final = [];
  for (const x of stage3Candidates) {
    const k = credKey(x);
    if ((credCount[k] || 0) >= MAX_PER_CRED) continue;
    const ek = endpointKey(x.item.proxy);
    if (seenFinal.has(ek)) continue;
    seenFinal.add(ek);
    credCount[k] = (credCount[k] || 0) + 1;
    final.push(x);
    if (final.length >= PUBLISH_COUNT) break;
  }

  const regionDist = final.reduce((a, x) => {
    const n = String(x.item.name || "").toUpperCase();
    let r = "其他";
    for (const k of ["HK", "JP", "SG", "KR", "TW", "US", "CA"]) {
      const zh = { HK: "香港", JP: "日本", SG: "新加坡", KR: "韩国", TW: "台湾", US: "美国", CA: "加拿大" }[k];
      if (n.includes(k) || n.includes(zh)) { r = k; break; }
    }
    a[r] = (a[r] || 0) + 1;
    return a;
  }, {});

  log(`阶段 3 · 发布 ${final.length} 条（MIN_DELAY ${MIN_DELAY}ms，MAX_DELAY ${MAX_DELAY}ms，MAX_PER_CRED ${MAX_PER_CRED}）`);
  log(`  地区分布：${JSON.stringify(regionDist)}`);
  log(`  独立凭证：${Object.keys(credCount).length} 个`);

  const renamed = final.map((x, i) => {
    let base = String(x.item.name || "")
      .replace(/[\r\n\t]/g, " ")
      .replace(/[",{}\[\]]/g, "")
      .trim()
      .slice(0, 40);
    if (!base) base = `${x.item.proxy.type}-${x.item.proxy.server}`;
    return {
      item: { name: `${String(i + 1).padStart(2, "0")}. ${base} [${x.delay}ms]`, proxy: x.item.proxy },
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

  let prev = {};
  try {
    prev = JSON.parse(fs.readFileSync(OUT_META, "utf8"));
  } catch {}

  const meta = {
    count: raws.length,
    rawTotal: parsed.length,
    tcpAlive: tcpAlive.length,
    measuredAlive: alive.length,
    published: raws.length,
    fastestMs: renamed.length ? Math.min(...renamed.map((x) => x.delay)) : null,
    medianMs: renamed.length
      ? [...renamed.map((x) => x.delay)].sort((a, b) => a - b)[Math.floor(renamed.length / 2)]
      : null,
    slowestMs: renamed.length ? Math.max(...renamed.map((x) => x.delay)) : null,
    protoAll,
    protoAlive,
    clashCount: raws.length,
    clashSkipped: skipped,
    sourceTotal: prev.sourceTotal ?? null,
    sourceOk: prev.sourceOk ?? null,
    sources: prev.sources || [],
    generatedAt: new Date().toISOString(),
    generatedAtBJ: new Date(Date.now() + 8 * 3600e3).toISOString().replace("T", " ").slice(0, 19),
    elapsedSec: Math.round((Date.now() - t0) / 1000),
    method: {
      stage1: `TCP probe x${TCP_CONCURRENCY}, ${TCP_TIMEOUT}ms`,
      stage2: `mihomo ${MIHOMO_VER} delay x${PROBE_CONCURRENCY}, ${PROBE_TIMEOUT}ms`,
      publish: `top ${PUBLISH_COUNT} by delay, max ${MAX_DELAY}ms`,
    },
  };
  fs.writeFileSync(OUT_META, JSON.stringify(meta, null, 2), "utf8");

  log("─── 完成 ───");
  log(`发布 ${raws.length} 条，最快 ${meta.fastestMs}ms，中位 ${meta.medianMs}ms，最慢 ${meta.slowestMs}ms`);
  log(`总耗时 ${meta.elapsedSec}s`);
  log(`漏斗：${parsed.length} → TCP ${tcpAlive.length} → 实测 ${alive.length} → 发布 ${raws.length}`);
}

if (require.main === module) {
  main().catch((e) => {
    console.error("[FATAL]", e);
    process.exit(1);
  });
}

module.exports = { makeCoreConfig, emitYaml };
