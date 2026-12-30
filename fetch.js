/**
 * FN - 免费节点抓取脚本（在 GitHub Actions 中运行）
 *
 * 职责单一：
 *   1. 并发抓取 sources.json 里的全部公开订阅源
 *   2. 提取 vmess/vless/trojan/ss/ssr/hysteria2/tuic 节点，自动 base64 解码
 *   3. 去重、排序
 *   4. 输出三个产物到仓库根目录：
 *        sub.txt           明文节点，一行一个
 *        sub.base64.txt    base64 编码订阅（v2rayN/v2rayNG 直接导入）
 *        meta.json         条数、时间、每个源的状态
 *
 * 不依赖任何第三方 npm 包，只用 Node 内置模块。
 */

const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");
const { URL } = require("url");
const { buildClashConfig, buildProxies } = require("./clash");

const ROOT = __dirname;
const SOURCES_FILE = path.join(ROOT, "sources.json");
const OUT_RAW = path.join(ROOT, "sub.txt");
const OUT_B64 = path.join(ROOT, "sub.base64.txt");
const OUT_CLASH = path.join(ROOT, "clash.yaml");
const OUT_META = path.join(ROOT, "meta.json");
// 全量协议有效候选池：给国内侧筛选用，speedtest 不会覆盖它
const OUT_POOL = path.join(ROOT, "pool.txt");

// 单源超时、整体并发
const TIMEOUT_MS = Number(process.env.FN_TIMEOUT_MS || 45000);
const CONCURRENCY = Number(process.env.FN_CONCURRENCY || 8);

const NODE_RE = /^(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|tuic):\/\/\S+$/i;

// 可选：访问 GitHub 域名时带 Token（本机受限网络必需；Actions 里也提高限额）
const GH_TOKEN = String(process.env.GITHUB_TOKEN || "").trim();
const GH_HOSTS = ["github.com", "raw.githubusercontent.com", "gist.githubusercontent.com"];

function log(msg) {
  console.log(`[${new Date().toISOString().slice(11, 19)}] ${msg}`);
}

function readSources() {
  const parsed = JSON.parse(fs.readFileSync(SOURCES_FILE, "utf8"));
  if (Array.isArray(parsed)) return parsed.filter((x) => typeof x === "string");
  if (Array.isArray(parsed.sources)) return parsed.sources.filter((x) => typeof x === "string");
  return [];
}

function fetchText(url, redirects = 5) {
  return new Promise((resolve, reject) => {
    if (redirects < 0) return reject(new Error("too many redirects"));
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return reject(new Error("invalid url"));
    }
    const client = parsed.protocol === "http:" ? http : https;
    const headers = {
      "User-Agent": "Mozilla/5.0 (compatible; FN-Aggregator/1.0)",
      Accept: "text/plain,text/markdown,text/html,*/*",
      "Accept-Encoding": "identity",
    };
    if (GH_TOKEN && GH_HOSTS.includes(parsed.hostname)) {
      headers.Authorization = `token ${GH_TOKEN}`;
    }
    const req = client.get(
      parsed,
      {
        headers,
        timeout: TIMEOUT_MS,
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          const next = new URL(res.headers.location, parsed).toString();
          res.resume();
          return fetchText(next, redirects - 1).then(resolve).catch(reject);
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`HTTP ${res.statusCode}`));
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
        res.on("error", reject);
      }
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
  });
}

// 直连 raw.githubusercontent.com 超时时自动回落 ghproxy.net 镜像。
// 镜像域名不在 GH_HOSTS 内，绝不会把 GitHub Token 发给第三方代理。
async function fetchTextWithFallback(url) {
  try {
    return await fetchText(url);
  } catch (e) {
    if (/^https:\/\/raw\.githubusercontent\.com\//i.test(url)) {
      log(`RETRY mirror ${url}`);
      return fetchText("https://ghproxy.net/" + url);
    }
    throw e;
  }
}

function maybeDecodeBase64(text) {
  const trimmed = text.trim();
  if (NODE_RE.test(trimmed.split(/\r?\n/)[0] || "")) return text;
  const compact = trimmed.replace(/\s+/g, "");
  if (compact.length < 24) return text;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(compact)) return text;
  try {
    const decoded = Buffer.from(compact, "base64").toString("utf8");
    if (NODE_RE.test((decoded.split(/\r?\n/).find((l) => l.trim()) || "").trim())) {
      return decoded;
    }
  } catch {}
  return text;
}

function extractNodes(text) {
  const out = new Set();
  const content = maybeDecodeBase64(text);
  for (const line of content.split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.length > 8192) continue;
    if (NODE_RE.test(s)) out.add(s);
  }
  return out;
}

async function pool(items, worker, limit) {
  const results = new Array(items.length);
  let cursor = 0;
  async function run() {
    while (true) {
      const i = cursor++;
      if (i >= items.length) return;
      results[i] = await worker(items[i], i);
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, () => run())
  );
  return results;
}

async function main() {
  const started = Date.now();
  const sources = readSources();
  log(`源数量 ${sources.length}`);

  const all = new Set();
  const status = [];

  const results = await pool(
    sources,
    async (url) => {
      try {
        const text = await fetchTextWithFallback(url);
        const found = extractNodes(text);
        for (const n of found) all.add(n);
        log(`OK   ${found.size} 条  ${url}`);
        return { url, ok: true, count: found.size, error: "" };
      } catch (e) {
        log(`FAIL ${e.message}  ${url}`);
        return { url, ok: false, count: 0, error: String(e.message || e) };
      }
    },
    CONCURRENCY
  );

  for (const r of results) status.push(r);

  const nodes = [...all].sort();

  fs.writeFileSync(OUT_RAW, nodes.join("\n") + (nodes.length ? "\n" : ""), "utf8");
  // 全量候选池（明文，speedtest 不会覆盖）；应用侧 fetch_file 有分块读，大文件没问题
  fs.writeFileSync(OUT_POOL, nodes.join("\n") + (nodes.length ? "\n" : ""), "utf8");
  // 预解析成 mihomo proxy dict 的 JSON，应用侧无需重写协议解析。
  // 按 server:port 去重（拨测只认端点，同端点不同凭证只需一条），大幅缩小体积。
  // gzip 后 base64 存，避开 contents API 1MB 限制和沙箱网关对大响应的截断。
  const zlib = require("zlib");
  const seenEp = new Set();
  const poolParsed = [];
  for (const x of buildProxies(nodes).proxies) {
    const p = x.proxy;
    const k = [p.server, p.port].join("|").toLowerCase();
    if (seenEp.has(k)) continue;
    seenEp.add(k);
    poolParsed.push({ name: "N" + poolParsed.length, proxy: p });
  }
  const poolGz = zlib.gzipSync(Buffer.from(JSON.stringify(poolParsed), "utf8"), { level: 9 });
  fs.writeFileSync(path.join(ROOT, "pool.json"), poolGz.toString("base64"), "utf8");
  log(`候选池 pool.json ${poolParsed.length} 端点，${poolGz.length} B（gzip+base64）`);
  fs.writeFileSync(
    OUT_B64,
    Buffer.from(nodes.join("\n"), "utf8").toString("base64"),
    "utf8"
  );

  // Clash Meta 配置
  const clash = buildClashConfig(nodes);
  fs.writeFileSync(OUT_CLASH, clash.yaml, "utf8");

  const meta = {
    count: nodes.length,
    clashCount: clash.ok,
    clashSkipped: clash.skipped,
    generatedAt: new Date().toISOString(),
    generatedAtBJ: new Date(Date.now() + 8 * 3600 * 1000)
      .toISOString()
      .replace("T", " ")
      .slice(0, 19),
    elapsedSec: Math.round((Date.now() - started) / 1000),
    sourceTotal: sources.length,
    sourceOk: status.filter((s) => s.ok).length,
    sources: status,
  };
  fs.writeFileSync(OUT_META, JSON.stringify(meta, null, 2), "utf8");

  log(`完成：${nodes.length} 条唯一节点，Clash 可用 ${clash.ok} 条（跳过 ${clash.skipped}），${meta.elapsedSec}s`);
  log(`明文 ${fs.statSync(OUT_RAW).size} B ｜ base64 ${fs.statSync(OUT_B64).size} B ｜ clash ${fs.statSync(OUT_CLASH).size} B`);

  if (nodes.length < 50) {
    console.error("节点数过少，判定失败，不覆盖线上产物");
    process.exit(1);
  }
}

main().catch((e) => {
  console.error("[FATAL]", e);
  process.exit(1);
});
