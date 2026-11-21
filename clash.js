/**
 * 节点 URI → Clash Meta YAML 配置
 *
 * 支持协议：vmess / vless / trojan / ss / ssr / hysteria2 / tuic
 * 不依赖任何第三方包，手写 YAML 输出（只处理本文件产生的结构）
 */

// ─── 基础 ───────────────────────────────────────────────
function b64(s) {
  let t = String(s || "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  try {
    return Buffer.from(t, "base64").toString("utf8");
  } catch {
    return "";
  }
}

function yq(s) {
  return '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

function cleanHost(h) {
  return String(h || "").replace(/^\[|\]$/g, "").trim();
}

function splitAlpn(v) {
  return String(v || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}

// 通用传输层参数（vless/trojan/vmess 共用语义）
function applyTransport(p, net, opts) {
  const n = String(net || "tcp").toLowerCase();
  if (n === "ws") {
    p.network = "ws";
    p["ws-opts"] = { path: opts.path || "/" };
    if (opts.host) p["ws-opts"].headers = { Host: opts.host };
  } else if (n === "grpc") {
    p.network = "grpc";
    p["grpc-opts"] = { "grpc-service-name": opts.serviceName || "" };
  } else if (n === "h2" || n === "http") {
    p.network = "h2";
    p["h2-opts"] = { path: opts.path || "/" };
    if (opts.host) p["h2-opts"].host = [opts.host];
  } else if (n === "tcp" && opts.headerType === "http") {
    p.network = "http";
    p["http-opts"] = { path: [opts.path || "/"] };
    if (opts.host) p["http-opts"].headers = { Host: [opts.host] };
  }
}

// ─── vmess ──────────────────────────────────────────────
function parseVmess(raw) {
  const body = raw.slice(8).split("#")[0];
  let j;
  try {
    j = JSON.parse(b64(body));
  } catch {
    return null;
  }
  const server = cleanHost(j.add || j.host);
  const port = Number(j.port);
  const uuid = String(j.id || "").trim();
  if (!server || !port || !uuid) return null;

  const p = {
    type: "vmess",
    server,
    port,
    uuid,
    alterId: Number(j.aid || 0),
    cipher: j.scy || "auto",
    udp: true,
  };

  const tls = String(j.tls || "").toLowerCase();
  if (tls === "tls" || tls === "reality") {
    p.tls = true;
    const sni = j.sni || j.host || "";
    if (sni) p.servername = cleanHost(sni);
    if (j.alpn) p.alpn = splitAlpn(j.alpn);
    if (j.fp) p["client-fingerprint"] = String(j.fp);
  }

  applyTransport(p, j.net, {
    path: j.path,
    host: j.host,
    serviceName: j.path,
    headerType: String(j.type || "").toLowerCase(),
  });

  return { proxy: p, name: j.ps || "" };
}

// ─── vless ──────────────────────────────────────────────
function parseVless(raw) {
  let url;
  try {
    url = new URL(raw.replace(/^vless:\/\//i, "http://"));
  } catch {
    return null;
  }
  const uuid = decodeURIComponent(url.username || "");
  const server = cleanHost(url.hostname);
  const port = Number(url.port || 443);
  if (!uuid || !server || !port) return null;

  const q = url.searchParams;
  const p = { type: "vless", server, port, uuid, udp: true };

  const sec = (q.get("security") || "none").toLowerCase();
  if (sec === "tls" || sec === "reality") {
    p.tls = true;
    const sni = q.get("sni") || q.get("host") || "";
    if (sni) p.servername = cleanHost(sni);
    const fp = q.get("fp");
    if (fp) p["client-fingerprint"] = fp;
    const alpn = q.get("alpn");
    if (alpn) p.alpn = splitAlpn(alpn);
    if (sec === "reality") {
      const ro = {};
      const pbk = q.get("pbk");
      if (pbk) ro["public-key"] = pbk;
      const sid = q.get("sid");
      if (sid) ro["short-id"] = sid;
      if (Object.keys(ro).length) p["reality-opts"] = ro;
    }
  }

  const flow = q.get("flow");
  if (flow) p.flow = flow;

  applyTransport(p, q.get("type"), {
    path: q.get("path"),
    host: q.get("host"),
    serviceName: q.get("serviceName"),
    headerType: (q.get("headerType") || "").toLowerCase(),
  });

  return { proxy: p, name: decodeURIComponent((url.hash || "").replace(/^#/, "")) };
}

// ─── trojan ─────────────────────────────────────────────
function parseTrojan(raw) {
  let url;
  try {
    url = new URL(raw.replace(/^trojan:\/\//i, "http://"));
  } catch {
    return null;
  }
  const password = decodeURIComponent(url.username || "");
  const server = cleanHost(url.hostname);
  const port = Number(url.port || 443);
  if (!password || !server || !port) return null;

  const q = url.searchParams;
  const p = {
    type: "trojan",
    server,
    port,
    password,
    udp: true,
    tls: true,
  };

  const sni = q.get("sni") || q.get("peer") || q.get("host") || "";
  if (sni) p.servername = cleanHost(sni);
  if (q.get("allowInsecure") === "1" || q.get("insecure") === "1") p["skip-cert-verify"] = true;
  const alpn = q.get("alpn");
  if (alpn) p.alpn = splitAlpn(alpn);
  const fp = q.get("fp");
  if (fp) p["client-fingerprint"] = fp;

  applyTransport(p, q.get("type"), {
    path: q.get("path"),
    host: q.get("host"),
    serviceName: q.get("serviceName"),
    headerType: (q.get("headerType") || "").toLowerCase(),
  });

  return { proxy: p, name: decodeURIComponent((url.hash || "").replace(/^#/, "")) };
}

// ─── shadowsocks ────────────────────────────────────────
function parseSS(raw) {
  let body = raw.slice(5);
  let name = "";

  const hi = body.indexOf("#");
  if (hi >= 0) {
    name = decodeURIComponent(body.slice(hi + 1));
    body = body.slice(0, hi);
  }
  let query = "";
  const qi = body.indexOf("?");
  if (qi >= 0) {
    query = body.slice(qi + 1);
    body = body.slice(0, qi);
  }

  // 整段 base64：ss://base64(method:pass@host:port)
  if (!body.includes("@")) {
    const dec = b64(body);
    if (!dec.includes("@")) return null;
    body = dec;
  }

  let userinfo = body.slice(0, body.lastIndexOf("@"));
  const hostport = body.slice(body.lastIndexOf("@") + 1);

  // SIP002：userinfo 可能是 base64(method:pass)
  if (!userinfo.includes(":")) {
    const dec = b64(userinfo);
    if (dec.includes(":")) userinfo = dec;
  } else {
    try {
      userinfo = decodeURIComponent(userinfo);
    } catch {}
  }

  const ci = userinfo.indexOf(":");
  if (ci < 0) return null;
  const cipher = userinfo.slice(0, ci).trim();
  const password = userinfo.slice(ci + 1);
  if (!cipher || !password) return null;

  const li = hostport.lastIndexOf(":");
  if (li < 0) return null;
  const server = cleanHost(hostport.slice(0, li));
  const port = Number(hostport.slice(li + 1));
  if (!server || !port) return null;

  const p = { type: "ss", server, port, cipher, password, udp: true };

  // 插件
  const q = new URLSearchParams(query);
  const plugin = q.get("plugin");
  if (plugin) {
    const parts = plugin.split(";").map((x) => x.trim()).filter(Boolean);
    const head = parts[0];
    const kv = {};
    for (const seg of parts.slice(1)) {
      const i = seg.indexOf("=");
      if (i > 0) kv[seg.slice(0, i)] = seg.slice(i + 1);
      else kv[seg] = "true";
    }
    if (head === "obfs" || head === "obfs-local" || head === "simple-obfs") {
      p.plugin = "obfs";
      p["plugin-opts"] = { mode: kv.obfs || "http" };
      if (kv["obfs-host"]) p["plugin-opts"].host = kv["obfs-host"];
    } else if (head === "v2ray-plugin") {
      p.plugin = "v2ray-plugin";
      p["plugin-opts"] = { mode: kv.mode || "websocket" };
      if (kv.host) p["plugin-opts"].host = kv.host;
      if (kv.path) p["plugin-opts"].path = kv.path;
      if (kv.tls === "true") p["plugin-opts"].tls = true;
    }
  }

  return { proxy: p, name };
}

// ─── shadowsocksr ───────────────────────────────────────
function parseSSR(raw) {
  const dec = b64(raw.slice(6));
  if (!dec) return null;
  const main = dec.split("/?")[0];
  const qs = dec.includes("/?") ? dec.split("/?")[1] : "";

  const parts = main.split(":");
  if (parts.length < 6) return null;

  const server = cleanHost(parts[0]);
  const port = Number(parts[1]);
  const protocol = parts[2];
  const cipher = parts[3];
  const obfs = parts[4];
  const password = b64(parts.slice(5).join(":"));
  if (!server || !port || !cipher) return null;

  const q = new URLSearchParams(qs);
  const p = {
    type: "ssr",
    server,
    port,
    cipher,
    password,
    protocol: protocol || "origin",
    obfs: obfs || "plain",
    udp: true,
  };

  const pp = q.get("protoparam");
  if (pp) p["protocol-param"] = b64(pp);
  const op = q.get("obfsparam");
  if (op) p["obfs-param"] = b64(op);

  const remarks = q.get("remarks");
  const name = remarks ? b64(remarks) : "";

  return { proxy: p, name };
}

// ─── hysteria2 ──────────────────────────────────────────
function parseHy2(raw) {
  let url;
  try {
    url = new URL(raw.replace(/^(hysteria2|hy2):\/\//i, "http://"));
  } catch {
    return null;
  }
  const user = decodeURIComponent(url.username || "");
  const pass = decodeURIComponent(url.password || "");
  const password = pass ? `${user}:${pass}` : user;
  const server = cleanHost(url.hostname);
  const port = Number(url.port || 443);
  if (!password || !server || !port) return null;

  const q = url.searchParams;
  const p = { type: "hysteria2", server, port, password, udp: true };

  const sni = q.get("sni") || q.get("peer") || "";
  if (sni) p.sni = cleanHost(sni);
  if (q.get("insecure") === "1" || q.get("allowInsecure") === "1") p["skip-cert-verify"] = true;

  const obfs = q.get("obfs");
  if (obfs && obfs !== "none") {
    p.obfs = obfs;
    const op = q.get("obfs-password");
    if (op) p["obfs-password"] = op;
  }

  return { proxy: p, name: decodeURIComponent((url.hash || "").replace(/^#/, "")) };
}

// ─── tuic ───────────────────────────────────────────────
function parseTuic(raw) {
  let url;
  try {
    url = new URL(raw.replace(/^tuic:\/\//i, "http://"));
  } catch {
    return null;
  }
  const uuid = decodeURIComponent(url.username || "");
  const password = decodeURIComponent(url.password || "");
  const server = cleanHost(url.hostname);
  const port = Number(url.port || 443);
  if (!uuid || !server || !port) return null;

  const q = url.searchParams;
  const p = { type: "tuic", server, port, uuid, udp: true };
  if (password) p.password = password;

  const sni = q.get("sni") || "";
  if (sni) p.sni = cleanHost(sni);
  if (q.get("allow_insecure") === "1" || q.get("insecure") === "1") p["skip-cert-verify"] = true;
  const alpn = q.get("alpn");
  if (alpn) p.alpn = splitAlpn(alpn);
  const cc = q.get("congestion_control");
  if (cc) p["congestion-controller"] = cc;
  const urm = q.get("udp_relay_mode");
  if (urm) p["udp-relay-mode"] = urm;

  return { proxy: p, name: decodeURIComponent((url.hash || "").replace(/^#/, "")) };
}

// ─── 分发 ───────────────────────────────────────────────
const PARSERS = [
  [/^vmess:\/\//i, parseVmess],
  [/^vless:\/\//i, parseVless],
  [/^trojan:\/\//i, parseTrojan],
  [/^ssr:\/\//i, parseSSR],
  [/^ss:\/\//i, parseSS],
  [/^(hysteria2|hy2):\/\//i, parseHy2],
  [/^tuic:\/\//i, parseTuic],
];

function convertOne(raw) {
  for (const [re, fn] of PARSERS) {
    if (re.test(raw)) {
      try {
        return fn(raw);
      } catch {
        return null;
      }
    }
  }
  return null;
}

// ─── YAML 输出 ──────────────────────────────────────────
function emit(key, val, indent, out) {
  const pad = " ".repeat(indent);

  if (val === null || val === undefined) {
    out.push(`${pad}${key}: null`);
    return;
  }
  if (typeof val === "boolean" || typeof val === "number") {
    out.push(`${pad}${key}: ${val}`);
    return;
  }
  if (typeof val === "string") {
    out.push(`${pad}${key}: ${yq(val)}`);
    return;
  }
  if (Array.isArray(val)) {
    if (!val.length) {
      out.push(`${pad}${key}: []`);
      return;
    }
    if (val.every((x) => typeof x === "string")) {
      const inline = "[" + val.map(yq).join(", ") + "]";
      if (inline.length < 160) {
        out.push(`${pad}${key}: ${inline}`);
        return;
      }
      out.push(`${pad}${key}:`);
      for (const x of val) out.push(`${pad}  - ${yq(x)}`);
      return;
    }
    out.push(`${pad}${key}:`);
    for (const x of val) {
      if (x && typeof x === "object") {
        const ks = Object.keys(x);
        if (!ks.length) {
          out.push(`${pad}  - {}`);
          continue;
        }
        emit("- " + ks[0], x[ks[0]], indent + 2, out);
        for (let i = 1; i < ks.length; i++) emit(ks[i], x[ks[i]], indent + 4, out);
      } else {
        out.push(`${pad}  - ${yq(String(x))}`);
      }
    }
    return;
  }

  const ks = Object.keys(val);
  if (!ks.length) {
    out.push(`${pad}${key}: {}`);
    return;
  }
  out.push(`${pad}${key}:`);
  for (const k of ks) emit(k, val[k], indent + 2, out);
}

/**
 * 构建 proxy 列表（含唯一化名称），供 YAML 输出与测速过滤共用同一套命名
 * @param {string[]} nodes
 * @returns {{proxies: {name:string, proxy:object, raw:string}[], skipped:number}}
 */
function buildProxies(nodes) {
  const proxies = [];
  const names = new Set();
  let skipped = 0;

  for (const raw of nodes) {
    const r = convertOne(raw);
    if (!r || !r.proxy) {
      skipped++;
      continue;
    }
    let base = String(r.name || "")
      .replace(/[\r\n\t]/g, " ")
      .replace(/[",{}\[\]]/g, "")
      .trim()
      .slice(0, 50);
    if (!base) base = `${r.proxy.type}-${r.proxy.server}`;
    let name = base;
    let i = 2;
    while (names.has(name)) {
      name = `${base} ${i++}`;
    }
    names.add(name);
    // 免费节点普遍使用自签名证书，Clash Meta 默认严格校验证书会导致连接失败
    r.proxy["skip-cert-verify"] = true;
    proxies.push({ name, proxy: r.proxy, raw });
  }
  return { proxies, skipped };
}

/**
 * @param {string[]} nodes  节点 URI 列表
 * @returns {{yaml: string, total: number, ok: number, skipped: number}}
 */
function buildClashConfig(nodes) {
  const { proxies: built, skipped } = buildProxies(nodes);
  const proxies = built.map((x) => ({ name: x.name, ...x.proxy }));

  const allNames = proxies.map((p) => p.name);
  const out = [];

  out.push("# Clash Meta 配置 · 由 FN 自动生成");
  out.push(`# 节点数 ${proxies.length} ｜ 未识别 ${skipped}`);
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
  for (const p of proxies) {
    const ks = Object.keys(p);
    emit("- " + ks[0], p[ks[0]], 2, out);
    for (let i = 1; i < ks.length; i++) emit(ks[i], p[ks[i]], 4, out);
  }
  out.push("");

  out.push("proxy-groups:");
  out.push('  - name: "🚀 节点选择"');
  out.push("    type: select");
  out.push("    proxies:");
  out.push('      - "♻️ 自动选择"');
  out.push('      - "DIRECT"');
  for (const n of allNames) out.push(`      - ${yq(n)}`);
  out.push("");
  out.push('  - name: "♻️ 自动选择"');
  out.push("    type: url-test");
  out.push("    url: http://cp.cloudflare.com/generate_204");
  out.push("    interval: 600");
  out.push("    tolerance: 80");
  out.push("    lazy: true");
  out.push("    proxies:");
  for (const n of allNames) out.push(`      - ${yq(n)}`);
  out.push("");

  out.push("rules:");
  out.push('  - "GEOIP,CN,DIRECT"');
  out.push('  - "MATCH,🚀 节点选择"');

  return {
    yaml: out.join("\n") + "\n",
    total: nodes.length,
    ok: proxies.length,
    skipped,
  };
}

module.exports = { buildClashConfig, buildProxies, convertOne };
