// Pure helpers for the headless server editions (Slim + Full).
// No I/O here so every rule is unit-testable without a browser.
import { createHash, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";

export const EDITIONS = ["slim", "full"];
export function editionOf(env = process.env) {
  const e = String(env.MUSE_DECK_EDITION || "slim").toLowerCase();
  return EDITIONS.includes(e) ? e : "slim";
}
/** Full-only feature areas. Slim answers 404 for these APIs and
 *  never renders their UI — removed, not merely hidden. */
export const FULL_ONLY = ["projects", "prompts", "broadcast", "roomchat"];
export function featureAllowed(edition, feature) {
  if (!FULL_ONLY.includes(feature)) return true;
  return edition === "full";
}

export function tokenMatches(given, expected) {
  if (!given || !expected) return false;
  const a = createHash("sha256").update(String(given)).digest();
  const b = createHash("sha256").update(String(expected)).digest();
  return timingSafeEqual(a, b);
}

export function sanitizeId(raw) {
  const id = String(raw || "").toLowerCase().replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 48);
  return id || null;
}
export function sanitizeName(raw) {
  const name = String(raw || "").replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 80);
  return name || null;
}

/** Strict WireGuard .conf parser + wireproxy runtime builder.
 *  Desktop (wgconf.rs) / Android (WgConf.kt) twin: the file
 *  extension never matters (.conf.txt content is judged by
 *  content), unknown/dangerous keys and sections are rejected,
 *  per-app keys are stripped, and the runtime config is built
 *  from parsed fields only — raw file text never reaches
 *  wireproxy. Routing scope is forced to the full tunnel in
 *  both families whatever AllowedIPs the file carries (split,
 *  v4-only, v6-only, two-halves): the file does not get to
 *  choose what bypasses the tunnel. DNS keeps only usable
 *  IP-literal resolvers (provider in-tunnel private/CGNAT/ULA
 *  included); hostname/loopback/link-local/family-mismatched
 *  entries are dropped and a public resolver is injected when
 *  nothing usable remains, so wireproxy can never fall back
 *  to the host resolver. Errors never contain key values. */
const WG_INTERFACE_KEYS = new Set(["privatekey", "address", "dns", "mtu", "listenport"]);
const WG_PEER_KEYS = new Set(["publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"]);
const WG_DANGEROUS_KEYS = new Set(["preup", "postup", "predown", "postdown", "table", "saveconfig"]);
const WG_STRIPPED_KEYS = new Set(["includedapplications", "excludedapplications"]);

function wgError(msg) { throw new Error(msg); }
function isValidWgKey(v) {
  const s = String(v).trim();
  return /^[A-Za-z0-9+/]{43}=$/.test(s)
    && Buffer.from(s, "base64").length === 32;
}
function isHostname(s) {
  const h = s.endsWith(".") ? s.slice(0, -1) : s;
  return h.length > 0 && h.length <= 253 && h.split(".").every((label) =>
    label.length >= 1 && label.length <= 63
    && !label.startsWith("-") && !label.endsWith("-")
    && /^[A-Za-z0-9-]+$/.test(label));
}
function parseCidrList(value, field) {
  const items = String(value).split(",").map((x) => x.trim()).filter(Boolean);
  if (!items.length) wgError(`${field} is empty.`);
  return items.map((item) => {
    const slash = item.lastIndexOf("/");
    const addr = slash === -1 ? item : item.slice(0, slash);
    const family = isIP(addr);
    if (!family) wgError(`${field} "${item}" is not a valid IP/CIDR address.`);
    const max = family === 6 ? 128 : 32;
    let prefix = max;
    if (slash !== -1) {
      const text = item.slice(slash + 1);
      if (!/^\d{1,3}$/.test(text)) wgError(`${field} "${item}" has a non-numeric prefix.`);
      prefix = Number(text);
      if (prefix > max) wgError(`${field} "${item}" is not a valid IP/CIDR address.`);
    }
    return `${addr}/${prefix}`;
  });
}
function parseWgEndpoint(value) {
  const v = String(value).trim();
  let host, portText;
  if (v.startsWith("[")) {
    const close = v.indexOf("]");
    if (close === -1 || v[close + 1] !== ":")
      wgError("IPv6 endpoint must look like [address]:port.");
    host = v.slice(1, close);
    portText = v.slice(close + 2);
    if (isIP(host) !== 6) wgError("The IPv6 address in Endpoint is not valid.");
  } else {
    const idx = v.lastIndexOf(":");
    if (idx === -1)
      wgError("Endpoint must look like host:port (example: au-syd.example.com:443).");
    host = v.slice(0, idx);
    portText = v.slice(idx + 1);
    if (isIP(host) !== 4 && !isHostname(host))
      wgError(`Endpoint host "${host}" is not valid.`);
  }
  if (!/^\d{1,5}$/.test(portText)) wgError("Endpoint port is not a number.");
  const port = Number(portText);
  if (port < 1 || port > 65535) wgError("Endpoint port is outside 1-65535.");
  return { host, port, raw: v };
}

export function parseWireguardConf(text) {
  const rawText = String(text ?? "");
  if (!rawText.trim()) wgError("The config file is empty.");
  if (rawText.length > 64 * 1024) wgError("The config file is too large (max 64 KB).");
  const lower = rawText.toLowerCase();
  const ovpn = lower.split(/\r?\n/).map((l) => l.trim()).some((l) =>
    l === "client" || l.startsWith("dev tun") || l.startsWith("dev tap")
    || l.startsWith("remote ") || l.startsWith("auth-user-pass")
    || l === "<ca>" || l === "<cert>" || l === "<key>"
    || l.startsWith("proto udp") || l.startsWith("proto tcp")
    || l.startsWith("cipher ") || l === "nobind" || l === "persist-key");
  if (ovpn && !lower.includes("[interface]"))
    wgError("That is an OpenVPN config (.ovpn), not WireGuard. Muse Deck only supports WireGuard: generate/download a WireGuard .conf from your provider, then import that file.");

  const interfaces = [], peers = [];
  let current = null;
  const body = rawText.replace(/^\uFEFF/, "");
  body.split(/\r?\n/).forEach((rawLine, i) => {
    const raw = rawLine.split(" #")[0].split(" ;")[0].trim();
    if (!raw || raw.startsWith("#") || raw.startsWith(";")) return;
    const sec = raw.match(/^\[([A-Za-z]+)\]$/);
    if (sec) {
      const name = sec[1].toLowerCase();
      if (name === "interface") { current = new Map(); interfaces.push(current); }
      else if (name === "peer") { current = new Map(); peers.push(current); }
      else wgError(`Section [${sec[1]}] is not recognized. A WireGuard config only has [Interface] and [Peer].`);
      return;
    }
    const eq = raw.indexOf("=");
    if (eq === -1 || !current)
      wgError(`Line ${i + 1} is not a "Key = value" line inside [Interface]/[Peer].`);
    const key = raw.slice(0, eq).trim().toLowerCase();
    const value = raw.slice(eq + 1).trim();
    if (WG_DANGEROUS_KEYS.has(key))
      wgError(`"${key}" is rejected for safety (script/routing commands must not be embedded in a config).`);
    if (WG_STRIPPED_KEYS.has(key)) return;
    if (current.has(key)) wgError(`Key "${key}" appears twice in one section.`);
    current.set(key, value);
  });
  if (interfaces.length !== 1) wgError("The config must have exactly one [Interface] section.");
  if (peers.length !== 1) wgError("The config must have exactly one [Peer] section (one location per profile).");
  const iface = interfaces[0], peer = peers[0];
  for (const k of iface.keys())
    if (!WG_INTERFACE_KEYS.has(k)) wgError(`Key "${k}" in [Interface] is not recognized and is rejected.`);
  for (const k of peer.keys())
    if (!WG_PEER_KEYS.has(k)) wgError(`Key "${k}" in [Peer] is not recognized and is rejected.`);

  const privateKey = iface.get("privatekey");
  if (!privateKey) wgError("[Interface] has no PrivateKey.");
  if (!isValidWgKey(privateKey)) {
    const pk = privateKey.toLowerCase();
    if (privateKey.includes("<") || privateKey.includes(">")
      || pk.includes("your") || pk.includes("replace")
      || pk.includes("placeholder") || pk.includes("privatekey"))
      wgError("PrivateKey is a placeholder, not a real key. Generate a key pair in your provider's WireGuard setup first, then download and import the .conf again.");
    wgError("PrivateKey is not valid (must be 44-character base64, 32 bytes). Make sure the .conf file is complete and unmodified.");
  }
  if (!iface.get("address")) wgError("[Interface] has no Address.");
  const address = parseCidrList(iface.get("address"), "Address");
  const dns = [];
  if (iface.get("dns")) {
    for (const d of iface.get("dns").split(",").map((x) => x.trim()).filter(Boolean)) {
      if (!isIP(d) && !isHostname(d)) wgError(`DNS "${d}" is not valid.`);
      dns.push(d);
    }
  }
  let mtu = null;
  if (iface.get("mtu") !== undefined) {
    const v = Number(iface.get("mtu"));
    if (!Number.isInteger(v) || v < 576 || v > 9000)
      wgError("MTU must be a number between 576 and 9000.");
    mtu = v;
  }
  let listenPort = null;
  if (iface.get("listenport") !== undefined) {
    const v = Number(iface.get("listenport"));
    if (!Number.isInteger(v) || v < 0 || v > 65535)
      wgError("ListenPort must be a number between 0 and 65535.");
    listenPort = v === 0 ? null : v; // 0 = random port, omit
  }
  const publicKey = peer.get("publickey");
  if (!publicKey) wgError("[Peer] has no PublicKey.");
  if (!isValidWgKey(publicKey))
    wgError("PublicKey is not valid (must be 44-character base64, 32 bytes).");
  let presharedKey = null;
  if (peer.get("presharedkey") !== undefined) {
    if (!isValidWgKey(peer.get("presharedkey")))
      wgError("PresharedKey is not valid (must be 44-character base64, 32 bytes).");
    presharedKey = peer.get("presharedkey").trim();
  }
  if (!peer.get("endpoint")) wgError("[Peer] has no Endpoint (the VPN server address).");
  const endpoint = parseWgEndpoint(peer.get("endpoint"));
  if (!peer.get("allowedips")) wgError("[Peer] has no AllowedIPs.");
  const allowedIps = parseCidrList(peer.get("allowedips"), "AllowedIPs");
  let persistentKeepalive = 25;
  if (peer.get("persistentkeepalive") !== undefined) {
    const v = Number(peer.get("persistentkeepalive"));
    if (!Number.isInteger(v) || v < 0 || v > 65535)
      wgError("PersistentKeepalive must be a number between 0 and 65535.");
    persistentKeepalive = v;
  }
  return {
    iface: { privateKey: privateKey.trim(), address, dns, mtu, listenPort },
    peer: { publicKey: publicKey.trim(), presharedKey, endpoint, allowedIps, persistentKeepalive },
  };
}

function expandIpv6Groups(v) {
  let s = v.toLowerCase();
  if (s.includes(".")) {
    const tail = s.slice(s.lastIndexOf(":") + 1);
    if (isIP(tail) !== 4) return null;
    const o = tail.split(".").map(Number);
    s = `${s.slice(0, s.lastIndexOf(":"))}:${(((o[0] << 8) | o[1]).toString(16))}:${(((o[2] << 8) | o[3]).toString(16))}`;
  }
  const groups = (part) => part === "" ? []
    : part.split(":").map((g) => /^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN);
  const halves = s.split("::");
  let expanded;
  if (halves.length === 1) expanded = groups(halves[0]);
  else if (halves.length === 2) {
    const left = groups(halves[0]), right = groups(halves[1]);
    if (left.length + right.length >= 8) return null;
    expanded = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  } else return null;
  return expanded.length === 8 && expanded.every(Number.isFinite) ? expanded : null;
}
function usableResolver(ip) {
  const family = isIP(ip);
  if (family === 4) {
    const o = ip.split(".").map(Number);
    return o[0] !== 127 && ip !== "0.0.0.0"
      && !(o[0] === 169 && o[1] === 254)
      && !(o[0] >= 224 && o[0] <= 239)
      && ip !== "255.255.255.255"
      && !ip.startsWith("192.0.2.") && !ip.startsWith("198.51.100.")
      && !ip.startsWith("203.0.113.");
  }
  if (family !== 6) return false;
  const g = expandIpv6Groups(ip);
  if (!g) return false;
  if (g.every((x) => x === 0)) return false;
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return false;
  if (g[0] >= 0xfe80 && g[0] <= 0xfebf) return false;
  if (g[0] >= 0xff00) return false;
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff)
    return usableResolver(`${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`);
  return true;
}

/** Build the wireproxy runtime config from parsed fields only.
 *  `socksBind` is the loopback bind the engine picked. The
 *  result contains the private key: write 0600, never log. */
export function buildWireproxyConf(confText, socksBind) {
  if (!/^127\.0\.0\.1:\d{1,5}$/.test(String(socksBind || "")))
    wgError("Local SOCKS5 bind is not valid.");
  const parsed = parseWireguardConf(confText);
  const hasV4 = parsed.iface.address.some((a) => !a.includes(":"));
  const hasV6 = parsed.iface.address.some((a) => a.includes(":"));
  const usableDns = parsed.iface.dns.filter((d) =>
    usableResolver(d) && (d.includes(":") ? hasV6 : hasV4));
  const lines = [
    "[Interface]",
    `Address = ${parsed.iface.address.join(", ")}`,
    `PrivateKey = ${parsed.iface.privateKey}`,
    `DNS = ${usableDns.length ? usableDns.join(", ")
      : hasV4 ? "1.1.1.1" : "2606:4700:4700::1111"}`,
  ];
  if (parsed.iface.mtu) lines.push(`MTU = ${parsed.iface.mtu}`);
  if (parsed.iface.listenPort) lines.push(`ListenPort = ${parsed.iface.listenPort}`);
  lines.push("CheckAlive = 1.1.1.1", "CheckAliveInterval = 15", "", "[Peer]",
    `PublicKey = ${parsed.peer.publicKey}`);
  if (parsed.peer.presharedKey)
    lines.push(`PresharedKey = ${parsed.peer.presharedKey}`);
  // Forced full tunnel, both families: see parseWireguardConf.
  lines.push("AllowedIPs = 0.0.0.0/0, ::/0",
    `Endpoint = ${parsed.peer.endpoint.raw}`,
    `PersistentKeepalive = ${parsed.peer.persistentKeepalive}`,
    "", "[Socks5]", `BindAddress = ${socksBind}`, "");
  return lines.join("\n");
}

/** Route config. Default is fail-closed: no route chosen yet means
 *  accounts stay blocked, never silently direct. Direct is an
 *  explicit opt-in (the no-VPN mode), like the desktop app. */
export function normalizeRoute(raw) {
  if (!raw || typeof raw !== "object") return { mode: "blocked" };
  if (raw.mode === "direct") return { mode: "direct" };
  if (raw.mode === "proxy") {
    const url = String(raw.url || "");
    let u;
    try { u = new URL(url); } catch { return { mode: "blocked", error: "proxy URL invalid" }; }
    if (!["socks5:", "socks5h:", "http:", "https:"].includes(u.protocol) || !u.hostname)
      return { mode: "blocked", error: "proxy must be socks5:// or http://" };
    return { mode: "proxy", url };
  }
  if (raw.mode === "wireguard") {
    const conf = String(raw.conf || "");
    // Strict parse at normalize time (desktop/Android twin):
    // a split-tunnel, dangerous-key, unknown-section or
    // otherwise damaged .conf/.conf.txt is blocked here with a
    // plain reason, never stored as a live route and never
    // forwarded raw to wireproxy.
    try { parseWireguardConf(conf); }
    catch (e) { return { mode: "blocked", error: e.message }; }
    return { mode: "wireguard", conf };
  }
  if (raw.mode === "blocked" || raw.mode === undefined) return { mode: "blocked" };
  return { mode: "blocked", error: `unknown route mode: ${String(raw.mode).slice(0, 32)}` };
}

/** Proof verdict: proxied exit must exist and differ from the
 *  direct baseline. Unknown baseline still requires a proxied IP;
 *  equal IPs mean the tunnel is not actually carrying traffic. */
export function routeProofVerdict({ mode, directIp, exitIp }) {
  if (mode === "direct") return { ok: true, reason: "explicit direct (no-VPN) mode" };
  if (mode === "blocked") return { ok: false, reason: "no route chosen yet" };
  if (!exitIp) return { ok: false, reason: "exit IP could not be proven through the route" };
  if (!directIp) return { ok: false, reason: "direct baseline IP unknown — cannot prove the route differs" };
  if (directIp && exitIp === directIp)
    return { ok: false, reason: "exit IP equals the direct IP — route is leaking/bypassing" };
  return { ok: true, reason: "exit IP proven through route" };
}

/** Isolation defaults: never the host timezone/language before a
 *  route is proven. UTC + en-US unless the user picks a pair. */
export function isolationOf(raw) {
  const v = validateIsolation(raw);
  return v.error ? { timezone: "UTC", locale: "en-US" } : v.value;
}
/** Isolation with honest feedback: a typo'd timezone/locale is a
 *  400 with a reason, never a silent fall-back to UTC/en-US that
 *  then leaks a mismatched fingerprint. Empty = defaults. */
export function validateIsolation(raw) {
  const tz = String(raw?.timezone || "UTC").trim();
  const locale = String(raw?.locale || "en-US").trim();
  let okTz = tz === "UTC";
  if (!okTz) {
    try { new Intl.DateTimeFormat("en-US", { timeZone: tz }); okTz = true; }
    catch { okTz = false; }
  }
  if (!okTz) return { error: `unknown timezone "${tz.slice(0, 64)}" — use an IANA name like Asia/Tokyo or UTC` };
  let canon = null;
  try { canon = Intl.getCanonicalLocales(locale)[0] || null; } catch { canon = null; }
  if (!canon || !/^[a-z]{2,3}(-[A-Za-z0-9]+)*$/.test(locale))
    return { error: `unknown locale "${locale.slice(0, 64)}" — use a BCP-47 tag like en-US or id-ID` };
  return { value: { timezone: tz, locale: canon } };
}

/** Approval-card decision, approve-ALL (DWYOR) like desktop:
 *  a marked card clicks its narrowest Allow; an unmarked card
 *  must be the exact permission trio (Allow once + Always
 *  allow + Deny, ID Izinkan sekali/Selalu izinkan/Tolak) or
 *  the old exact Allow/Deny pair, with approval wording in
 *  prose outside the button labels. Prefix labels like
 *  "Allow notifications" are settings UI, never a card.
 *  Returns the button label to click or null. */
const ONCE = /^(allow once|approve once|allow this time|izinkan sekali|setujui sekali|izinkan satu kali)\b/i;
const ALWAYS = /^(always allow|always approve|selalu izinkan|selalu setujui|izinkan selalu)\b/i;
const PLAIN = /^(allow|approve|izinkan|setujui|terima)$/i;
const ACTION = /^(yes|send|post|publish|pay|delete|upload|confirm|continue|kirim|posting|bayar|hapus|unggah|lanjutkan)$/i;
const DENY = /^(deny|reject|no|cancel|keep|don'?t send|jangan kirim|tolak|batalkan|batal|tidak)\b/i;
export function decideCard({ marked, buttons, text }) {
  const labels = (buttons || []).map((b) => String(b).trim())
    .filter((l) => l && l.length <= 40);
  const once = labels.filter((l) => ONCE.test(l));
  const always = labels.filter((l) => ALWAYS.test(l));
  const plain = labels.filter((l) => PLAIN.test(l));
  const action = labels.filter((l) => ACTION.test(l));
  const deny = labels.filter((l) => DENY.test(l));
  if (!deny.length) return null;
  if (marked) {
    const allow = [...once, ...plain, ...action, ...always];
    return allow[0] || null;
  }
  // Context must be prose: strip every button label first so
  // "izinkan" inside the label itself cannot pass the gate.
  let prose = String(text || "").toLowerCase();
  for (const l of labels) {
    prose = prose.replace(l.toLowerCase(), " ");
  }
  if (!/(approve|allow|permission|persetujuan|izinkan|setujui|izin|unggah|upload)/i.test(prose))
    return null;
  const trio = once.length === 1 && always.length === 1 &&
    deny.length === 1 && !plain.length && !action.length;
  if (trio) return once[0];
  const pair = plain.length === 1 && !once.length &&
    !always.length && !action.length;
  if (pair) return plain[0];
  return null;
}
export function cardFingerprint(accountId, text, label) {
  return createHash("sha256")
    .update(`${accountId}\n${label}\n${String(text || "").slice(0, 4000)}`)
    .digest("hex").slice(0, 24);
}

/** Usage probe parsing (weekly % left + bonus), honest nulls. */
export function parseUsage(text) {
  const t = String(text || "");
  const weekly = t.match(/(?:weekly|mingguan)[^%\d]{0,40}(\d{1,3})\s*%/i)
    || t.match(/(\d{1,3})\s*%\s*(?:left|remaining|sisa)/i);
  const bonus = t.match(/(?:extra|bonus|additional|tambahan)[^\d]{0,30}([\d.,]+)\s*([BMK])?/i);
  return {
    weeklyLeftPct: weekly ? Math.min(100, Number(weekly[1])) : null,
    bonus: bonus ? `${bonus[1]}${bonus[2] || ""}` : null,
  };
}

/** Video ledger windows from recorded clip timestamps (ms). */
export function videoWindows(clips, now = Date.now()) {
  const inWin = (ms) => clips.filter((c) => c.at <= now && now - c.at < ms);
  const sum = (list) => ({
    clips: list.length,
    seconds: list.reduce((s, c) => s + (c.seconds || 0), 0) || null,
  });
  return {
    h1: sum(inWin(3600e3)), h24: sum(inWin(86400e3)), d7: sum(inWin(7 * 86400e3)),
  };
}

export function safeDownloadName(raw) {
  const base = String(raw || "download").split(/[\\/]/).pop()
    .replace(/[\u0000-\u001f\u007f<>:"|?*]/g, "_").replace(/^\.(?=\.)/, "").slice(0, 180);
  return base || "download";
}

/** Active-account cap for small hosts. The shipped deploy
 *  defaults (Docker/compose/LXC) set 3 for 1 vCPU / 2 GB; the
 *  bare-node fallback stays 4 so an unset env changes nothing
 *  for existing non-deploy runs. Raise the env on bigger hosts. */
export function maxActiveOf(env = process.env) {
  const n = Number(env.MUSE_DECK_MAX_ACTIVE || 4);
  return Number.isFinite(n) ? Math.max(1, Math.min(32, Math.floor(n))) : 4;
}

/** Scan phase offset (ms) for the Nth woken account: spreads the
 *  2s auto-approve scans across the interval instead of every
 *  account evaluating on the same tick (thundering herd on
 *  1 vCPU). Latency cost is at most one offset, once, at wake. */
export function scanOffsetMs(seq, intervalMs = 2000) {
  const slots = 4;
  const slot = ((Math.floor(seq) % slots) + slots) % slots;
  return Math.floor((slot * intervalMs) / slots);
}

/** Usage text is the expensive part of a scan (whole-body
 *  innerText). It is only readable on usage/settings pages and
 *  changes slowly, so probe it at most once per interval per
 *  account; every other scan skips the body read entirely.
 *  Approval-card scanning is never gated by this. */
export function usageProbeDue(url, lastAt, now = Date.now(), intervalMs = 30_000) {
  if (!/usage|settings/i.test(String(url || ""))) return false;
  return !lastAt || now - lastAt >= intervalMs;
}

/** Wake accounts one at a time (auto-wake on boot): launching
 *  every Chromium at once spikes RAM/CPU on a small host and
 *  can OOM the very accounts it is reviving. A failed wake is
 *  reported and the next account still gets its turn;
 *  `shouldContinue` is re-checked before each wake so a route
 *  change / sleep-all / shutdown stops the queue instead of
 *  the queue outliving the operator's decision. */
export async function sequentialWake(accounts, wakeOne, shouldContinue = () => true) {
  const results = [];
  for (const account of accounts) {
    if (!shouldContinue(account)) break;
    try { await wakeOne(account); results.push({ account, ok: true }); }
    catch (error) { results.push({ account, ok: false, error }); }
  }
  return results;
}

/** Rate-limit key for a request. Behind the documented TLS
 *  reverse proxy every client arrives from 127.0.0.1, so keying
 *  on the socket alone made all clients share one bucket (one
 *  attacker's failures locked the owner out). X-Forwarded-For is
 *  honoured ONLY when the operator opts in
 *  (MUSE_DECK_TRUST_PROXY=1): trusting it unconditionally would
 *  let any direct client spoof a fresh key per guess. */
export function clientKeyOf({ remoteAddress, forwardedFor } = {}, trustProxy = false) {
  if (trustProxy && forwardedFor) {
    // Last entry: the trusted proxy appends the client it saw;
    // earlier entries can be client-supplied spoofing.
    const parts = String(forwardedFor).split(",")
      .map((s) => s.trim()).filter(Boolean);
    if (parts.length) return parts[parts.length - 1].slice(0, 64);
  }
  return remoteAddress || "unknown";
}

/** Auth failure rate limiter (per key = client IP): after `max`
 *  failures inside `windowMs`, further attempts are refused
 *  until the window slides. Success clears the key. The map is
 *  pruned globally once it grows: per-key pruning alone let an
 *  attacker mint unbounded distinct keys (memory growth). */
export class RateLimiter {
  constructor({ max = 10, windowMs = 5 * 60_000, maxKeys = 4096 } = {}) {
    this.max = max; this.windowMs = windowMs; this.maxKeys = maxKeys;
    this.hits = new Map();
  }
  #prune(key, now) {
    const list = (this.hits.get(key) || []).filter((t) => now - t < this.windowMs);
    if (list.length) this.hits.set(key, list); else this.hits.delete(key);
    return list;
  }
  #pruneAll(now) {
    for (const [k, list] of this.hits) {
      const kept = list.filter((t) => now - t < this.windowMs);
      if (kept.length) this.hits.set(k, kept); else this.hits.delete(k);
    }
    // Still oversized (all keys fresh): evict oldest-inserted.
    while (this.hits.size > this.maxKeys)
      this.hits.delete(this.hits.keys().next().value);
  }
  /** Milliseconds to wait, or 0 when the attempt may proceed. */
  retryAfterMs(key, now = Date.now()) {
    const list = this.#prune(key, now);
    return list.length >= this.max ? this.windowMs - (now - list[0]) : 0;
  }
  fail(key, now = Date.now()) {
    const l = this.#prune(key, now); l.push(now); this.hits.set(key, l);
    if (this.hits.size > this.maxKeys) this.#pruneAll(now);
  }
  succeed(key) { this.hits.delete(key); }
}

/** Video-ledger tracker with desktop parity rules:
 *  - per-chat baseline: history clips already on the page when a
 *    chat is first seen never count;
 *  - baseline settle: the first `settleScans` scans of a chat only
 *    raise the baseline (history renders in waves), nothing records;
 *  - baseline never decreases within a chat (scroll re-render);
 *  - flood caps: at most `perScanCap` clips recorded per scan and
 *    `perHourCap` per account-hour, however wild the page gets. */
export class VideoTracker {
  constructor({ settleScans = 3, perScanCap = 3, perHourCap = 30 } = {}) {
    this.settleScans = settleScans; this.perScanCap = perScanCap;
    this.perHourCap = perHourCap;
    this.chats = new Map(); // path -> {baseline, scans}
    this.recordedAt = [];
  }
  /** Observe `videos` ([{seconds}]) on chat `path`; returns the
   *  list of newly recorded clips [{seconds}] (possibly empty). */
  observe(path, videos, now = Date.now()) {
    const key = String(path || "/");
    const count = Array.isArray(videos) ? videos.length : 0;
    let chat = this.chats.get(key);
    if (!chat) { chat = { baseline: 0, scans: 0 }; this.chats.set(key, chat); }
    if (this.chats.size > 64) { // bound memory on chat-hopping
      for (const k of this.chats.keys()) { if (k !== key) this.chats.delete(k); if (this.chats.size <= 64) break; }
    }
    chat.scans++;
    if (chat.scans <= this.settleScans) {
      chat.baseline = Math.max(chat.baseline, count);
      return [];
    }
    if (count <= chat.baseline) return [];
    const fresh = videos.slice(chat.baseline, count);
    chat.baseline = count; // advance even past caps: no recount later
    this.recordedAt = this.recordedAt.filter((t) => now - t < 3600_000);
    const room = Math.max(0, Math.min(this.perScanCap, this.perHourCap - this.recordedAt.length));
    const out = fresh.slice(0, room).map((v) => ({
      seconds: Number.isFinite(v?.seconds) && v.seconds > 0 && v.seconds <= 3600
        ? Math.round(v.seconds) : null,
    }));
    for (let i = 0; i < out.length; i++) this.recordedAt.push(now);
    return out;
  }
}

const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : null);

/** Validate + sanitise persisted state. Returns {state} with only
 *  known fields (unknown/extra fields are dropped, never echoed),
 *  or {error} when the file is structurally corrupt — the caller
 *  must back the corrupt file up and never overwrite it. */
export function validateState(raw) {
  if (!isObj(raw)) return { error: "state is not an object" };
  const state = { accounts: [], route: { mode: "blocked" }, routeProof: null,
    approveLog: [], downloads: [], projects: [], prompts: [], broadcast: "", roomchat: {} };
  if (raw.accounts !== undefined) {
    if (!Array.isArray(raw.accounts)) return { error: "accounts is not a list" };
    const seen = new Set();
    for (const a of raw.accounts) {
      if (!isObj(a) || typeof a.id !== "string" || sanitizeId(a.id) !== a.id
          || typeof a.name !== "string" || !a.name.trim()) return { error: "bad account entry" };
      if (seen.has(a.id)) return { error: `duplicate account id ${a.id}` };
      seen.add(a.id);
      const clips = Array.isArray(a.clips)
        ? a.clips.filter((c) => isObj(c) && Number.isFinite(c.at))
            .map((c) => ({ at: c.at, seconds: Number.isFinite(c.seconds) ? c.seconds : null }))
            .slice(-500)
        : [];
      state.accounts.push({
        id: a.id, name: a.name.slice(0, 80), autoApprove: a.autoApprove !== false,
        isolation: isolationOf(a.isolation), clips,
        usage: isObj(a.usage) ? { weeklyLeftPct: Number.isFinite(a.usage.weeklyLeftPct) ? a.usage.weeklyLeftPct : null,
          bonus: str(a.usage.bonus, 32), at: Number.isFinite(a.usage.at) ? a.usage.at : null } : null,
        createdAt: Number.isFinite(a.createdAt) ? a.createdAt : null,
      });
    }
  }
  if (raw.route !== undefined) {
    if (!isObj(raw.route)) return { error: "route is not an object" };
    const route = normalizeRoute(raw.route);
    // A stored route that no longer validates falls back to
    // blocked (fail-closed), it does not corrupt the whole file.
    state.route = route.error ? { mode: "blocked" } : route;
  }
  for (const k of ["approveLog", "downloads"]) {
    if (raw[k] !== undefined) {
      if (!Array.isArray(raw[k])) return { error: `${k} is not a list` };
      state[k] = raw[k].filter(isObj).slice(0, 200);
    }
  }
  for (const k of ["projects", "prompts"]) {
    if (raw[k] !== undefined) {
      if (!Array.isArray(raw[k])) return { error: `${k} is not a list` };
      for (const item of raw[k]) {
        if (!isObj(item) || typeof item.id !== "string" || !item.id) return { error: `bad ${k} entry` };
        state[k].push({ id: item.id.slice(0, 64), name: str(item.name, 80) || "untitled",
          text: str(item.text, 8000) || "", at: Number.isFinite(item.at) ? item.at : null });
      }
      state[k] = state[k].slice(0, 200);
    }
  }
  if (raw.broadcast !== undefined) {
    if (typeof raw.broadcast !== "string") return { error: "broadcast is not text" };
    state.broadcast = raw.broadcast.slice(0, 4000);
  }
  if (raw.roomchat !== undefined) {
    if (!isObj(raw.roomchat)) return { error: "roomchat is not an object" };
    state.roomchat = raw.roomchat.url ? { url: str(raw.roomchat.url, 500) || "" } : {};
  }
  // routeProof is deliberately NOT restored: proof must be
  // re-earned on boot, never trusted from disk.
  return { state };
}
