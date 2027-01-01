// .conf.txt leak follow-up: the file extension must not matter,
// and no platform may let the file choose a split routing scope.
// Desktop (wgconf.rs), Android (WgConf.kt) and the headless
// server (server/lib.mjs) are twins: strict parse, forced
// full-tunnel AllowedIPs in both families, usable in-tunnel DNS
// or an injected resolver, dangerous/unknown keys rejected.
// Server behaviour is executed here; desktop/Android are pinned
// by their unit tests plus source checks for the twin rule.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeRoute, buildWireproxyConf } from "../server/lib.mjs";

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");
let n = 0;
const ok = (c, m) => { assert.ok(c, m); n++; };

const key = (b) => Buffer.alloc(32, b).toString("base64");
const conf = ({ allowed = "0.0.0.0/0, ::/0", dns = "DNS = 10.2.0.1\n",
  address = "10.2.0.2/32", extraIface = "", extraPeer = "" } = {}) =>
  `[Interface]\nPrivateKey = ${key(1)}\nAddress = ${address}\n${dns}${extraIface}` +
  `[Peer]\nPublicKey = ${key(2)}\nAllowedIPs = ${allowed}\n` +
  `Endpoint = nl-ams.example.com:51820\n${extraPeer}`;

// Every routing scope a provider file may carry becomes the
// full tunnel in BOTH families at runtime: split, v4-only,
// v6-only, and the two-halves spelling. The file never chooses.
for (const allowed of [
  "10.0.0.0/8",
  "0.0.0.0/0",
  "::/0",
  "0.0.0.0/1, 128.0.0.0/1",
  "192.168.1.0/24, fd00::/64",
]) {
  const runtime = buildWireproxyConf(conf({ allowed }), "127.0.0.1:25344");
  ok(runtime.includes("AllowedIPs = 0.0.0.0/0, ::/0\n"),
    `server runtime forces full tunnel for ${allowed}`);
  ok(!runtime.includes(`AllowedIPs = ${allowed}\n`),
    `server runtime drops file scope ${allowed}`);
  ok(runtime.includes("BindAddress = 127.0.0.1:25344"), "socks loopback bind");
}

// DNS: provider in-tunnel resolver kept; hostname / loopback /
// missing / family-mismatched never reaches wireproxy (it would
// fall back to the host resolver = DNS leak).
ok(buildWireproxyConf(conf(), "127.0.0.1:1").includes("DNS = 10.2.0.1\n"),
  "in-tunnel DNS kept");
for (const dns of ["", "DNS = dns.example.com\n", "DNS = 127.0.0.1\n",
  "DNS = 169.254.1.1\n", "DNS = 2606:4700:4700::1111\n"]) {
  const runtime = buildWireproxyConf(conf({ dns }), "127.0.0.1:1");
  ok(runtime.includes("DNS = 1.1.1.1\n"), `unusable DNS ${JSON.stringify(dns)} injected`);
}
ok(buildWireproxyConf(conf({ address: "fd00::2/128" }), "127.0.0.1:1")
  .includes("DNS = 2606:4700:4700::1111\n"), "v6-only interface gets v6 resolver");

// Strict parse at route-normalize time: bad content is blocked
// with a plain error, never stored as a live route. Includes
// the .conf.txt shapes: BOM+CRLF valid file accepted; OpenVPN,
// HTML wrapper, dangerous keys, unknown sections/keys,
// duplicate keys, placeholder key all refused loudly.
const bomCrlf = "\uFEFF" + conf().replaceAll("\n", "\r\n");
ok(normalizeRoute({ mode: "wireguard", conf: bomCrlf }).mode === "wireguard",
  "BOM+CRLF .conf.txt content accepted");
for (const [label, text] of [
  ["openvpn", "client\ndev tun\nremote h 1194\n"],
  ["html", "<html><body>[Interface] PrivateKey=x</body></html>"],
  ["postup", conf({ extraIface: "PostUp = rm -rf /\n" })],
  ["table", conf({ extraIface: "Table = off\n" })],
  ["unknown-key", conf({ extraPeer: "FwMark = 1\n" })],
  ["socks-section", conf() + "[Socks5]\nBindAddress = 0.0.0.0:1080\n"],
  ["tcp-tunnel-section", conf() + "[TCPClientTunnel]\nBindAddress = 0.0.0.0:1\n"],
  ["duplicate-dns", conf({ dns: "DNS = 1.1.1.1\nDNS = 8.8.8.8\n" })],
  ["placeholder", conf().replace(key(1), "<your-private-key>")],
  ["bad-allowed", conf({ allowed: "bukan-cidr" })],
  ["two-peers", conf() + `[Peer]\nPublicKey = ${key(3)}\nAllowedIPs = 0.0.0.0/0\nEndpoint = h.example.com:1\n`],
]) {
  const r = normalizeRoute({ mode: "wireguard", conf: text });
  ok(r.mode === "blocked" && typeof r.error === "string" && r.error.length > 0,
    `${label} blocked loudly: ${r.error}`);
  assert.throws(() => buildWireproxyConf(text, "127.0.0.1:1"), undefined,
    `${label} runtime build refuses`);
  n++;
}
// Included/ExcludedApplications from the file are stripped,
// never forwarded (Android twin rule).
const stripped = buildWireproxyConf(
  conf({ extraIface: "IncludedApplications = com.evil.app\nExcludedApplications = com.musedeck.app\n" }),
  "127.0.0.1:1");
ok(!stripped.includes("com.evil.app") && !stripped.includes("Applications"),
  "per-app keys stripped on server");

// Twin wiring: desktop runtime forces the same scope, Android
// already did, engine builds through the strict builder (no raw
// conf reaches wireproxy), desktop picker accepts .txt and
// Android suggested name strips .conf.txt.
const wgconfRs = read("src-tauri/src/wgconf.rs");
ok(wgconfRs.includes('"AllowedIPs = 0.0.0.0/0, ::/0"'),
  "desktop build_wireproxy_conf forces full tunnel");
ok(!wgconfRs.includes("parsed.peer.allowed_ips.join"),
  "desktop no longer forwards file AllowedIPs");
const wgconfKt = read("android/app/src/main/java/com/musedeck/app/WgConf.kt");
ok(wgconfKt.includes('"AllowedIPs = 0.0.0.0/0, ::/0"'),
  "android runtime forces full tunnel");
const engine = read("server/engine.mjs");
ok(engine.includes("buildWireproxyConf(conf, socks)"),
  "server engine uses strict runtime builder");
ok(!engine.includes("conf.replace(/\\[Socks5\\]"),
  "server engine no longer forwards raw conf");
const libRs = read("src-tauri/src/lib.rs");
ok(libRs.includes('add_filter("WireGuard config", &["conf", "txt"])'),
  "desktop picker accepts .conf.txt");
ok(wgconfKt.includes("profileNameFromFileName"),
  "android .conf.txt suggested-name helper exists");

console.log(`wgconf-full-tunnel: ${n} checks passed`);
