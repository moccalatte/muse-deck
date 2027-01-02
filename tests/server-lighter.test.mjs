// Engineering-lighter regressions (server/deploy/docs only):
// scan guard + stagger + usage gating, sequential auto-wake,
// deploy cap 3, image hygiene, log rotation, listen-first
// fail-closed boot. Behavioural where possible, source-shape
// where the surface is a deploy file.
import assert from "node:assert";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanOffsetMs, usageProbeDue, sequentialWake } from "../server/lib.mjs";
import { Engine, finderSource } from "../server/engine.mjs";

let n = 0; const ok = (c, m) => { assert.ok(c, m); n++; };
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(path.join(root, p), "utf8");

// ---- stagger: phases spread across the 2s interval, wrap cleanly ----
assert.deepEqual([0, 1, 2, 3, 4, 5].map((s) => scanOffsetMs(s)),
  [0, 500, 1000, 1500, 0, 500]); n++;
ok(scanOffsetMs(-1) === 1500, "negative seq wraps into range");

// ---- usage gating: only usage/settings, at most once per 30s ----
ok(usageProbeDue("https://muse.ai/settings/usage", 0, 1000), "first usage probe due");
ok(!usageProbeDue("https://muse.ai/settings/usage", 1000, 2000), "second probe gated");
ok(usageProbeDue("https://muse.ai/settings/usage", 1000, 31000), "probe due after 30s");
ok(!usageProbeDue("https://muse.ai/thread/abc", 0, 999999), "chat page never probes usage");
ok(!finderSource(false).includes("document.body.innerText"),
  "ordinary scan script has no whole-body innerText read");
ok(finderSource(true).includes("document.body.innerText"),
  "usage probe script reads body text");

// ---- scan guard: overlapping ticks collapse to one evaluate ----
{
  const engine = new Engine({ dataDir: mkdtempSync(path.join(tmpdir(), "md-light-")),
    maxActive: 3, log: () => {}, playwright: { chromium: {} } });
  let evaluates = 0, release;
  const page = { isClosed: () => false, url: () => "https://muse.ai/thread/x",
    evaluate: () => { evaluates++; return new Promise((r) => { release = () =>
      r({ cards: [], usageText: "", videos: [], path: "/thread/x",
        url: "https://muse.ai/thread/x", title: "" }); }); } };
  const entry = { page, account: { id: "a", autoApprove: false }, state: "awake",
    scanBusy: false, lastUsageAt: 0, videos: { observe: () => [] } };
  const first = engine.scan(entry, () => {});
  await engine.scan(entry, () => {}); // tick while in flight: skipped
  ok(evaluates === 1, "scan guard: no overlapping evaluate");
  release(); await first;
  ok(entry.scanBusy === false, "scan guard releases after scan");
  const again = engine.scan(entry, () => {});
  ok(evaluates === 2, "scan runs again after guard release");
  release(); await again;

  // usage gate inside scan: first usage-page scan probes, next does not
  const scripts = [];
  page.url = () => "https://muse.ai/settings/usage";
  page.evaluate = (src) => { scripts.push(src); return Promise.resolve(
    { cards: [], usageText: "Weekly 42% left", videos: [], path: "/settings/usage",
      url: "https://muse.ai/settings/usage", title: "" }); };
  const events = [];
  await engine.scan(entry, (e) => events.push(e));
  await engine.scan(entry, (e) => events.push(e));
  ok(scripts[0].includes("document.body.innerText"), "first usage scan probes body");
  ok(!scripts[1].includes("document.body.innerText"), "immediate rescan skips body read");
  ok(events.filter((e) => e.type === "usage").length === 1, "usage event once per gate window");
}

// ---- sequential auto-wake: order, concurrency 1, failure, cancel ----
{
  const order = []; let live = 0, peak = 0;
  const results = await sequentialWake([{ id: "a" }, { id: "b" }, { id: "c" }],
    async (a) => { live++; peak = Math.max(peak, live);
      await new Promise((r) => setTimeout(r, a.id === "a" ? 30 : 1));
      order.push(a.id); live--;
      if (a.id === "b") throw new Error("boom"); });
  assert.deepEqual(order, ["a", "b", "c"]); n++;
  ok(peak === 1, "auto-wake never launches in parallel");
  ok(results.map((r) => r.ok).join() === "true,false,true",
    "failed wake reported, queue continues");
  const stopped = [];
  await sequentialWake([{ id: "a" }, { id: "b" }],
    async (a) => { stopped.push(a.id); }, (a) => a.id !== "b");
  assert.deepEqual(stopped, ["a"]); n++;
}

// ---- deploy cap 3 + log rotation + image hygiene (source shape) ----
{
  const docker = read("deploy/Dockerfile");
  const compose = read("deploy/docker-compose.yml");
  const unit = read("deploy/muse-deck-server.service");
  const lxc = read("deploy/install-lxc.sh");
  ok(docker.includes("MUSE_DECK_MAX_ACTIVE=3"), "image default cap 3");
  ok((compose.match(/MUSE_DECK_MAX_ACTIVE: "3"/g) || []).length === 2,
    "compose cap 3 both editions");
  ok(lxc.includes("MUSE_DECK_MAX_ACTIVE=3"), "LXC cap 3");
  ok(!compose.includes('MAX_ACTIVE: "4"') && !lxc.includes("MAX_ACTIVE=4"),
    "no deploy cap 4 left");
  ok((compose.match(/max-size: "10m"/g) || []).length === 2
    && (compose.match(/max-file: "3"/g) || []).length === 2,
    "compose log rotation both services");
  ok(unit.includes("LogRateLimitBurst="), "systemd journal rate limit");
  ok(!docker.includes("COPY server/ ./"), "no wholesale server copy into image");
  ok(docker.includes("COPY server/server.mjs server/engine.mjs server/lib.mjs"),
    "explicit server file list");
  ok(docker.includes("npm cache clean --force"), "npm cache not baked into image");
  ok(!docker.includes("COPY --chown=node:node roomchat/ "),
    "full image does not copy roomchat wholesale (e2e/pycache)");
  ok(docker.includes("roomchat/agent/") && docker.includes("roomchat/supabase/"),
    "full image keeps agent + schema");
  ok(lxc.includes('"$STAGE/roomchat-full/"') && !lxc.includes('cp -r "$REPO_ROOT/roomchat" "$STAGE/roomchat-full"'),
    "LXC stages agent+schema only");
  const docs = read("docs/server-hosting.md");
  ok(docs.includes("MUSE_DECK_MAX_ACTIVE=3") && docs.includes("listen-first")
    && docs.includes("SystemMaxUse"), "docs cover cap3/listen-first/log bounds");
}

// ---- listen-first fail-closed: source order + live boot smoke ----
{
  const server = read("server/server.mjs");
  const listenAt = server.indexOf("server.listen(PORT, HOST");
  ok(listenAt > 0 && listenAt < server.indexOf("await engine.init()"),
    "listen before engine probe");
  ok(listenAt < server.indexOf("await applyRoute(normalizeRoute(state.route))"),
    "listen before boot route re-proof");
  ok(server.includes("routeProof: null") || server.includes("routeProof = null"),
    "proof starts null (fail-closed)");
  ok(server.includes("sequentialWake(") && server.includes("autoWakeCancelled"),
    "boot auto-wake sequential + cancellable");

  // Live: stored proxy route + account, auto-wake on. Healthz and
  // dashboard must answer and the account must stay asleep until
  // proof (engine has no Chromium here, so proof cannot land).
  const data = mkdtempSync(path.join(tmpdir(), "md-boot-"));
  writeFileSync(path.join(data, "state.json"), JSON.stringify({
    accounts: [{ id: "a1", name: "A", autoApprove: true,
      isolation: { timezone: "UTC", locale: "en-US" }, clips: [], usage: null }],
    route: { mode: "proxy", url: "socks5://127.0.0.1:1" },
  }));
  const port = 19887;
  const child = spawn(process.execPath, [path.join(root, "server/server.mjs")], {
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1",
      MUSE_DECK_DATA: data, MUSE_DECK_ADMIN_TOKEN: "test-token-0123456789abcdef",
      MUSE_DECK_AUTO_WAKE: "1", MUSE_DECK_MAX_ACTIVE: "3" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    let health = null;
    for (let i = 0; i < 50 && !health; i++) {
      try { const r = await fetch(`http://127.0.0.1:${port}/healthz`);
        if (r.ok) health = await r.json(); } catch {}
      if (!health) await new Promise((r) => setTimeout(r, 100));
    }
    ok(health?.ok === true, "healthz answers during boot re-proof");
    const st = await (await fetch(`http://127.0.0.1:${port}/api/state`,
      { headers: { authorization: "Bearer test-token-0123456789abcdef" } })).json();
    ok(st.maxActive === 3, "cap 3 honoured live");
    ok(st.accounts[0].awake === false, "auto-wake never wakes behind unproven route");
    const wake = await fetch(`http://127.0.0.1:${port}/api/accounts/a1/wake`,
      { method: "POST", headers: { "content-type": "application/json",
        authorization: "Bearer test-token-0123456789abcdef" }, body: "{}" });
    ok(wake.status === 409, "manual wake refused fail-closed before proof");
  } finally {
    child.kill("SIGTERM");
    await new Promise((r) => child.once("exit", r));
  }
}

console.log(`server-lighter: ${n} checks passed`);
