// Lazy roomchat (desktop): the room chunk (~half the shell
// bundle) loads on first need, but saved rooms are owed
// background notification polling from startup. Pure decision
// logic in src/roomchat-lazy.ts + wiring proof in src/main.ts,
// plus the wireproxy strip flags in the fetch script.
// Run: node tests/lazy-roomchat.test.mjs
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(root, rel), "utf8");
let passed = 0; const ok = (l) => console.log(`PASS ${++passed} ${l}`);

const dir = mkdtempSync(join(tmpdir(), "lazy-roomchat-"));
writeFileSync(join(dir, "roomchat-lazy.mjs"), ts.transpileModule(
  read("src/roomchat-lazy.ts"),
  { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } },
).outputText);
const L = await import(pathToFileURL(join(dir, "roomchat-lazy.mjs")).href);

// --- hasSavedRooms: generous peek, false negative is the bug --
{
  assert.equal(L.ROOM_STORE_LS_KEY, "muse-deck.roomchat");
  assert.equal(L.hasSavedRooms(null), false);
  assert.equal(L.hasSavedRooms(""), false);
  assert.equal(L.hasSavedRooms("{}"), false);
  assert.equal(L.hasSavedRooms('{"url":"https://x.supabase.co","anon":"k","rooms":[]}'),
    false, "Supabase saved but no room: nothing to poll");
  assert.equal(L.hasSavedRooms('{"rooms":[{"room":"r","token":"t","name":"Dre"}]}'), true);
  // Even a half-valid entry loads: migrateRoomStore decides,
  // the peek must never starve a real room of notifications.
  assert.equal(L.hasSavedRooms('{"rooms":[{}]}'), true);
  // Legacy single-room shape migrates to a one-room list.
  assert.equal(L.hasSavedRooms('{"room":"r","token":"t"}'), true);
  assert.equal(L.hasSavedRooms('{"room":"r"}'), false);
  assert.equal(L.hasSavedRooms('{"token":"t"}'), false);
  assert.equal(L.hasSavedRooms("{corrupt"), false);
  assert.equal(L.hasSavedRooms('"rooms"'), false);
  assert.equal(L.hasSavedRooms("[]"), false);
  ok("hasSavedRooms covers current + legacy store, never starves a room");
}

// --- createLazyLoader: single-flight, retry after failure -----
{
  let calls = 0;
  const loader = L.createLazyLoader(async () => { calls += 1; return { n: calls }; });
  assert.equal(loader.peek(), null);
  const [a, b] = await Promise.all([loader.ensure(), loader.ensure()]);
  assert.equal(calls, 1, "concurrent ensure shares one flight");
  assert.equal(a, b);
  assert.equal(loader.peek(), a);
  assert.equal(await loader.ensure(), a, "loaded value is cached");
  assert.equal(calls, 1);

  let attempts = 0;
  const flaky = L.createLazyLoader(async () => {
    attempts += 1;
    if (attempts === 1) throw new Error("chunk fetch failed");
    return "ok";
  });
  await assert.rejects(flaky.ensure(), /chunk fetch failed/);
  assert.equal(flaky.peek(), null, "failure leaves nothing cached");
  assert.equal(await flaky.ensure(), "ok", "next trigger retries");
  assert.equal(attempts, 2);
  ok("createLazyLoader single-flights and retries after failure");
}

// --- wiring: main.ts must not statically import roomchat ------
{
  const main = read("src/main.ts");
  assert.doesNotMatch(main, /from "\.\/roomchat"/,
    "static roomchat import would pull the chunk back into the shell bundle");
  assert.match(main, /await import\("\.\/roomchat"\)/,
    "roomchat loads via dynamic import");
  // Startup: saved rooms start the load (notifications owed),
  // unawaited so first render never queues behind the chunk.
  assert.match(main, /hasSavedRooms\(localStorage\.getItem\(ROOM_STORE_LS_KEY\)\)/);
  assert.match(main, /if \(savedRooms\) void ensureRoomchat\(\);/);
  // Room page entry (rail click, tour setPanel, notification
  // click all funnel through setPanel) loads it.
  assert.match(main, /if \(panel === "room"\) void ensureRoomchat\(\);/);
  // Notification click dispatches only after init registered
  // the listener, or a cold chunk swallows the target room.
  assert.match(main,
    /ensureRoomchat\(\)\.then\(\(\) => \{\s*document\.dispatchEvent\(\s*new CustomEvent\("musedeck-open-room"/);
  // Lock state accumulated while unloaded is applied before init.
  assert.match(main, /mod\.setAppLocked\(appLocked\);\s*mod\.initRoomchat\(/);
  // Chime + diagnostics copy come from the small shell module:
  // a ding or a copy must never fetch + init the room chunk
  // for a user with no saved room (the load this split avoids).
  assert.match(main, /playChime\(chimeChoiceFromStorage\(\)\);/);
  assert.doesNotMatch(main, /mod\.playChime|mod\.copyTextToClipboard/,
    "chime/copy through the lazy module would load the chunk");
  const roomchat = read("src/roomchat.ts");
  assert.match(roomchat, /from "\.\/roomchat-lazy"/,
    "roomchat imports chime/copy from the shell module");
  assert.doesNotMatch(roomchat, /export function playChime/,
    "chime definition must not move back into the chunk");
  ok("main.ts lazy wiring: startup-if-rooms, panel, notification, lock, chime, copy");
}

// --- wireproxy: the one self-built binary ships stripped ------
{
  const wire = read("scripts/fetch-wireproxy.mjs");
  assert.match(wire, /"-ldflags=-s -w"/,
    "windows/arm64 wireproxy built with -ldflags -s -w");
  ok("fetch-wireproxy strips the self-built sidecar");
}

console.log(`\n${passed} passed`);
