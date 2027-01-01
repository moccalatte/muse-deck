// Secure-store card + browser takeover popup contract
// (user report 2027-01-01, Android screenshot ID; all
// device/version/language): the "Tambahkan/Add" button did
// nothing and takeover spun forever. Both flows open a popup
// asynchronously (after a fetch), so the popup carries no
// user gesture, and commonly starts as about:blank before
// navigating to the vault/live-view URL. Every platform
// must let that popup exist and become visible, while an
// external target still never reaches the system browser
// without a real gesture (real-IP leak) and fail-closed
// route/lock gates still win.
// Run: node tests/popup-vault-takeover.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8").replaceAll("\r\n", "\n");
const main = read("android/app/src/main/java/com/musedeck/app/MainActivity.kt");
const lib = read("src-tauri/src/lib.rs");
const engine = read("server/engine.mjs");
const extlink = read("src-tauri/src/extlink.rs");
const extKt = read("android/app/src/main/java/com/musedeck/app/ExternalLinks.kt");

let passed = 0;
const ok = (label) => console.log(`PASS ${++passed} ${label}`);

// Android: popup creation is gated by the route only. A
// missing gesture must not kill the popup (async vault /
// takeover opens have none); it only decides whether an
// external first navigation may leave to the system browser.
const onCreate = main.slice(main.indexOf("override fun onCreateWindow"),
  main.indexOf("override fun onCloseWindow"));
assert.ok(!onCreate.includes("routeTrafficBlocked() || !isUserGesture"),
  "Android popup creation must not require a user gesture");
assert.ok(!onCreate.includes("!isUserGesture"),
  "gesture never gates popup birth");
assert.match(onCreate, /Popup ditahan: VPN belum terbukti/,
  "route-blocked popup copy stays honest (ID)");
assert.match(onCreate, /Popup held: the VPN is not proven/,
  "route-blocked popup copy stays honest (EN)");
ok("Android async popup opens; route gate + honest copy kept");

// Android: an external first navigation from a gesture-less
// popup is refused in place, never thrown to the system
// browser; with a gesture the old target=_blank behaviour
// stays. about:blank placeholder navigation in the popup
// is allowed so window.open() -> navigate patterns work.

assert.match(main, /Session popup lane/,
  "Android https session popup stays in account route");
assert.match(main, /External popup held/,
  "unsafe external popup explains itself (EN)");
assert.match(main, /Popup ke situs luar ditahan/,
  "unsafe external popup explains itself (ID)");
assert.match(main, /isForMainFrame == false[\s\S]{0,200}url\.scheme == "https"/,
  "https subframe (vault/live-view iframe) loads in-route");
for (const src of [main, extlink, extKt]) {
  assert.ok(src.includes('"meta.ai"') || src.includes("'meta.ai'"),
    "meta.ai is an in-app host on every platform");
}
ok("Android gesture-less external popup never leaks to system browser");

// Desktop: about:blank popup is the async-open placeholder,
// not a phishing page; data:/blob: stay denied. The popup's
// own navigation policy then decides the real target.
const onNew = lib.slice(lib.indexOf(".on_new_window"),
  lib.indexOf(".on_download({", lib.indexOf(".on_new_window")));
assert.ok(!onNew.includes('matches!(url.scheme(), "data" | "blob" | "about")'),
  "desktop must not deny about:blank popups outright");
assert.match(onNew, /matches!\(url\.scheme\(\), "data" \| "blob"\)/,
  "desktop still denies data:/blob: popups");
assert.match(onNew, /url\.scheme\(\) == "about"[\s\S]{0,300}blank/,
  "desktop allows only about:blank placeholders");
ok("desktop about:blank popup placeholder allowed, data/blob denied");

// Server Slim/Full: a popup page becomes the viewer page
// (screenshot/click/type follow it) and closing it returns
// to the account page; popup flood is capped.
assert.match(engine, /context\.on\("page"/,
  "server adopts popup pages");
assert.match(engine, /entry\.pages/,
  "server tracks page stack per account");
assert.match(engine, /MAX_POPUP|popup.*cap|pages\.length > /i,
  "server caps popup flood");
ok("server popup visible in viewer, flood capped");

console.log(`\nALL ${passed} CHECKS PASSED`);

// Session lane twins: wrapper forwards async opens with a
// recent trusted click, desktop popup starting on muse.ai
// is not closed by auth-return, server RTC not undefined.
assert.match(extlink, /lastTrustedClickAt/);
assert.match(extKt, /lastTrustedClickAt/);
assert.match(lib, /session_popup/);
assert.match(lib, /oauth_popup \|\| session_popup/);
assert.ok(!engine.includes('Object.defineProperty(window, k, { value: undefined })'),
  "server RTC must not be undefined (takeover live view)");
ok("session lane: intent wrapper + desktop auth-return fix + server RTC");
