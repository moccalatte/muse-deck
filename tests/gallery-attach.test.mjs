// Attach media opens the gallery, not DocumentsUI
// (2027-01-02 user request), without reviving the Photo
// Picker ERR_UPLOAD_FILE_CHANGED failure: picked media is
// staged to a stable cache file before the page sees it.
// Documents / mixed / generic accepts keep OPEN_DOCUMENT.
import assert from "node:assert";
import { readFileSync } from "node:fs";
const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");
const chooser = read("android/app/src/main/java/com/musedeck/app/FileChooser.kt");
const main = read("android/app/src/main/java/com/musedeck/app/MainActivity.kt");
let passed = 0;
const ok = (l) => console.log(`PASS ${++passed} ${l}`);

assert.match(chooser, /ACTION_PICK_IMAGES/);
assert.match(chooser, /EXTRA_PICK_IMAGES_MAX/);
assert.match(chooser, /ACTION_PICK/);
assert.match(chooser, /ACTION_OPEN_DOCUMENT/);
ok("gallery picker for media, documents picker kept");

assert.match(chooser, /fun stagedName\(/);
assert.match(main, /stagePickedFiles\(/);
assert.match(main, /picked-media/);
assert.match(main, /fileChooserGeneration/);
ok("picked files staged to stable cache, generation-guarded");

console.log(`gallery-attach: ${passed} passed`);
