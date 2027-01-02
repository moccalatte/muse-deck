// Lazy roomchat loading (desktop shell).
//
// roomchat.ts is roughly half the shell bundle, but its
// background poll is what delivers room notifications and the
// unread badge — so it may only stay unloaded while the user
// has no saved room to be notified about. This module holds
// the two pure pieces of that decision, with no imports, so
// tests can transpile it alone (same pattern as roomchat.ts):
//
// - hasSavedRooms: a generous peek at the persisted room
//   store. False negatives are the dangerous direction (a
//   saved room would silently stop notifying until the Room
//   page is opened), so anything that might migrate to a
//   room counts; a false positive only loads the chunk, which
//   is exactly the old eager behaviour.
// - createLazyLoader: single-flight async load that resets
//   on failure, so the next trigger (Room panel, notification
//   click, chime) retries instead of caching a dead promise.

/** localStorage key of the persisted room store (LS in
 *  roomchat.ts). Duplicated here because importing roomchat
 *  to read it would defeat the lazy load. */
export const ROOM_STORE_LS_KEY = "muse-deck.roomchat";

export function hasSavedRooms(raw: string | null): boolean {
  if (!raw) return false;
  try {
    const r = JSON.parse(raw) as Record<string, unknown> | null;
    if (!r || typeof r !== "object") return false;
    // Current shape: a rooms list (entries are validated by
    // migrateRoomStore on load; here any non-empty list is
    // enough to owe the user their notifications).
    if (Array.isArray(r.rooms)) return r.rooms.length > 0;
    // Legacy single-room shape {room, token, ...} migrates to
    // a one-room list.
    return typeof r.room === "string" && r.room !== "" &&
      typeof r.token === "string" && r.token !== "";
  } catch {
    // Corrupt JSON migrates to an empty store on load; no
    // room exists to notify about.
    return false;
  }
}

export interface LazyLoader<T> {
  /** Load once; concurrent callers share the flight. A
   *  failure clears the flight so the next call retries. */
  ensure(): Promise<T>;
  /** The loaded value, or null while unloaded/failed. */
  peek(): T | null;
}

export function createLazyLoader<T>(
  load: () => Promise<T>,
): LazyLoader<T> {
  let flight: Promise<T> | null = null;
  let value: T | null = null;
  return {
    ensure(): Promise<T> {
      if (value !== null) return Promise.resolve(value);
      if (!flight) {
        flight = load().then(
          (v) => { value = v; return v; },
          (e) => { flight = null; throw e; },
        );
      }
      return flight;
    },
    peek(): T | null { return value; },
  };
}

// ------------------------------------------------- shell helpers
// The notification chime and the honest clipboard helper used
// to live in roomchat.ts, which meant the first notification
// ding (or a diagnostics copy) fetched + initialised the whole
// room chunk for a user with no saved room — exactly the load
// the lazy split exists to avoid. They live here, in the small
// always-loaded module; roomchat.ts imports + re-exports them.

/** localStorage key for room-notify prefs + per-room state. */
export const ROOM_NOTIFY_LS_KEY = "muse-deck.roomNotify.v1";

export type ChimeId = "chime" | "bell" | "soft";

const CHIMES: ChimeId[] = ["chime", "bell", "soft"];

export const isChime = (v: unknown): v is ChimeId =>
  typeof v === "string" && (CHIMES as string[]).includes(v);

/** Copy text, returning whether it actually landed on the
 *  clipboard. Every caller must branch on the boolean: claiming
 *  "copied" after a failed copy sends the user to paste a stale
 *  clipboard (possibly an old invite link) believing it is new.
 *  Clipboard API first, textarea+execCommand fallback for webviews
 *  without it; both failing is a plain false, never a throw. */
export async function copyTextToClipboard(
  text: string,
  nav: { clipboard?: { writeText(t: string): Promise<void> } } = navigator,
  doc: Document = document,
): Promise<boolean> {
  try {
    if (nav.clipboard?.writeText) {
      await nav.clipboard.writeText(text);
      return true;
    }
  } catch { /* fall through to the textarea path */ }
  try {
    const ta = doc.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    doc.body.appendChild(ta);
    try {
      ta.focus?.();
      ta.select?.();
      ta.setSelectionRange?.(0, text.length);
      return doc.execCommand("copy");
    } finally {
      ta.remove();
    }
  } catch {
    return false;
  }
}

// ---------------------------------------------------------- chimes
// Premium = soft attack, harmonic partials, long exponential decay
// and a whisper of feedback-delay space — never a square beep. The
// specs are data so tests can pin the character without audio.

export interface ChimeNote {
  freq: number;
  /** Seconds after the phrase starts. */
  at: number;
  dur: number;
  gain: number;
  /** Harmonic multipliers above the fundamental (1 = fundamental). */
  partials: number[];
}

export const CHIME_SPECS: Record<ChimeId, { notes: ChimeNote[] }> = {
  // Bright two-note marimba-ish chime (E6 -> B6 sparkle).
  chime: { notes: [
    { freq: 1318.5, at: 0, dur: 0.9, gain: 0.16, partials: [1, 2, 3.01] },
    { freq: 1975.5, at: 0.14, dur: 1.1, gain: 0.11, partials: [1, 2, 2.99] },
  ] },
  // Single struck bell with inharmonic partials, slower ring.
  bell: { notes: [
    { freq: 1046.5, at: 0, dur: 1.8, gain: 0.15, partials: [1, 2.02, 2.74, 3.76] },
    { freq: 1568, at: 0.22, dur: 1.4, gain: 0.07, partials: [1, 2.02, 2.74] },
  ] },
  // Low, warm two-note for quiet rooms (E5 -> B5).
  soft: { notes: [
    { freq: 659.3, at: 0, dur: 1.0, gain: 0.14, partials: [1, 2] },
    { freq: 987.8, at: 0.18, dur: 1.2, gain: 0.1, partials: [1, 2, 3] },
  ] },
};

interface AudioLike {
  currentTime: number;
  state?: string;
  destination: unknown;
  resume?: () => Promise<void>;
  createOscillator: () => {
    type: string;
    frequency: { value: number };
    connect: (n: unknown) => unknown;
    start: (t: number) => void;
    stop: (t: number) => void;
  };
  createGain: () => {
    gain: {
      value: number;
      setValueAtTime: (v: number, t: number) => void;
      linearRampToValueAtTime: (v: number, t: number) => void;
      exponentialRampToValueAtTime: (v: number, t: number) => void;
    };
    connect: (n: unknown) => unknown;
  };
  createBiquadFilter?: () => {
    type: string;
    frequency: { value: number };
    Q: { value: number };
    connect: (n: unknown) => unknown;
  };
  createDelay?: () => {
    delayTime: { value: number };
    connect: (n: unknown) => unknown;
  };
}

/** The user's chosen chime, read from the shared notify store so
 *  the shell's notification-sound listener and the room page's
 *  test button always agree. */
export function chimeChoiceFromStorage(): ChimeId {
  try {
    const raw = JSON.parse(
      localStorage.getItem(ROOM_NOTIFY_LS_KEY) || "{}") as
      { prefs?: { chime?: unknown } };
    return isChime(raw.prefs?.chime) ? raw.prefs.chime : "chime";
  } catch {
    return "chime";
  }
}

let sharedCtx: AudioLike | null = null;

/** Play a chime. Returns false (never throws) when audio is
 *  unavailable — sound is decoration, not a failure mode. */
export function playChime(id: string, ctx?: AudioLike | null): boolean {
  try {
    let audio = ctx;
    if (audio === undefined) {
      if (!sharedCtx) {
        const Ctor = (globalThis as { AudioContext?: new () => AudioLike })
          .AudioContext;
        if (!Ctor) return false;
        sharedCtx = new Ctor();
      }
      audio = sharedCtx;
    }
    if (!audio) return false;
    if (audio.state === "suspended") {
      // Scheduling into a suspended context queues the chime
      // until the next user gesture — a stale ding minutes
      // later, detached from its notification. Resume first and
      // only play if it actually starts promptly.
      const target = audio;
      const resumed = target.resume?.();
      if (!resumed) return false;
      const askedAt = Date.now();
      void resumed.then(() => {
        if (target.state === "running" &&
            Date.now() - askedAt < 2000) {
          playChime(id, target);
        }
      }).catch(() => {});
      return true;
    }
    if (audio.state === "closed") return false;
    const spec = CHIME_SPECS[isChime(id) ? id : "chime"];
    const t0 = audio.currentTime + 0.01;

    const master = audio.createGain();
    master.gain.value = 0.9;
    // Gentle lowpass keeps partials silky instead of glassy.
    let head: unknown = master;
    if (audio.createBiquadFilter) {
      const filter = audio.createBiquadFilter();
      filter.type = "lowpass";
      filter.frequency.value = 5200;
      filter.Q.value = 0.4;
      master.connect(filter);
      head = filter;
    }
    (head as { connect: (n: unknown) => unknown }).connect(audio.destination);
    // A short feedback delay reads as room space, not echo.
    if (audio.createDelay) {
      const delay = audio.createDelay();
      delay.delayTime.value = 0.16;
      const feedback = audio.createGain();
      feedback.gain.value = 0.18;
      const wet = audio.createGain();
      wet.gain.value = 0.12;
      master.connect(delay);
      delay.connect(feedback);
      feedback.connect(delay);
      delay.connect(wet);
      wet.connect(audio.destination);
    }

    for (const note of spec.notes) {
      note.partials.forEach((partial, index) => {
        const osc = audio.createOscillator();
        osc.type = "sine";
        osc.frequency.value = note.freq * partial;
        const gain = audio.createGain();
        const start = t0 + note.at;
        const peak = note.gain / (index + 1) ** 1.6;
        // Soft attack (no click), exponential ring-out.
        gain.gain.setValueAtTime(0.0001, start);
        gain.gain.linearRampToValueAtTime(peak, start + 0.012);
        gain.gain.exponentialRampToValueAtTime(0.0001, start + note.dur);
        osc.connect(gain);
        gain.connect(master);
        osc.start(start);
        osc.stop(start + note.dur + 0.05);
      });
    }
    return true;
  } catch {
    return false;
  }
}

