// The pqmsg live demo: two clients in one page, and the wire between them.
//
// Each person runs the real pqmsg client (Rust compiled to WebAssembly)
// with their own identity, connected to the same pqmsgd. The middle column
// shows every frame as it crosses the network: only sizes and ciphertext.
//
// Add ?play to the URL to run a scripted conversation (used for the video),
// and ?theme=dark or ?theme=light to pick a theme.

import { PqmsgClient, localStorageStore } from "./sdk/dist/index.js";

const params = new URLSearchParams(location.search);
const wsUrl = params.get("server") ?? `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/`;
const PLAY = params.has("play");
const RESET = params.has("reset");

// ?theme=dark or ?theme=light; otherwise follow the system.
const THEME = params.get("theme") ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
document.documentElement.dataset.theme = THEME;

const $ = (sel, root = document) => root.querySelector(sel);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const frames = $(".frames");
const people = {};

function short(id) {
  return id.slice(0, 10) + "…";
}

function hex(bytes, n = 44) {
  let s = "";
  for (let i = 0; i < Math.min(n, bytes.length); i++) s += bytes[i].toString(16).padStart(2, "0");
  return s.replace(/(.{2})/g, "$1 ").trim() + (bytes.length > n ? " …" : "");
}

function bytesLabel(n) {
  return n >= 10_000 ? `${(n / 1024).toFixed(1)} KB` : `${n.toLocaleString("en-US")} B`;
}

const PQ = /ML-KEM|ML-DSA|HQC|PQXDH|ratchet|prekey/;
const MINOR = /^(Ack|Response$|Response: error|KeyCount|Ping|SetHandle|Lookup|FetchBundle)/;

// In play mode frames are shown one by one, slowly enough to read.
const queue = [];
let draining = false;
function showFrame(...args) {
  if (!PLAY) return addFrame(...args);
  queue.push(args);
  if (draining) return;
  draining = true;
  (async () => {
    while (queue.length) {
      const next = queue.shift();
      addFrame(...next);
      await sleep(MINOR.test(next[3]) ? 90 : 420);
    }
    draining = false;
  })();
}

function addFrame(who, dir, bytes, label) {
  const li = document.createElement("li");
  const name = who === "alice" ? "Alice" : "Bob";
  const route = dir === "out" ? (who === "alice" ? `${name} → server` : `server ← ${name}`) : (who === "alice" ? `${name} ← server` : `server → ${name}`);
  if (PQ.test(label)) li.className = "pq";
  if (MINOR.test(label)) li.className = "minor";
  li.innerHTML = `<div class="head"><span class="route"></span><span class="label"></span><span class="size"></span></div><div class="hex"></div>`;
  $(".route", li).textContent = route;
  $(".label", li).textContent = label;
  $(".label", li).dataset.badge = /ML-DSA/.test(label) ? "ML-DSA" : /HQC/.test(label) ? "ML-KEM + HQC" : "ML-KEM";
  $(".size", li).textContent = bytesLabel(bytes.length);
  $(".hex", li).textContent = hex(bytes);
  frames.append(li);
  while (frames.children.length > 120) frames.firstElementChild.remove();
  frames.scrollTop = frames.scrollHeight;
}

function addBubble(who, text, mine, meta = "") {
  const thread = $(`#${who} .thread`);
  const li = document.createElement("li");
  if (mine) li.className = "mine";
  li.textContent = text;
  if (meta) {
    const m = document.createElement("span");
    m.className = "meta";
    m.textContent = meta;
    li.append(m);
  }
  thread.append(li);
  thread.scrollTop = thread.scrollHeight;
  return li;
}

function addNote(who, text) {
  const li = addBubble(who, text, false);
  li.className = "note";
}

async function start(who, wantHandle) {
  const key = `pqmsg-demo-v2-${who}`;
  if (RESET) localStorage.removeItem(key);
  const el = $(`#${who}`);
  const client = await PqmsgClient.connect(wsUrl, {
    store: localStorageStore(key),
    onFrame: (f) => showFrame(who, f.direction, f.bytes, f.label),
  });
  let handle = client.handle;
  if (!handle) {
    try {
      handle = await client.setHandle(wantHandle);
    } catch {
      // The handle belongs to an identity from an earlier visit.
      handle = await client.setHandle(`${wantHandle}-${Math.random().toString(36).slice(2, 6)}`);
    }
  }
  $(".handle", el).textContent = `@${handle}`;
  $(".uid", el).textContent = short(client.userId);
  $("#fingerprint").textContent = client.serverFingerprint.replace(/(.{5})/g, "$1 ").trim();
  addNote(who, "keys published: signed P-384 + HQC-256, 25 one-time P-384, 25 signed ML-KEM-1024");
  people[who] = { client, handle, el };
  return people[who];
}

function wire(me, other) {
  const { client, el } = people[me];
  const input = $("input", el);
  const button = $("button", el);
  const sent = new Map();

  client.on("message", (m) => {
    addBubble(me, m.text, false, `from @${m.fromHandle ?? short(m.from)}`);
    updateSafety();
  });
  client.on("delivered", (d) => {
    const li = sent.get(d.messageId);
    if (li) $(".meta", li).textContent = "delivered, decrypted on their side";
  });

  async function send(text) {
    const li = addBubble(me, text, true, "encrypting…");
    try {
      const id = await client.send(`@${people[other].handle}`, text);
      sent.set(id, li);
      $(".meta", li).textContent = "sent";
    } catch (e) {
      $(".meta", li).textContent = `not sent: ${e.message}`;
    }
    updateSafety();
  }

  $("form", el).addEventListener("submit", (ev) => {
    ev.preventDefault();
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    send(text);
  });
  input.disabled = false;
  button.disabled = false;
  people[me].send = send;
  people[me].input = input;
}

function updateSafety() {
  const a = people.alice, b = people.bob;
  const na = a.client.safetyNumber(b.client.userId);
  const nb = b.client.safetyNumber(a.client.userId);
  for (const [p, n] of [[a, na], [b, nb]]) {
    if (!n) continue;
    const box = $(".safety", p.el);
    box.hidden = false;
    $("code", box).textContent = n;
    const match = Boolean(na && nb && na === nb);
    box.classList.toggle("match", match);
    $("span", box).textContent = match ? "Safety number, the same on both sides" : "Safety number";
  }
}

async function type(who, text) {
  const { input } = people[who];
  input.focus();
  for (const ch of text) {
    input.value += ch;
    await sleep(28 + Math.random() * 40);
  }
  await sleep(350);
  input.value = "";
  await people[who].send(text);
}

async function play() {
  await sleep(1200);
  await type("alice", "If someone records this chat today, can a quantum computer read it later?");
  await sleep(1600);
  await type("bob", "No. Our session key mixes three kinds of math: elliptic curves, lattices and codes.");
  await sleep(1600);
  await type("alice", "And if AI finds a shortcut through one of them?");
  await sleep(1600);
  await type("bob", "Then the other two still hold. An attacker has to break all three.");
  await sleep(1400);
  await type("alice", "Harvest now, decrypt never.");
}

async function main() {
  try {
    if (PLAY) {
      // One at a time, so each handshake can be read on its own.
      await sleep(900);
      await start("alice", "alice");
      await sleep(2600);
      await start("bob", "bob");
      await sleep(2600);
    } else {
      await Promise.all([start("alice", "alice"), start("bob", "bob")]);
    }
  } catch (e) {
    $("#fingerprint").textContent = `cannot reach ${wsUrl}: ${e.message}`;
    return;
  }
  wire("alice", "bob");
  wire("bob", "alice");
  if (PLAY) play();
}

main();
