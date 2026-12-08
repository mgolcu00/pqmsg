/**
 * pqmsg for the browser.
 *
 * The whole client (the three-family handshake, PQXDH, the ratchet) is
 * the Rust engine compiled to WebAssembly. This file only adds what a
 * browser provides: a WebSocket, storage, promises and events.
 *
 * ```ts
 * import { PqmsgClient } from "pqmsg";
 *
 * const alice = await PqmsgClient.connect("ws://localhost:7400");
 * await alice.setHandle("alice");
 * alice.on("message", (m) => console.log(m.fromHandle, m.text));
 * // Messages arrive at least once: m.id tells duplicates apart.
 * await alice.send("@bob", "hello from the post-quantum side");
 * ```
 */

import init, { WasmEngine } from "../pkg/pqmsg_wasm.js";

export interface IncomingMessage {
  id: string;
  from: string;
  fromHandle: string | null;
  text: string;
  /** Sender's clock, ms since the epoch. */
  sentAt: number;
  /** When the server queued it, ms since the epoch. */
  queuedAt: number;
  group: { id: string; name: string; members: string[] } | null;
}

export interface Events {
  /** The handshake finished and the server welcomed us. */
  connected: { userId: string; handle: string | null; serverFingerprint: string; queued: number };
  /** The connection dropped; the client reconnects by itself. */
  disconnected: { reason: string };
  message: IncomingMessage;
  /** The peer's device received and decrypted one of our messages. */
  delivered: { peer: string; messageId: string };
  /** First connection to this server: its key fingerprint is now pinned. */
  serverPinned: { fingerprint: string };
  /** A known handle now points at a different identity. Verify before trusting. */
  contactChanged: { handle: string; old: string; new: string };
  undecryptable: { from: string; reason: string };
  /**
   * Every frame on the wire, for inspectors and demos. `label` says what
   * the encrypted frame carries; it is known only to this client.
   */
  frame: { direction: "in" | "out"; bytes: Uint8Array; label: string };
}

/** Where the client keeps its identity and session state. */
export interface StateStore {
  load(): Promise<Uint8Array | null> | Uint8Array | null;
  save(state: Uint8Array): Promise<void> | void;
}

/** Keeps state in `localStorage` under `key`. */
export function localStorageStore(key = "pqmsg"): StateStore {
  return {
    load() {
      const v = localStorage.getItem(key);
      return v ? base64ToBytes(v) : null;
    },
    save(state) {
      localStorage.setItem(key, bytesToBase64(state));
    },
  };
}

/** Keeps state in memory only: a new identity on every page load. */
export function memoryStore(): StateStore {
  let state: Uint8Array | null = null;
  return {
    load: () => state,
    save: (s) => {
      state = s.slice();
    },
  };
}

export interface ConnectOptions {
  /** Defaults to `localStorageStore()`. */
  store?: StateStore;
  /** Where to fetch the wasm from, if not next to the module. */
  wasm?: string | URL;
  /** Send delivery receipts (default true). */
  receipts?: boolean;
  /** Reconnect after a drop (default true). */
  reconnect?: boolean;
  /** Sees every frame from the very first handshake message on. */
  onFrame?: (f: Events["frame"]) => void;
}

type Handler<K extends keyof Events> = (e: Events[K]) => void;
type Pending = { resolve: (v: any) => void; reject: (e: Error) => void };

let ready: Promise<unknown> | null = null;

/** Loads the WebAssembly module once. */
export function load(wasm?: string | URL): Promise<unknown> {
  ready ??= init(wasm ? { module_or_path: wasm } : undefined);
  return ready;
}

export class PqmsgClient {
  private engine!: WasmEngine;
  private ws: WebSocket | null = null;
  private handlers = new Map<keyof Events, Set<Handler<any>>>();
  private ops = new Map<number, Pending>();
  private chain: Promise<void> = Promise.resolve();
  private closed = false;
  private backoff = 500;
  private firstConnect: Pending | null = null;
  private fingerprint = "";
  /** Messages that arrived before anyone listened for them. */
  private unheard: IncomingMessage[] = [];

  private constructor(
    private url: string,
    private store: StateStore,
    private reconnect: boolean,
  ) {}

  /** Connects and finishes the post-quantum handshake. */
  static async connect(url: string, opts: ConnectOptions = {}): Promise<PqmsgClient> {
    await load(opts.wasm);
    const store = opts.store ?? localStorageStore();
    const client = new PqmsgClient(url, store, opts.reconnect ?? true);
    const saved = await store.load();
    client.engine = new WasmEngine(saved ?? undefined);
    client.engine.setReceipts(opts.receipts ?? true);
    if (opts.onFrame) client.on("frame", opts.onFrame);
    await new Promise<void>((resolve, reject) => {
      client.firstConnect = { resolve, reject };
      client.open();
    });
    return client;
  }

  /** This client's user id (derived from its identity keys). */
  get userId(): string {
    return this.engine.userId();
  }

  get handle(): string | null {
    return this.engine.handle() ?? null;
  }

  /** Fingerprint of the server's P-384, ML-KEM-1024 and HQC-256 keys. */
  get serverFingerprint(): string {
    return this.fingerprint;
  }

  on<K extends keyof Events>(event: K, handler: Handler<K>): () => void {
    let set = this.handlers.get(event);
    if (!set) this.handlers.set(event, (set = new Set()));
    set.add(handler);
    if (event === "message" && this.unheard.length) {
      queueMicrotask(() => {
        for (const m of this.unheard.splice(0)) this.deliver(m);
        this.pump();
      });
    }
    return () => set!.delete(handler);
  }

  /** Claims `@handle` on the server. */
  setHandle(handle: string): Promise<string> {
    return this.op(() => this.engine.setHandle(handle)).then((d) => d.handle);
  }

  /** Sends a text to `@handle` or `id:<user id>`. Resolves with the message id. */
  send(to: string, text: string): Promise<string> {
    return this.op(() => this.engine.sendText(to, text)).then((d) => d.messageId);
  }

  /** Sends to every member of a group; each gets their own encrypted copy. */
  sendGroup(group: { id?: string; name: string; members: string[] }, text: string): Promise<string> {
    return this.op(() => this.engine.sendGroup(group.id ?? "", group.name, group.members, text)).then(
      (d) => d.messageId,
    );
  }

  /** Finds a user by handle. */
  lookup(who: string): Promise<{ userId: string; handle: string | null }> {
    return this.op(() => this.engine.lookup(who)).then((d) => ({ userId: d.userId, handle: d.handle }));
  }

  /** 60 digits to compare with a peer out of band. */
  safetyNumber(peerUserId: string): string | null {
    return this.engine.safetyNumber(peerUserId) ?? null;
  }

  close(): void {
    this.closed = true;
    this.ws?.close();
  }

  // -------------------------------------------------------------- internals

  private emit<K extends keyof Events>(event: K, data: Events[K]): void {
    this.handlers.get(event)?.forEach((h) => {
      try {
        h(data);
      } catch (e) {
        console.error(e);
      }
    });
  }

  private op(start: () => number): Promise<any> {
    return new Promise((resolve, reject) => {
      let id: number;
      try {
        id = start();
      } catch (e) {
        reject(e instanceof Error ? e : new Error(String(e)));
        return;
      }
      this.ops.set(id, { resolve, reject });
      this.pump();
    });
  }

  private open(): void {
    const ws = new WebSocket(this.url);
    ws.binaryType = "arraybuffer";
    this.ws = ws;
    ws.onopen = () => {
      this.engine.connected();
      this.pump();
    };
    ws.onmessage = (ev) => {
      const bytes = new Uint8Array(ev.data as ArrayBuffer);
      this.engine.receive(bytes);
      this.emit("frame", { direction: "in", bytes, label: this.engine.lastReceivedLabel() });
      this.pump();
    };
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = null;
      this.engine.disconnected();
      this.pump();
      if (this.firstConnect) {
        this.firstConnect.reject(new Error(`cannot connect to ${this.url}`));
        this.firstConnect = null;
        return;
      }
      this.emit("disconnected", { reason: "connection closed" });
      if (!this.closed && this.reconnect) {
        setTimeout(() => this.open(), this.backoff);
        this.backoff = Math.min(this.backoff * 2, 30_000);
      }
    };
  }

  /**
   * Drains events, saves state if it changed, then sends frames. Runs one
   * at a time: the save must land before the frames that depend on it.
   */
  private pump(): void {
    this.chain = this.chain.then(() => this.pumpOnce()).catch((e) => console.error("pqmsg:", e));
  }

  private async pumpOnce(): Promise<void> {
    const events = [];
    for (let ev = this.engine.pollEvent(); ev; ev = this.engine.pollEvent()) events.push(ev);
    // Save first: listeners only see messages that are already stored.
    if (this.engine.takeDirty()) await this.store.save(this.engine.save());
    for (const ev of events) this.dispatch(ev);
    // Confirmed messages leave the stored inbox.
    if (this.engine.takeDirty()) await this.store.save(this.engine.save());
    for (let f = this.engine.pollTransmitLabeled(); f; f = this.engine.pollTransmitLabeled()) {
      if (this.ws?.readyState !== WebSocket.OPEN) break;
      this.emit("frame", { direction: "out", bytes: f.bytes, label: f.label });
      this.ws.send(f.bytes);
    }
  }

  private dispatch(ev: any): void {
    switch (ev.type) {
      case "done":
      case "failed": {
        const p = this.ops.get(ev.op);
        if (!p) return;
        this.ops.delete(ev.op);
        if (ev.type === "done") p.resolve(ev);
        else p.reject(new Error(ev.error));
        return;
      }
      case "connected":
        this.fingerprint = ev.serverFingerprint;
        this.backoff = 500;
        this.firstConnect?.resolve(undefined);
        this.firstConnect = null;
        this.emit("connected", ev);
        return;
      case "fatal":
        this.firstConnect?.reject(new Error(ev.error));
        this.firstConnect = null;
        this.ws?.close();
        return;
      case "message":
        this.deliver(ev);
        return;
      default:
        this.emit(ev.type, ev);
    }
  }

  /**
   * Hands a message to the "message" listeners, then confirms it so it
   * leaves the stored inbox. With no listener yet, it waits for one: a
   * message that was never shown comes back after a restart.
   */
  private deliver(m: IncomingMessage): void {
    if (!this.handlers.get("message")?.size) {
      this.unheard.push(m);
      return;
    }
    this.emit("message", m);
    this.engine.confirm(m.id);
  }
}

function bytesToBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

function base64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
