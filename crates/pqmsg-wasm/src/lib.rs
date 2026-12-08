//! The pqmsg client engine for JavaScript. The web SDK (`sdk/web`) wraps
//! this with a WebSocket, storage and promises; use that instead of these
//! bindings directly.

#![forbid(unsafe_code)]

use js_sys::{Array, Object, Reflect, Uint8Array};
use pqmsg_client::{ClientState, Engine, Event, Group, Outcome, Target, UserId};
use pqmsg_proto::Decode;
use wasm_bindgen::prelude::*;

fn now_ms() -> u64 {
    js_sys::Date::now() as u64
}

fn obj(kind: &str) -> Object {
    let o = Object::new();
    set(&o, "type", kind);
    o
}

fn set(o: &Object, k: &str, v: impl Into<JsValue>) {
    let _ = Reflect::set(o, &JsValue::from_str(k), &v.into());
}

fn opt_str(v: Option<String>) -> JsValue {
    v.map(JsValue::from).unwrap_or(JsValue::NULL)
}

fn group_js(g: &Group) -> Object {
    let o = Object::new();
    set(&o, "id", pqmsg_proto::id::base32(&g.id));
    set(&o, "name", g.name.as_str());
    let members = Array::new();
    for m in &g.members {
        members.push(&JsValue::from(m.to_string()));
    }
    set(&o, "members", members);
    o
}

fn event_js(ev: Event) -> Object {
    match ev {
        Event::Connected { user, handle, server_fingerprint, queued } => {
            let o = obj("connected");
            set(&o, "userId", user.to_string());
            set(&o, "handle", opt_str(handle));
            set(&o, "serverFingerprint", server_fingerprint);
            set(&o, "queued", queued as f64);
            o
        }
        Event::ServerPinned { fingerprint } => {
            let o = obj("serverPinned");
            set(&o, "fingerprint", fingerprint);
            o
        }
        Event::Message(m) => {
            let o = obj("message");
            set(&o, "id", m.id.to_string());
            set(&o, "from", m.from.to_string());
            set(&o, "fromHandle", opt_str(m.from_handle));
            set(&o, "text", m.text);
            set(&o, "sentAt", m.sent_at as f64);
            set(&o, "queuedAt", m.queued_at as f64);
            set(&o, "group", m.group.as_ref().map(|g| JsValue::from(group_js(g))).unwrap_or(JsValue::NULL));
            o
        }
        Event::Delivered { peer, message_id } => {
            let o = obj("delivered");
            set(&o, "peer", peer.to_string());
            set(&o, "messageId", message_id.to_string());
            o
        }
        Event::Done { op, outcome } => {
            let o = obj("done");
            set(&o, "op", op as f64);
            match outcome {
                Outcome::HandleSet(h) => set(&o, "handle", h),
                Outcome::Sent { message_id, recipients } => {
                    set(&o, "messageId", message_id.to_string());
                    set(&o, "recipients", recipients as f64);
                }
                Outcome::Found { user, handle } => {
                    set(&o, "userId", user.to_string());
                    set(&o, "handle", opt_str(handle));
                }
            }
            o
        }
        Event::Failed { op, error } => {
            let o = obj("failed");
            set(&o, "op", op as f64);
            set(&o, "error", error);
            o
        }
        Event::Undecryptable { from, reason } => {
            let o = obj("undecryptable");
            set(&o, "from", from.to_string());
            set(&o, "reason", reason);
            o
        }
        Event::ContactChanged { handle, old, new } => {
            let o = obj("contactChanged");
            set(&o, "handle", handle);
            set(&o, "old", old.to_string());
            set(&o, "new", new.to_string());
            o
        }
        Event::Fatal(e) => {
            let o = obj("fatal");
            set(&o, "error", e);
            o
        }
    }
}

fn err(e: impl core::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

/// The sans-IO client engine.
#[wasm_bindgen]
pub struct WasmEngine {
    engine: Engine,
}

#[wasm_bindgen]
impl WasmEngine {
    /// A new engine. Pass saved state to restore an identity, or nothing to
    /// make a new one.
    #[wasm_bindgen(constructor)]
    pub fn new(state: Option<Vec<u8>>) -> Result<WasmEngine, JsError> {
        let state = match state {
            Some(b) if !b.is_empty() => ClientState::from_bytes(&b).map_err(err)?,
            _ => ClientState::new(),
        };
        Ok(Self { engine: Engine::new(state).with_clock(now_ms) })
    }

    #[wasm_bindgen(js_name = userId)]
    pub fn user_id(&self) -> String {
        self.engine.state().user_id().to_string()
    }

    pub fn handle(&self) -> Option<String> {
        self.engine.state().handle.clone()
    }

    #[wasm_bindgen(js_name = serverPin)]
    pub fn server_pin(&self) -> Option<String> {
        self.engine.state().server_pin.clone()
    }

    #[wasm_bindgen(js_name = isReady)]
    pub fn is_ready(&self) -> bool {
        self.engine.is_ready()
    }

    #[wasm_bindgen(js_name = setReceipts)]
    pub fn set_receipts(&mut self, on: bool) {
        self.engine.receipts = on;
    }

    pub fn connected(&mut self) {
        self.engine.connected();
    }

    pub fn disconnected(&mut self) {
        self.engine.disconnected();
    }

    pub fn receive(&mut self, frame: &[u8]) {
        self.engine.receive(frame);
    }

    #[wasm_bindgen(js_name = pollTransmit)]
    pub fn poll_transmit(&mut self) -> Option<Uint8Array> {
        self.engine.poll_transmit().map(|f| Uint8Array::from(f.as_slice()))
    }

    /// `{ bytes, label }` for the next frame to send, or null.
    #[wasm_bindgen(js_name = pollTransmitLabeled)]
    pub fn poll_transmit_labeled(&mut self) -> JsValue {
        match self.engine.poll_transmit_labeled() {
            Some((f, label)) => {
                let o = Object::new();
                set(&o, "bytes", Uint8Array::from(f.as_slice()));
                set(&o, "label", label);
                o.into()
            }
            None => JsValue::NULL,
        }
    }

    /// What the frame given to the last `receive` was.
    #[wasm_bindgen(js_name = lastReceivedLabel)]
    pub fn last_received_label(&self) -> String {
        self.engine.last_received_label().to_owned()
    }

    #[wasm_bindgen(js_name = pollEvent)]
    pub fn poll_event(&mut self) -> JsValue {
        self.engine.poll_event().map(|e| JsValue::from(event_js(e))).unwrap_or(JsValue::NULL)
    }

    /// The application has message `id` (its base32 form); it can leave the
    /// saved inbox. Until then it is emitted again after a restart.
    pub fn confirm(&mut self, id: &str) -> bool {
        let Some(bytes) = pqmsg_proto::id::base32_decode(id).and_then(|b| <[u8; 16]>::try_from(b).ok()) else {
            return false;
        };
        self.engine.confirm(&pqmsg_client::MessageId(bytes))
    }

    #[wasm_bindgen(js_name = takeDirty)]
    pub fn take_dirty(&mut self) -> bool {
        self.engine.take_dirty()
    }

    pub fn save(&self) -> Uint8Array {
        Uint8Array::from(self.engine.save().as_slice())
    }

    #[wasm_bindgen(js_name = setHandle)]
    pub fn set_handle(&mut self, handle: &str) -> f64 {
        self.engine.set_handle(handle) as f64
    }

    pub fn lookup(&mut self, who: &str) -> Result<f64, JsError> {
        let t = Target::parse(who).map_err(err)?;
        Ok(self.engine.lookup(&t) as f64)
    }

    #[wasm_bindgen(js_name = sendText)]
    pub fn send_text(&mut self, to: &str, text: &str) -> Result<f64, JsError> {
        let t = Target::parse(to).map_err(err)?;
        Ok(self.engine.send_text(&t, text) as f64)
    }

    /// `groupId` is base32 (or empty for a new group), `members` are user ids.
    #[wasm_bindgen(js_name = sendGroup)]
    pub fn send_group(&mut self, group_id: &str, name: &str, members: Vec<String>, text: &str) -> Result<f64, JsError> {
        let id = if group_id.is_empty() {
            pqmsg_client::new_group_id()
        } else {
            pqmsg_proto::id::base32_decode(group_id)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .ok_or_else(|| JsError::new("bad group id"))?
        };
        let members = members.iter().map(|m| m.parse::<UserId>()).collect::<Result<Vec<_>, _>>().map_err(err)?;
        let g = Group { id, name: name.to_owned(), members };
        Ok(self.engine.send_group(&g, text) as f64)
    }

    #[wasm_bindgen(js_name = safetyNumber)]
    pub fn safety_number(&self, peer: &str) -> Option<String> {
        let id = peer.parse::<UserId>().ok()?;
        self.engine.safety_number(&id)
    }
}
