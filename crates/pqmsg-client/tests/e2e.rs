//! End to end: a real server on a random port and real clients over
//! WebSockets.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqmsg_client::{Client, ClientState, Event, Group, new_group_id};
use pqmsg_proto::Decode;
use pqmsg_server::{Config, Server, serve};
use tokio::time::timeout;

async fn start_server(name: &str) -> (String, Arc<Server>) {
    let dir = std::env::temp_dir().join(format!("pqmsg-e2e-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let config = Config { listen: "127.0.0.1:0".into(), data_dir: dir, web_root: None, sync: pqmsg_store::Sync::Never };
    let server = Server::open(config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(serve(server.clone(), listener));
    (url, server)
}

async fn client(url: &str, handle: &str) -> (Client, Arc<Mutex<Vec<u8>>>) {
    let saved = Arc::new(Mutex::new(Vec::new()));
    let s2 = saved.clone();
    let c = Client::connect(url, ClientState::new(), move |b| *s2.lock().unwrap() = b.to_vec()).await.unwrap();
    c.set_handle(handle).await.unwrap();
    (c, saved)
}

async fn next_message(c: &mut Client) -> pqmsg_client::IncomingMessage {
    loop {
        match timeout(Duration::from_secs(10), c.next_event()).await.expect("timed out").expect("closed") {
            Event::Message(m) => return m,
            _ => continue,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_users_talk() {
    let (url, _server) = start_server("talk").await;
    let (alice, _) = client(&url, "alice").await;
    let (mut bob, _) = client(&url, "bob").await;

    let id = alice.send_text("@bob", "hello bob").await.unwrap();
    let m = next_message(&mut bob).await;
    assert_eq!(m.text, "hello bob");
    assert_eq!(m.id, id);
    assert_eq!(m.from_handle.as_deref(), Some("alice"));

    bob.send_text("@alice", "hi alice").await.unwrap();
    let mut alice = alice;
    let m = next_message(&mut alice).await;
    assert_eq!(m.text, "hi alice");

    for i in 0..20 {
        alice.send_text("@bob", &format!("msg {i}")).await.unwrap();
    }
    for i in 0..20 {
        assert_eq!(next_message(&mut bob).await.text, format!("msg {i}"));
    }

    let sa = alice.safety_number(bob.user_id()).await.unwrap();
    let sb = bob.safety_number(alice.user_id()).await.unwrap();
    assert_eq!(sa, sb);
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_delivery_and_state_restore() {
    let (url, _server) = start_server("offline").await;
    let (alice, _) = client(&url, "alice").await;
    let (mut bob, bob_state) = client(&url, "bob").await;

    // A session exists on both sides before Bob goes away.
    alice.send_text("@bob", "first").await.unwrap();
    assert_eq!(next_message(&mut bob).await.text, "first");
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Bob is offline: messages wait on the server.
    alice.send_text("@bob", "while you were away").await.unwrap();
    alice.send_text("@bob", "and one more").await.unwrap();

    // Bob comes back from his saved state and picks up the same session.
    let state = ClientState::from_bytes(&bob_state.lock().unwrap()).unwrap();
    let mut bob = Client::connect(&url, state, |_| {}).await.unwrap();
    assert_eq!(next_message(&mut bob).await.text, "while you were away");
    assert_eq!(next_message(&mut bob).await.text, "and one more");
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_fan_out() {
    let (url, _server) = start_server("group").await;
    let (alice, _) = client(&url, "alice").await;
    let (mut bob, _) = client(&url, "bob").await;
    let (mut carol, _) = client(&url, "carol").await;
    let group = Group {
        id: new_group_id(),
        name: "lattice club".into(),
        members: vec![alice.user_id(), bob.user_id(), carol.user_id()],
    };
    alice.send_group(&group, "welcome").await.unwrap();
    for c in [&mut bob, &mut carol] {
        let m = next_message(c).await;
        assert_eq!(m.text, "welcome");
        assert_eq!(m.group.as_ref().unwrap().name, "lattice club");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn handles_are_unique_and_unknown_users_fail() {
    let (url, _server) = start_server("handles").await;
    let (alice, _) = client(&url, "alice").await;
    let other = Client::connect(&url, ClientState::new(), |_| {}).await.unwrap();
    assert!(other.set_handle("alice").await.is_err());
    assert!(alice.send_text("@nobody", "hi").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_server_pin_is_refused() {
    let (url, _server) = start_server("pin").await;
    let mut state = ClientState::new();
    state.server_pin = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
    assert!(Client::connect(&url, state, |_| {}).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn server_stores_only_ciphertext() {
    let (url, server) = start_server("opaque").await;
    let (alice, _) = client(&url, "alice").await;
    let (bob, _) = client(&url, "bob").await;
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let secret = "the eagle lands at midnight";
    alice.send_text("@bob", secret).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let log = std::fs::read(server.db.store().path()).unwrap();
    assert!(!log.windows(secret.len()).any(|w| w == secret.as_bytes()), "plaintext found in the server's data");
}

/// Waits until the last saved state holds `n` unconfirmed messages.
async fn saved_unconfirmed(saved: &Arc<Mutex<Vec<u8>>>, n: usize) -> ClientState {
    for _ in 0..200 {
        let bytes = saved.lock().unwrap().clone();
        if let Ok(s) = ClientState::from_bytes(&bytes)
            && s.unconfirmed().len() == n
        {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the state never held {n} unconfirmed message(s)");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_the_app_never_read_survives_a_crash() {
    let (url, _server) = start_server("crash").await;
    let (alice, _) = client(&url, "alice").await;
    let (bob, bob_state) = client(&url, "bob").await;

    // Bob's client decrypts and acknowledges the message, but the program
    // stops before the application reads it.
    alice.send_text("@bob", "do not lose me").await.unwrap();
    let state = saved_unconfirmed(&bob_state, 1).await;
    drop(bob);

    let mut bob = Client::connect(&url, state, |_| {}).await.unwrap();
    let m = next_message(&mut bob).await;
    assert_eq!(m.text, "do not lose me");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_the_app_read_does_not_come_back() {
    let (url, _server) = start_server("read").await;
    let (alice, _) = client(&url, "alice").await;
    let (mut bob, bob_state) = client(&url, "bob").await;

    alice.send_text("@bob", "read me once").await.unwrap();
    assert_eq!(next_message(&mut bob).await.text, "read me once");
    saved_unconfirmed(&bob_state, 0).await;
    drop(bob);
    // Let the old connection close, then start from the latest saved state,
    // as a restarted program would.
    tokio::time::sleep(Duration::from_millis(300)).await;

    alice.send_text("@bob", "and then this").await.unwrap();
    let state = ClientState::from_bytes(&bob_state.lock().unwrap()).unwrap();
    let mut bob = Client::connect(&url, state, |_| {}).await.unwrap();
    assert_eq!(next_message(&mut bob).await.text, "and then this");
}
