//! Load test: many clients sending to each other through one server.
//!
//!     pqmsgd --sync always --data /tmp/pqmsg-load &
//!     cargo run --release -p pqmsg-client --example load -- ws://127.0.0.1:7400 50 200
//!
//! Every message is a full end-to-end send: ratchet encryption, the
//! server's durable queue, delivery, decryption, a delivery receipt and an
//! acknowledgement.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqmsg_client::{Client, ClientState, Event};

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let url = args.get(1).cloned().unwrap_or_else(|| "ws://127.0.0.1:7400".into());
    let pairs: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(50);
    let per: usize = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(200);

    let t0 = Instant::now();
    let mut senders = Vec::new();
    let mut receivers = Vec::new();
    for i in 0..pairs {
        let tag = format!("{:x}", now_ms() % 0xffff);
        let a = Client::connect(&url, ClientState::new(), |_| {}).await.expect("connect");
        let b = Client::connect(&url, ClientState::new(), |_| {}).await.expect("connect");
        let hb = b.set_handle(&format!("lb{tag}{i}")).await.expect("handle");
        senders.push((a, format!("@{hb}")));
        receivers.push(b);
    }
    println!("{} clients connected and registered in {:.2?}", pairs * 2, t0.elapsed());

    let start = Instant::now();
    let mut tasks = Vec::new();
    for (mut b, (a, to)) in receivers.into_iter().zip(senders) {
        tasks.push(tokio::spawn(async move {
            let send = async {
                for n in 0..per {
                    a.send_text(&to, &format!("load message {n}")).await.expect("send");
                }
            };
            let recv = async {
                let mut lat = Vec::with_capacity(per);
                while lat.len() < per {
                    match tokio::time::timeout(Duration::from_secs(30), b.next_event()).await {
                        Ok(Some(Event::Message(m))) => lat.push(now_ms().saturating_sub(m.sent_at)),
                        Ok(Some(_)) => {}
                        _ => panic!("receiver stalled"),
                    }
                }
                lat
            };
            let ((), lat) = tokio::join!(send, recv);
            lat
        }));
    }
    let mut lat: Vec<u64> = Vec::new();
    for t in tasks {
        lat.extend(t.await.expect("task"));
    }
    let secs = start.elapsed().as_secs_f64();
    lat.sort_unstable();
    let p = |q: f64| lat[((lat.len() as f64 - 1.0) * q) as usize];
    println!(
        "{} messages end to end in {secs:.2} s: {:.0} msg/s, latency p50 {} ms, p99 {} ms",
        lat.len(),
        lat.len() as f64 / secs,
        p(0.5),
        p(0.99)
    );
}
