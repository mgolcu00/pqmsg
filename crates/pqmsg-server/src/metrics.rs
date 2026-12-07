//! Counters, served in the Prometheus text format at `/metrics`.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct Metrics {
    pub connections_total: AtomicU64,
    pub connections_open: AtomicU64,
    pub handshakes_failed: AtomicU64,
    pub messages_queued: AtomicU64,
    pub messages_delivered: AtomicU64,
    pub messages_acked: AtomicU64,
    pub bundles_served: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub requests_rejected: AtomicU64,
}

pub fn inc(c: &AtomicU64) {
    c.fetch_add(1, Relaxed);
}

pub fn add(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Relaxed);
}

pub fn dec(c: &AtomicU64) {
    c.fetch_sub(1, Relaxed);
}

impl Metrics {
    pub fn render(&self, users: usize, store: pqmsg_store::Stats, uptime_secs: u64) -> String {
        let mut out = String::new();
        let mut line = |name: &str, kind: &str, help: &str, v: u64| {
            out.push_str(&format!("# HELP pqmsg_{name} {help}\n# TYPE pqmsg_{name} {kind}\npqmsg_{name} {v}\n"));
        };
        line(
            "connections_total",
            "counter",
            "Connections that completed the handshake.",
            self.connections_total.load(Relaxed),
        );
        line("connections_open", "gauge", "Connections open now.", self.connections_open.load(Relaxed));
        line("handshakes_failed_total", "counter", "Handshakes that failed.", self.handshakes_failed.load(Relaxed));
        line("messages_queued_total", "counter", "Messages accepted for delivery.", self.messages_queued.load(Relaxed));
        line(
            "messages_delivered_total",
            "counter",
            "Messages pushed to a connection.",
            self.messages_delivered.load(Relaxed),
        );
        line(
            "messages_acked_total",
            "counter",
            "Messages deleted after the recipient acknowledged them.",
            self.messages_acked.load(Relaxed),
        );
        line("bundles_served_total", "counter", "Prekey bundles handed out.", self.bundles_served.load(Relaxed));
        line("bytes_in_total", "counter", "Encrypted bytes received.", self.bytes_in.load(Relaxed));
        line("bytes_out_total", "counter", "Encrypted bytes sent.", self.bytes_out.load(Relaxed));
        line(
            "requests_rejected_total",
            "counter",
            "Requests refused by the rate limit.",
            self.requests_rejected.load(Relaxed),
        );
        line("users", "gauge", "Registered users.", users as u64);
        line("store_keys", "gauge", "Keys in the store.", store.keys);
        line("store_live_bytes", "gauge", "Bytes of live data.", store.live_bytes);
        line("store_log_bytes", "gauge", "Bytes in the log file.", store.log_bytes);
        line("store_syncs_total", "counter", "fsync calls (one per group commit).", store.syncs);
        line("store_compactions_total", "counter", "Log compactions.", store.compactions);
        line("uptime_seconds", "gauge", "Seconds since start.", uptime_secs);
        out
    }
}
