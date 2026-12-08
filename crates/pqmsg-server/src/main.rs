//! pqmsgd: the pqmsg server.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use pqmsg_proto::id::grouped;
use pqmsg_server::{Config, Server, VERSION, serve};
use pqmsg_store::Sync;

const HELP: &str = "\
pqmsgd - post-quantum messaging server

USAGE
    pqmsgd [OPTIONS]

OPTIONS
    --listen <addr>     Address to listen on            [env PQMSG_LISTEN, default 0.0.0.0:7400]
    --data <dir>        Where keys and messages live    [env PQMSG_DATA,   default ./data]
    --web <dir>         Serve static files (web demo)   [env PQMSG_WEB]
    --sync <mode>       always | never                  [env PQMSG_SYNC,   default always]
    --fingerprint       Print the server fingerprint and exit
    --health            Exit 0 if a server answers on --listen (for container health checks)
    -h, --help          Show this help
    -V, --version       Show the version
";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pqmsgd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut config = Config::default();
    if let Ok(v) = std::env::var("PQMSG_LISTEN") {
        config.listen = v;
    }
    if let Ok(v) = std::env::var("PQMSG_DATA") {
        config.data_dir = v.into();
    }
    if let Ok(v) = std::env::var("PQMSG_WEB") {
        config.web_root = Some(v.into());
    }
    if let Ok(v) = std::env::var("PQMSG_SYNC") {
        config.sync = parse_sync(&v)?;
    }
    let mut print_fingerprint = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--listen" => config.listen = value()?,
            "--data" => config.data_dir = PathBuf::from(value()?),
            "--web" => config.web_root = Some(PathBuf::from(value()?)),
            "--sync" => config.sync = parse_sync(&value()?)?,
            "--fingerprint" => print_fingerprint = true,
            "--health" => return health(&config.listen),
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("pqmsgd {VERSION}");
                return Ok(());
            }
            other => return Err(format!("unknown option {other}; see --help")),
        }
    }

    let server = Server::open(config.clone()).map_err(|e| format!("cannot open {}: {e}", config.data_dir.display()))?;
    if print_fingerprint {
        println!("{}", server.fingerprint());
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&config.listen)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", config.listen))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        eprintln!();
        eprintln!("  pqmsgd {VERSION}  post-quantum messaging server");
        eprintln!();
        eprintln!("  listening     ws://{addr}");
        eprintln!("  fingerprint   {}", grouped(&server.fingerprint()));
        let data = config.data_dir.display().to_string();
        let data = if config.data_dir.is_relative() && !data.starts_with('.') { format!("./{data}") } else { data };
        eprintln!("  data          {data}");
        if let Some(web) = &config.web_root {
            eprintln!("  web           http://{addr}/  (from {})", web.display());
        }
        eprintln!("  crypto        P-384 + ML-KEM-1024 + HQC-256 on every session, link and end to end");
        eprintln!();
        tokio::select! {
            r = serve(server.clone(), listener) => r.map_err(|e| e.to_string()),
            _ = shutdown_signal() => {
                eprintln!("shutting down");
                Ok(())
            }
        }
    })?;
    // Dropping the runtime drops every connection; the store's writer
    // finishes what is queued when the last handle goes.
    rt.shutdown_timeout(std::time::Duration::from_secs(5));
    Ok(())
}

/// Asks a running server for /healthz. Uses only std so it works in an
/// image with nothing else in it.
fn health(listen: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    let addr = listen.replace("0.0.0.0", "127.0.0.1").replace("[::]", "[::1]");
    let mut s = std::net::TcpStream::connect(&addr).map_err(|e| format!("{addr}: {e}"))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(3))).map_err(|e| e.to_string())?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).map_err(|e| e.to_string())?;
    if buf[..n].starts_with(b"HTTP/1.1 200") { Ok(()) } else { Err("unhealthy".into()) }
}

fn parse_sync(v: &str) -> Result<Sync, String> {
    match v {
        "always" => Ok(Sync::Always),
        "never" => Ok(Sync::Never),
        other => Err(format!("--sync must be always or never, not {other}")),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
