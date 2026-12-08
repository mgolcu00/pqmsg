//! pqmsg: a terminal client.

#![forbid(unsafe_code)]

mod bench;
mod profile;
mod style;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pqmsg_client::{Client, ClientState, Event, IncomingMessage, Target};
use pqmsg_proto::id::grouped;
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::profile::Profile;
use crate::style::{bold, dim, green, red, yellow};

const HELP: &str = "\
pqmsg - post-quantum end-to-end encrypted messaging

USAGE
    pqmsg [--profile <name>] <command> [args]

COMMANDS
    init <server-url> [handle]   Create an identity and register (e.g. ws://127.0.0.1:7400 alice)
    whoami                       Show your id, handle and the pinned server
    send <@user> <text...>       Send one message
    chat <@user>                 Talk interactively (type a line, press enter)
    listen                       Print messages as they arrive
    verify <@user>               Show the safety number to compare with them
    contacts                     List people you have talked to
    bench                        Time the cryptography on this machine

OPTIONS
    --profile <name>   Keep several identities apart        [env PQMSG_PROFILE, default 'default']
    -h, --help         Show this help
    -V, --version      Show the version

Identities live in $PQMSG_HOME or ~/.pqmsg (one file per profile, mode 600).
";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{} {e}", red("error:"));
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut profile = std::env::var("PQMSG_PROFILE").unwrap_or_else(|_| "default".into());
    if let Some(i) = args.iter().position(|a| a == "--profile") {
        if i + 1 >= args.len() {
            return Err("--profile needs a name".into());
        }
        profile = args.remove(i + 1);
        args.remove(i);
    }
    let Some(cmd) = args.first().cloned() else {
        print!("{HELP}");
        return Ok(());
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            print!("{HELP}");
            Ok(())
        }
        "-V" | "--version" => {
            println!("pqmsg {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "init" => init(&profile, rest).await,
        "whoami" => whoami(&Profile::load(&profile)?),
        "send" => send(Profile::load(&profile)?, rest).await,
        "chat" => chat(Profile::load(&profile)?, rest).await,
        "listen" => listen(Profile::load(&profile)?).await,
        "verify" => verify(Profile::load(&profile)?, rest).await,
        "contacts" => contacts(&Profile::load(&profile)?),
        "bench" => {
            bench::run();
            Ok(())
        }
        other => Err(format!("unknown command '{other}'; see pqmsg --help")),
    }
}

async fn connect(p: &Profile) -> Result<Client, String> {
    let saver = p.saver();
    Client::connect(&p.server, p.state.clone(), move |bytes| saver(bytes)).await.map_err(|e| e.to_string())
}

async fn init(profile: &str, args: &[String]) -> Result<(), String> {
    let server = args.first().ok_or("usage: pqmsg init <server-url> [handle]")?;
    if Profile::exists(profile) {
        return Err(format!("profile '{profile}' already exists ({})", Profile::path(profile).display()));
    }
    let p = Profile::create(profile, server, ClientState::new())?;
    let client = connect(&p).await?;
    println!("{} identity created and keys published", green("✓"));
    println!("  {}  {}", dim("user id    "), client.user_id());
    println!("  {}  {}", dim("server     "), p.server);
    println!("  {}  {} {}", dim("fingerprint"), grouped(client.server_fingerprint()), dim("(pinned)"));
    if let Some(h) = args.get(1) {
        let h = client.set_handle(h).await.map_err(|e| e.to_string())?;
        println!("  {}  @{h}", dim("handle     "));
    }
    // Give the key upload a moment to finish before we hang up.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    Ok(())
}

fn whoami(p: &Profile) -> Result<(), String> {
    let s = &p.state;
    println!("{}  {}", dim("user id    "), s.user_id());
    println!("{}  {}", dim("handle     "), s.handle.as_deref().map(|h| format!("@{h}")).unwrap_or_else(|| "-".into()));
    println!("{}  {}", dim("server     "), p.server);
    println!("{}  {}", dim("fingerprint"), s.server_pin.as_deref().map(grouped).unwrap_or_else(|| "-".into()));
    let (ot, pq) = s.prekeys.one_time_left();
    println!("{}  {ot} P-384, {pq} ML-KEM-1024", dim("one-time keys"));
    Ok(())
}

async fn send(p: Profile, args: &[String]) -> Result<(), String> {
    let (to, text) = args.split_first().ok_or("usage: pqmsg send <@user> <text...>")?;
    let text = text.join(" ");
    if text.is_empty() {
        return Err("nothing to send".into());
    }
    let mut client = connect(&p).await?;
    let id = client.send_text(to, &text).await.map_err(|e| e.to_string())?;
    println!("{} sent to {} {}", green("✓"), bold(to), dim(&format!("({id})")));
    drain(&mut client).await;
    Ok(())
}

async fn listen(p: Profile) -> Result<(), String> {
    let mut client = connect(&p).await?;
    eprintln!("{}", dim("listening, ctrl-c to stop"));
    while let Some(ev) = client.next_event().await {
        print_event(&ev, None);
    }
    Ok(())
}

async fn chat(p: Profile, args: &[String]) -> Result<(), String> {
    let to = args.first().ok_or("usage: pqmsg chat <@user>")?.clone();
    let target = Target::parse(&to)?;
    let peer_handle = match &target {
        Target::Handle(h) => Some(h.clone()),
        Target::Id(_) => None,
    };
    let mut client = connect(&p).await?;
    eprintln!("{} {} {}", dim("chatting with"), bold(&to), dim("(ctrl-d to leave)"));
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            line = lines.next_line() => match line.map_err(|e| e.to_string())? {
                Some(l) if l.trim().is_empty() => continue,
                Some(l) => {
                    if let Err(e) = client.send_text(&to, &l).await {
                        eprintln!("{} {e}", red("not sent:"));
                    }
                }
                None => return Ok(()),
            },
            ev = client.next_event() => match ev {
                Some(ev) => print_event(&ev, peer_handle.as_deref()),
                None => return Err("connection closed".into()),
            },
        }
    }
}

async fn verify(p: Profile, args: &[String]) -> Result<(), String> {
    let who = args.first().ok_or("usage: pqmsg verify <@user>")?;
    let mut client = connect(&p).await?;
    drain(&mut client).await;
    let (id, handle) = client.lookup(who).await.map_err(|e| e.to_string())?;
    match client.safety_number(id).await {
        Some(n) => {
            println!(
                "{} {}",
                dim("safety number with"),
                bold(&handle.map(|h| format!("@{h}")).unwrap_or(id.to_string()))
            );
            let groups: Vec<_> = n.split(' ').collect();
            println!("  {}", groups[..6].join(" "));
            println!("  {}", groups[6..].join(" "));
            println!("{}", dim("Read it to them in person or on a call. If it matches, no one is in between."));
            Ok(())
        }
        None => Err(format!("no conversation with {who} yet; send a message first")),
    }
}

fn contacts(p: &Profile) -> Result<(), String> {
    let mut any = false;
    for (id, c) in p.state.contacts() {
        any = true;
        let session = if p.state.has_session(id) { green("session") } else { dim("no session") };
        println!("{:<20} {}  {session}", c.handle.as_deref().map(|h| format!("@{h}")).unwrap_or_default(), id);
    }
    if !any {
        println!("{}", dim("no contacts yet"));
    }
    Ok(())
}

/// Prints whatever arrived while a one-shot command ran, so nothing that the
/// client acknowledged goes unseen.
async fn drain(client: &mut Client) {
    while let Ok(Some(ev)) = tokio::time::timeout(std::time::Duration::from_millis(400), client.next_event()).await {
        print_event(&ev, None);
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn ago(ms: u64) -> String {
    match ms / 1000 {
        s if s < 3600 => format!("{} min ago", s / 60),
        s if s < 86_400 => format!("{} h ago", s / 3600),
        s => format!("{} days ago", s / 86_400),
    }
}

fn sender(m: &IncomingMessage) -> String {
    m.from_handle.as_deref().map(|h| format!("@{h}")).unwrap_or_else(|| m.from.to_string())
}

fn print_event(ev: &Event, only_from: Option<&str>) {
    match ev {
        Event::Message(m) => {
            if only_from.is_some_and(|h| m.from_handle.as_deref() != Some(h)) {
                eprintln!("{}", dim(&format!("(message from {} — use `pqmsg listen` to see all)", sender(m))));
                return;
            }
            let group = m.group.as_ref().map(|g| format!(" in {}", g.name)).unwrap_or_default();
            let age = now_ms().saturating_sub(m.sent_at);
            let late = if m.sent_at > 0 && age > 60_000 { format!("  {}", dim(&ago(age))) } else { String::new() };
            println!("{}{}: {}{late}", bold(&sender(m)), group, m.text);
        }
        Event::Delivered { .. } => eprintln!("{}", dim("  ✓ delivered")),
        Event::Undecryptable { from, reason } => eprintln!("{} message from {from}: {reason}", red("cannot decrypt")),
        Event::ContactChanged { handle, old, new } => eprintln!(
            "{} @{handle} now belongs to a different identity ({old} → {new}). Run `pqmsg verify @{handle}` before trusting it.",
            yellow("warning:")
        ),
        Event::Connected { queued, .. } if *queued > 0 => eprintln!("{}", dim(&format!("{queued} message(s) waiting"))),
        Event::Fatal(e) => eprintln!("{} {e}, reconnecting", red("connection:")),
        _ => {}
    }
}
