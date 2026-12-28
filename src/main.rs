//! Shared Linux Witness: dispatch to the Crash or Bingo90 mode.
mod bingo;
mod clock;
mod crash;
mod ingress;
mod journal;
mod protocol;

// The original bounded Crash frame size. Bingo uses its own explicit bound.
const MAX_FRAME: u64 = 16_384;

fn run() -> protocol::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("bingo90") {
        bingo::run()
    } else {
        crash::run()
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Witness: {e}");
        std::process::exit(1);
    }
}
