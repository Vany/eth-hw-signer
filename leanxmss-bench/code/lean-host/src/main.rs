//! The host side of a leanXMSS signature on the STM32U585. The board holds the key and signs; the host
//! searches the randomizer's counter, checks every signature against upstream `lean_xmss::sign`, and writes the
//! transcript and the report: `lean-host run --key <dir with tree.cache> --port <dev|loopback> --build <id>
//! --board <name> --n 64 --out <dir>`. Exit 0: every signature checked; 1: a failure; 2: usage.
mod key;
mod port;
mod report;
mod run;
mod search;

fn main() {
    let code = match run::Opts::parse(std::env::args().skip(1)) {
        Ok(opts) => run::run(&opts),
        Err(usage) => {
            eprintln!("{usage}");
            2
        }
    };
    std::process::exit(code);
}
