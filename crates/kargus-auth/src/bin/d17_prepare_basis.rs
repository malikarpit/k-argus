use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut bytes = Vec::new();
    io::stdin().lock().take(1_048_577).read_to_end(&mut bytes)?;
    let prepared = kargus_auth::live_basis::prepare_bundle(&bytes)?;
    io::stdout().lock().write_all(&prepared)
}
