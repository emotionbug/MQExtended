//! Stdin/stdout adapter for the upstream Python differential fixtures.

use std::io::{self, Read as _, Write as _};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let config = mqx_difftest::json_config(&input).map_err(io::Error::other)?;
    io::stdout().write_all(config.as_bytes())?;
    Ok(())
}
