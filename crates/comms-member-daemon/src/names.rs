//! L4-WP05: durable roster names. Self-set names and owner/admin nicknames travel as signed
//! assertions inside ordinary MLS application messages (the implementation lands with the
//! green commits of this WP; this commit carries the failing tests first).

#[cfg(test)]
mod names_tests {
    include!("names_tests.rs");
}
