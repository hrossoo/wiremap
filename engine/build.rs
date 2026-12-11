//! The interface is compiled into the binary, out of `ui/dist`.
//!
//! `ui/dist` is a build product, so it is not in the repository, and `include_dir!` reads
//! it while the macro expands. Missing, it fails as a panic inside a proc macro: a wall of
//! paths that does not say the one thing the reader has to do. Say it here instead, before
//! that macro ever runs.

fn main() {
    // Only the `embed-ui` feature reads the folder; a plain `cargo test` does not need it.
    if std::env::var_os("CARGO_FEATURE_EMBED_UI").is_none() {
        return;
    }
    let dist = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    if !dist.is_dir() {
        panic!(
            "the interface has not been built yet, so there is nothing to compile into the \
             binary.\n\n    cd ui && npm install && npm run build\n\nThen build again. \
             (Only a build that carries the interface needs this: `cargo test` and \
             `cargo build -p wiremap-engine` do not.)"
        );
    }
}
