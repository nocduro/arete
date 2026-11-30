use std::fmt::Write;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=static");
    release_keys();
}

/// Embed every `keys/release-*.pub` in the repo as `(file name, PEM)`
/// pairs, the keys `upgrade::keys::built_in` trusts.
fn release_keys() {
    let dir = Path::new("../keys");
    println!("cargo:rerun-if-changed=../keys");
    let mut keys = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read ../keys") {
        let path = entry.expect("read ../keys").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with("release-") && name.ends_with(".pub") {
            println!("cargo:rerun-if-changed={}", path.display());
            keys.push((
                name,
                std::fs::read_to_string(&path).expect("read a release key"),
            ));
        }
    }
    assert!(!keys.is_empty(), "no release-*.pub in ../keys");
    keys.sort();
    let mut out = String::from("pub const RELEASE_KEYS: &[(&str, &str)] = &[\n");
    for (name, pem) in &keys {
        writeln!(out, "    ({name:?}, {pem:?}),").unwrap();
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("release_keys.rs");
    std::fs::write(dest, out).expect("write release_keys.rs");
}
