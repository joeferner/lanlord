// rust-embed needs the folder to exist at compile time; an API-only build
// (no `npm run build`) still compiles and serves a hint page instead.
fn main() {
    std::fs::create_dir_all("frontend/dist").expect("cannot create frontend/dist");
    println!("cargo:rerun-if-changed=frontend/dist");
    println!("cargo:rerun-if-changed=migrations");
}
