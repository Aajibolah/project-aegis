//! The dashboard is embedded from `dashboard/dist`. Create the folder so the
//! daemon still builds (without a UI) when the dashboard has not been built.

fn main() {
    let dist = std::path::Path::new("../../dashboard/dist");
    std::fs::create_dir_all(dist).expect("create dashboard/dist");
    println!("cargo:rerun-if-changed=../../dashboard/dist");
}
