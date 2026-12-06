fn main() {
    println!("cargo:rerun-if-changed=assets/switchenv.rc");
    println!("cargo:rerun-if-changed=assets/switchenv.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile_for(
            "assets/switchenv.rc",
            &["switchenv", "switchenv-cli"],
            embed_resource::NONE,
        )
        .manifest_required()
        .expect("failed to embed the SwitchEnv icon");
    }
}
