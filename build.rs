#[path = "overlay/bundle.rs"]
mod voice_bundle;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        assert_eq!(
            std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
            Ok("x86_64"),
            "The embedded voice runtime requires a Windows x64 target"
        );
        println!("cargo:rerun-if-changed=overlay/bundle.rs");
        println!("cargo:rerun-if-changed=overlay/archive.rs");
        println!("cargo:rerun-if-changed=assets/nocensorspeak.ico");
        voice_bundle::build().expect(
            "Cannot package the embedded voice runtime. Run ./tools/prepare-build.ps1 in PowerShell",
        );
        winresource::WindowsResource::new()
            .set_icon("assets/nocensorspeak.ico")
            .set("ProductName", "noCensorSpeak")
            .set("FileDescription", "noCensorSpeak")
            .set("OriginalFilename", "noCensorSpeak.exe")
            .compile()
            .expect("Cannot embed the Windows icon");
    }
}
