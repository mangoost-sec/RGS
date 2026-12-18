fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set("CompanyName", "mangoost")
            .set("LegalCopyright", "Copyright (c) 2026 mangoost")
            .set("ProductName", "RequestGenerationSiem (RGS)")
            .set("FileDescription", "RGS - SIEM query generator")
            .set("InternalName", "rgs")
            .set("OriginalFilename", "rgs.exe")
            .set_icon("assets/icon.ico")
            .compile_for("rgs")?;
    }
    Ok(())
}
