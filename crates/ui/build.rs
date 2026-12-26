fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");

    #[cfg(target_os = "windows")]
    {
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("assets/app.ico");
        res.set("ProductName", "WinAppGuard");
        res.set("FileDescription", "WinAppGuard");
        res.set("OriginalFilename", "ui.exe");
        res.set("LegalCopyright", "GPL-2.0");
        res.compile().expect("编译 Windows 图标与版本资源失败");
    }
}
