fn main() {
    let icon = "../ui/assets/app.ico";
    println!("cargo:rerun-if-changed={icon}");

    #[cfg(target_os = "windows")]
    {
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon(icon);
        res.set("ProductName", "WinAppGuard");
        res.set("FileDescription", "WinAppGuard Service");
        res.set("OriginalFilename", "svc.exe");
        res.set("LegalCopyright", "GPL-2.0");
        res.compile().expect("编译 Windows 图标与版本资源失败");
    }
}
