use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OPENFILENAMEW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY,
    OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST,
};

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 调用系统资源管理器文件选择窗口选择可执行文件。
pub(crate) fn pick_executable_file() -> Option<String> {
    let mut file_buffer = vec![0u16; 32768];
    let filter: Vec<u16> = "可执行文件 (*.exe)\0*.exe\0\0"
        .encode_utf16()
        .collect();
    let title = wide_null("选择程序");
    let mut dialog: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    dialog.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    dialog.lpstrFilter = filter.as_ptr();
    dialog.lpstrFile = file_buffer.as_mut_ptr();
    dialog.nMaxFile = file_buffer.len() as u32;
    dialog.lpstrTitle = title.as_ptr();
    dialog.Flags = OFN_EXPLORER
        | OFN_FILEMUSTEXIST
        | OFN_PATHMUSTEXIST
        | OFN_NOCHANGEDIR
        | OFN_HIDEREADONLY;
    let ok = unsafe { GetOpenFileNameW(&mut dialog) };
    if ok == 0 {
        return None;
    }
    let len = file_buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(0);
    if len == 0 {
        return None;
    }
    let path = String::from_utf16_lossy(&file_buffer[..len]);
    let trimmed = path.trim();
    if !trimmed.is_empty()
        && std::path::Path::new(trimmed)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}
