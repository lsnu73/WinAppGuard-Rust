use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OPENFILENAMEW, OFN_EXPLORER, OFN_FILEMUSTEXIST,
    OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
};

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 调用系统文件选择窗口；`patterns` 为分号分隔的扩展名过滤模式。
pub(crate) fn pick_file(title: &str, filter_label: &str, patterns: &str) -> Option<String> {
    let mut file_buffer = vec![0u16; 32768];
    let filter_text = format!("{filter_label} ({patterns})\0{patterns}\0\0");
    let filter: Vec<u16> = filter_text.encode_utf16().collect();
    let title = wide_null(title);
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
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// 调用系统另存为窗口，让用户选择保存目录与文件名。
pub(crate) fn pick_save_file(
    title: &str,
    filter_label: &str,
    patterns: &str,
    default_name: &str,
    default_ext: &str,
) -> Option<String> {
    let mut file_buffer = vec![0u16; 32768];
    for (index, unit) in default_name
        .encode_utf16()
        .take(file_buffer.len() - 1)
        .enumerate()
    {
        file_buffer[index] = unit;
    }
    let filter_text = format!("{filter_label} ({patterns})\0{patterns}\0\0");
    let filter: Vec<u16> = filter_text.encode_utf16().collect();
    let title = wide_null(title);
    let ext = wide_null(default_ext);
    let mut dialog: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    dialog.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    dialog.lpstrFilter = filter.as_ptr();
    dialog.lpstrFile = file_buffer.as_mut_ptr();
    dialog.nMaxFile = file_buffer.len() as u32;
    dialog.lpstrTitle = title.as_ptr();
    dialog.lpstrDefExt = ext.as_ptr();
    dialog.Flags = OFN_EXPLORER
        | OFN_PATHMUSTEXIST
        | OFN_NOCHANGEDIR
        | OFN_HIDEREADONLY
        | OFN_OVERWRITEPROMPT;
    let ok = unsafe { GetSaveFileNameW(&mut dialog) };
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
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// 调用系统资源管理器文件选择窗口选择可执行文件。
pub(crate) fn pick_executable_file() -> Option<String> {
    pick_file("选择程序", "可执行文件", "*.exe").filter(|path| {
        std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    })
}
