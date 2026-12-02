//! MXPass desktop shell (Tauri 2). The vault logic lives entirely in the web frontend;
//! the native side only hosts the WebView and opens http(s) links in the user's browser.
//! No commands with file-system or shell access are exposed.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .run(tauri::generate_context!())
        .expect("error while running MXPass");
}
