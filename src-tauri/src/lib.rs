//! MXPass desktop shell (Tauri 2). The vault logic lives entirely in the web frontend;
//! the native side hosts the WebView, opens http(s) links in the user's browser, and passes
//! 8-byte HID feature reports to a plugged-in YubiKey (the challenge-response protocol itself
//! runs in the app). No commands with file-system or shell access are exposed on desktop.
//! On Android, the `mxandroid` plugin (plugins/mxandroid) reads and writes only the files the user
//! picks, runs the autofill service and fingerprint unlock.

mod yubikey;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_mxandroid::init())
        .manage(yubikey::State::default())
        .invoke_handler(tauri::generate_handler![yubikey::yk_list, yubikey::yk_send, yubikey::yk_get, yubikey::yk_close])
        .run(tauri::generate_context!())
        .expect("error while running MXPass");
}
