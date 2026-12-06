// Commands are implemented in Kotlin (android/); on desktop the plugin does nothing.
const COMMANDS: &[&str] = &[
    "status",
    "open_autofill_settings",
    "set_index",
    "clear_index",
    "forget_apps",
    "open_document",
    "create_document",
    "read_document",
    "write_document",
    "stat_document",
    "release_document",
    "bio_status",
    "bio_enable",
    "bio_unlock",
    "bio_remove",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).android_path("android").build();
}
