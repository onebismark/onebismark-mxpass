//! MXPass Android bridge. Every command is implemented by the Kotlin plugin in `android/`
//! (Tauri forwards plugin commands that Rust doesn't handle to it). On desktop this is a no-op.
use tauri::{plugin::{Builder, TauriPlugin}, Runtime};

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("mxandroid")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            _api.register_android_plugin("digital.markmix.mxandroid", "MxAndroidPlugin")?;
            Ok(())
        })
        .build()
}
