//! YubiKey transport: list Yubico OTP interfaces and exchange 8-byte HID feature reports.
//! Only Yubico devices (vendor 0x1050) and only feature reports, nothing else.

use serde::Serialize;
use std::sync::Mutex;

#[derive(Serialize)]
pub struct YkDevice {
    id: String,
    product: String,
    serial: String,
}

#[cfg(windows)]
mod imp {
    use super::YkDevice;
    use hidapi::{HidApi, HidDevice};
    use std::collections::HashMap;

    const YUBICO: u16 = 0x1050;

    #[derive(Default)]
    pub struct Inner {
        api: Option<HidApi>,
        open: HashMap<String, HidDevice>,
    }

    impl Inner {
        fn api(&mut self) -> Result<&mut HidApi, String> {
            if self.api.is_none() {
                self.api = Some(HidApi::new().map_err(|e| e.to_string())?);
            } else if let Some(api) = self.api.as_mut() {
                let _ = api.refresh_devices();
            }
            Ok(self.api.as_mut().unwrap())
        }
        pub fn list(&mut self) -> Result<Vec<YkDevice>, String> {
            let api = self.api()?;
            Ok(api
                .device_list()
                .filter(|d| d.vendor_id() == YUBICO && d.usage_page() == 1 && d.usage() == 6)
                .map(|d| YkDevice {
                    id: d.path().to_string_lossy().into_owned(),
                    product: d.product_string().unwrap_or("YubiKey").to_string(),
                    serial: d.serial_number().unwrap_or("").to_string(),
                })
                .collect())
        }
        fn dev(&mut self, id: &str) -> Result<&HidDevice, String> {
            if !self.open.contains_key(id) {
                let known = self.list()?.iter().any(|d| d.id == id);
                if !known {
                    return Err("YubiKey not found".into());
                }
                let path = std::ffi::CString::new(id).map_err(|e| e.to_string())?;
                let d = self.api()?.open_path(&path).map_err(|e| e.to_string())?;
                self.open.insert(id.to_string(), d);
            }
            Ok(self.open.get(id).unwrap())
        }
        pub fn send(&mut self, id: &str, report: &[u8]) -> Result<(), String> {
            if report.len() != 8 {
                return Err("bad report".into());
            }
            let mut buf = [0u8; 9];
            buf[1..].copy_from_slice(report);
            let r = self.dev(id)?.send_feature_report(&buf).map_err(|e| e.to_string());
            if r.is_err() {
                self.open.remove(id);
            }
            r
        }
        pub fn get(&mut self, id: &str) -> Result<Vec<u8>, String> {
            let mut buf = [0u8; 9];
            let r = self.dev(id)?.get_feature_report(&mut buf).map_err(|e| e.to_string());
            match r {
                Ok(n) if n >= 9 => Ok(buf[1..9].to_vec()),
                Ok(n) if n == 8 => Ok(buf[..8].to_vec()),
                Ok(_) => Err("short report".into()),
                Err(e) => {
                    self.open.remove(id);
                    Err(e)
                }
            }
        }
        pub fn close(&mut self) {
            self.open.clear();
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::YkDevice;
    #[derive(Default)]
    pub struct Inner;
    impl Inner {
        pub fn list(&mut self) -> Result<Vec<YkDevice>, String> {
            Ok(Vec::new())
        }
        pub fn send(&mut self, _id: &str, _report: &[u8]) -> Result<(), String> {
            Err("YubiKey support is only built for Windows".into())
        }
        pub fn get(&mut self, _id: &str) -> Result<Vec<u8>, String> {
            Err("YubiKey support is only built for Windows".into())
        }
        pub fn close(&mut self) {}
    }
}

#[derive(Default)]
pub struct State(Mutex<imp::Inner>);

fn with<T>(state: &tauri::State<State>, f: impl FnOnce(&mut imp::Inner) -> Result<T, String>) -> Result<T, String> {
    let mut g = state.0.lock().map_err(|_| "busy".to_string())?;
    f(&mut g)
}

#[tauri::command]
pub fn yk_list(state: tauri::State<State>) -> Result<Vec<YkDevice>, String> {
    with(&state, |i| i.list())
}
#[tauri::command]
pub fn yk_send(state: tauri::State<State>, id: String, report: Vec<u8>) -> Result<(), String> {
    with(&state, |i| i.send(&id, &report))
}
#[tauri::command]
pub fn yk_get(state: tauri::State<State>, id: String) -> Result<Vec<u8>, String> {
    with(&state, |i| i.get(&id))
}
#[tauri::command]
pub fn yk_close(state: tauri::State<State>) -> Result<(), String> {
    with(&state, |i| {
        i.close();
        Ok(())
    })
}
