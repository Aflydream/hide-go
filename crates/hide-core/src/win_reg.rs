//! Shared Windows Registry (HKCU) and environment-broadcast FFI helpers.
#![cfg(windows)]

use core::ffi::c_void;
use std::os::windows::ffi::OsStrExt;

pub type Hkey = *mut c_void;

pub const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
pub const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002usize as Hkey;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_SET_VALUE: u32 = 0x0002;
pub const KEY_WRITE: u32 = 0x0002_0006;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const HWND_BROADCAST: *mut c_void = 0xffffusize as *mut c_void;
const WM_SETTINGCHANGE: u32 = 0x001A;
const SMTO_ABORTIFHUNG: u32 = 0x0002;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(hkey: Hkey, lpsubkey: *const u16, uloptions: u32, samdesired: u32, phkresult: *mut Hkey) -> u32;
    fn RegCreateKeyExW(
        hkey: Hkey,
        lpsubkey: *const u16,
        reserved: u32,
        lpclass: *const u16,
        dwoptions: u32,
        samdesired: u32,
        lpsecurityattributes: *mut c_void,
        phkresult: *mut Hkey,
        lpdwdisposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        hkey: Hkey,
        lpvaluename: *const u16,
        lpreserved: *mut u32,
        lptype: *mut u32,
        lpdata: *mut u8,
        lpcbdata: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        hkey: Hkey,
        lpvaluename: *const u16,
        reserved: u32,
        dwtype: u32,
        lpdata: *const u8,
        cbdata: u32,
    ) -> u32;
    fn RegDeleteValueW(hkey: Hkey, lpvaluename: *const u16) -> u32;
    fn RegDeleteTreeW(hkey: Hkey, lpsubkey: *const u16) -> u32;
    fn RegEnumKeyExW(
        hkey: Hkey,
        index: u32,
        name: *mut u16,
        name_len: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        class_len: *mut u32,
        last_write_time: *mut c_void,
    ) -> u32;
    fn RegCloseKey(hkey: Hkey) -> u32;
}

#[link(name = "user32")]
extern "system" {
    fn SendMessageTimeoutW(
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
        fuflags: u32,
        utimeout: u32,
        lpdwresult: *mut usize,
    ) -> isize;
}

pub fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub struct RegKey(Hkey);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

impl RegKey {
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn open_root(root: Hkey, subkey: &str, access: u32) -> Result<Self, u32> {
        let w = to_wide(subkey);
        let mut hkey: Hkey = std::ptr::null_mut();
        let st = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access, &mut hkey) };
        if st != 0 || hkey.is_null() {
            Err(st)
        } else {
            Ok(Self(hkey))
        }
    }

    pub fn open_hkcu(subkey: &str, access: u32) -> Result<Self, u32> {
        Self::open_root(HKEY_CURRENT_USER, subkey, access)
    }

    pub fn open_subkey_wide(&self, wide_name: &[u16], access: u32) -> Result<Self, u32> {
        let mut hkey: Hkey = std::ptr::null_mut();
        let st = unsafe { RegOpenKeyExW(self.0, wide_name.as_ptr(), 0, access, &mut hkey) };
        if st != 0 || hkey.is_null() {
            Err(st)
        } else {
            Ok(Self(hkey))
        }
    }

    pub fn for_each_subkey(&self, mut f: impl FnMut(&RegKey)) {
        let mut index = 0u32;
        let mut buf = vec![0u16; 512];
        loop {
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            index = index.saturating_add(1);
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != 0 || len == 0 {
                continue;
            }
            let valid = (len as usize).min(buf.len().saturating_sub(1));
            buf[valid] = 0;
            if let Ok(child) = self.open_subkey_wide(&buf[..=valid], KEY_READ) {
                f(&child);
            }
        }
    }

    pub fn create_hkcu(subkey: &str, access: u32) -> Result<Self, u32> {
        let w = to_wide(subkey);
        let mut hkey: Hkey = std::ptr::null_mut();
        let st = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                access,
                std::ptr::null_mut(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if st != 0 || hkey.is_null() {
            Err(st)
        } else {
            Ok(Self(hkey))
        }
    }

    pub fn read_sz_typed(&self, name: &str) -> Option<(String, u32)> {
        let wname = to_wide(name);
        let (mut val_type, mut byte_len) = (0u32, 0u32);
        let q1 = unsafe {
            RegQueryValueExW(
                self.0,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if q1 != 0 || !matches!(val_type, REG_SZ | REG_EXPAND_SZ) || byte_len == 0 || byte_len > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; byte_len as usize];
        let q2 = unsafe {
            RegQueryValueExW(
                self.0,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut byte_len,
            )
        };
        if q2 != 0 || !matches!(val_type, REG_SZ | REG_EXPAND_SZ) {
            return None;
        }
        let used = &buf[..(byte_len as usize).min(buf.len())];
        let wide: Vec<u16> = used
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .take_while(|&c| c != 0)
            .collect();
        String::from_utf16(&wide).ok().map(|s| (s, val_type))
    }

    pub fn read_sz(&self, name: &str) -> Option<String> {
        self.read_sz_typed(name).map(|(s, _)| s)
    }

    pub fn read_dword(&self, name: &str) -> Option<u32> {
        let wname = to_wide(name);
        let (mut val_type, mut len) = (0u32, 4u32);
        let mut buf = [0u8; 4];
        let st = unsafe {
            RegQueryValueExW(
                self.0,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        (st == 0 && val_type == REG_DWORD && len == 4).then(|| u32::from_le_bytes(buf))
    }

    pub fn write_sz_typed(&self, name: &str, value: Option<&str>, reg_type: u32) -> Result<(), String> {
        let wname = to_wide(name);
        match value {
            Some(v) => {
                let wide = to_wide(v);
                let byte_len = (wide.len() * 2) as u32;
                let st = unsafe {
                    RegSetValueExW(
                        self.0,
                        wname.as_ptr(),
                        0,
                        reg_type,
                        wide.as_ptr() as *const u8,
                        byte_len,
                    )
                };
                if st != 0 {
                    return Err(format!("RegSetValueExW({name}) failed with Win32 error {st}"));
                }
            }
            None => {
                let st = unsafe { RegDeleteValueW(self.0, wname.as_ptr()) };
                if st != 0 && st != ERROR_FILE_NOT_FOUND {
                    return Err(format!("RegDeleteValueW({name}) failed with Win32 error {st}"));
                }
            }
        }
        Ok(())
    }

    pub fn write_sz(&self, name: &str, value: Option<&str>) -> Result<(), String> {
        self.write_sz_typed(name, value, REG_SZ)
    }

    pub fn write_dword(&self, name: &str, value: u32) -> Result<(), String> {
        let wname = to_wide(name);
        let bytes = value.to_le_bytes();
        let st = unsafe { RegSetValueExW(self.0, wname.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
        if st != 0 {
            Err(format!("RegSetValueExW({name}) failed with Win32 error {st}"))
        } else {
            Ok(())
        }
    }
}

pub fn delete_hkcu_tree(subkey: &str) -> Result<(), String> {
    if subkey.trim().is_empty() {
        return Err("refusing to delete root HKCU key".to_string());
    }
    let w = to_wide(subkey);
    let st = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr()) };
    if st == 0 || st == ERROR_FILE_NOT_FOUND || st == 3 {
        Ok(())
    } else {
        Err(format!("RegDeleteTreeW({subkey}) failed with Win32 error {st}"))
    }
}

pub fn broadcast_env_change() {
    let env_wide = to_wide("Environment");
    let mut result: usize = 0;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_wide.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        );
    }
}
