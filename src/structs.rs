//! All of these structures are from the app's decompiled source,
//! which have the field names in pascal case

use std::{borrow::Cow, ffi::CStr, fmt::Debug, str::Utf8Error, string::FromUtf8Error};

/// this is from the decompiled source, but is from Go itself.
#[repr(C)]
pub struct GoString {
    pub str: *mut u8,
    pub len: u64,
}

impl Debug for GoString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_str_lossy().fmt(f)
    }
}

impl GoString {
    fn to_str_lossy(&self) -> Cow<'_, str> {
        let s = self.str;
        let l = self.len as usize;
        let v = unsafe { std::slice::from_raw_parts(s, l) };
        String::from_utf8_lossy(&v)
    }
    fn to_string_lossy(&self) -> String {
        // [String::from_utf8_lossy_owned] is unstable currently
        self.to_str_lossy().to_string()
    }
}

impl TryFrom<GoString> for String {
    type Error = FromUtf8Error;
    fn try_from(value: GoString) -> Result<Self, Self::Error> {
        let s = value.str;
        let l = value.len as usize;
        let v = unsafe { Vec::from_raw_parts(s, l, l) };
        String::from_utf8(v)
    }
}

impl TryFrom<GoString> for &str {
    type Error = Utf8Error;
    fn try_from(value: GoString) -> Result<Self, Self::Error> {
        let ptr = value.str;
        let cs = unsafe {
            CStr::from_bytes_with_nul_unchecked(std::slice::from_raw_parts(
                ptr.cast(),
                (value.len + 1) as usize,
            ))
        };
        cs.to_str()
    }
}
impl From<String> for GoString {
    fn from(value: String) -> Self {
        GoString {
            str: value.as_ptr() as *mut _,
            len: value.len() as u64,
        }
    }
}
impl From<&str> for GoString {
    fn from(value: &str) -> Self {
        GoString {
            str: value.as_ptr() as *mut _,
            len: value.len() as u64,
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct MyClaims {
    pub user_name: GoString,
    pub is_paid: bool,
    pub custom_info_prop: bool,
    pub custom_icon: bool,
    pub alt_entitlements: bool,
    pub auto_refresh: bool,
    pub auto_refresh_timeout: bool,
    pub can_enqueue: bool,
    pub custom_upload_chunk: bool,
}

#[derive(Debug)]
#[repr(C)]
pub struct UserInfo {
    pub user_token: GoString,
    pub caps_token: GoString,
    pub error: GoString,
    /// Original field name: MyClaims
    pub claims: MyClaims,
}
