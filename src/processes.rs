use std::fmt::Display;

pub fn exe_name(raw: &[u16]) -> String {
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let name = String::from_utf16_lossy(&raw[..end]);
    name
}

pub fn display_or_dash<T: Display>(state: Option<T>) -> String {
    state.map_or_else(|| "-".to_string(), |s| s.to_string())
}
