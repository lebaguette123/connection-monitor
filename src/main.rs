pub mod tables;

use std::collections::HashMap;
use std::fmt;
use std::fmt::{Display, Formatter};
use std::net::SocketAddr;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
    MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
    MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD,
    MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use crate::tables::{tcp4, tcp6, udp4, udp6};

struct Process {
    pid: u32,
    name: Option<String>,
}
impl Display for Process {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{} ({})", name, self.pid),
            None => write!(f, "{}", self.pid),
        }
    }
}


enum Protocol {
    Tcp,
    Udp,
}
impl Display for Protocol{
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "TCP"),
            Self::Udp => write!(f, "UDP"),
        }
    }
}
pub struct Connection {
    protocol: Protocol,
    local_endpoint: SocketAddr,
    remote_endpoint: Option<SocketAddr>,
    state: Option<PortState>,
    process: Process,
}

enum PortState {
    Closed,
    Listen,
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown(u32),
}
impl From<u32> for PortState {
    fn from(code: u32) -> Self {
        let code = code as i32;
        match code {
            MIB_TCP_STATE_CLOSED => Self::Closed,
            MIB_TCP_STATE_LISTEN => Self::Listen,
            MIB_TCP_STATE_SYN_SENT => Self::SynSent,
            MIB_TCP_STATE_SYN_RCVD => Self::SynRcvd,
            MIB_TCP_STATE_ESTAB => Self::Established,
            MIB_TCP_STATE_FIN_WAIT1 => Self::FinWait1,
            MIB_TCP_STATE_FIN_WAIT2 => Self::FinWait2,
            MIB_TCP_STATE_CLOSE_WAIT => Self::CloseWait,
            MIB_TCP_STATE_CLOSING => Self::Closing,
            MIB_TCP_STATE_LAST_ACK => Self::LastAck,
            MIB_TCP_STATE_TIME_WAIT => Self::TimeWait,
            MIB_TCP_STATE_DELETE_TCB => Self::DeleteTcb,
            _ => Self::Unknown(code as u32),
        }
    }
}

impl Display for PortState {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "CLOSED"),
            Self::Listen => write!(f, "LISTENING"),
            Self::SynSent => write!(f, "SYN_SENT"),
            Self::SynRcvd => write!(f, "SYN_RECEIVED"),
            Self::Established => write!(f, "ESTABLISHED"),
            Self::FinWait1 => write!(f, "FIN_WAIT_1"),
            Self::FinWait2 => write!(f, "FIN_WAIT_2"),
            Self::CloseWait => write!(f, "CLOSE_WAIT"),
            Self::Closing => write!(f, "CLOSING"),
            Self::LastAck => write!(f, "LAST_ACK"),
            Self::TimeWait => write!(f, "TIME_WAIT"),
            Self::DeleteTcb => write!(f, "DELETE_TCB"),
            Self::Unknown(n) => write!(f, "UNKNOWN: {n}"),
        }
    }
}

fn main() {
    let processes = processes_snapshot();

    let mut connections = Vec::new();
    connections.extend(tcp4::parse_table(&tcp4::fetch_table(), &processes));
    connections.extend(tcp6::parse_table(&tcp6::fetch_table(), &processes));
    connections.extend(udp4::parse_table(&udp4::fetch_table(), &processes));
    connections.extend(udp6::parse_table(&udp6::fetch_table(), &processes));

    connections.sort_by_key(|c| (c.local_endpoint.port(), c.remote_endpoint));

    for c in &connections{
        println!(
            "{:<4} {:<45} {:<45} {:<13} {}",
            c.protocol,
            c.local_endpoint.to_string(),
            c.remote_endpoint.map_or("*:*".to_string(), |r| r.to_string()),
            display_or_dash(c.state.as_ref()),
            c.process,
        );
    }
}

fn processes_snapshot() -> HashMap<u32, String> {
    let mut processes: HashMap<u32, String> = HashMap::new();

    // SAFETY: This function is taking plain values and passing them to a function (TH32CS_SNAPPROCESS, 0) that expects those values.
    // The function does not touch this programs pointers or memory, however the function does return a handle, but that handle is checked
    // for INVALID_HANDLE_VALUE and if it is invalid, the function panics. If not, it is safe to use later on.
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if INVALID_HANDLE_VALUE == handle {
        panic!("Failed to create process snapshot");
    }
    let mut struct_process_entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    // SAFETY: (For both) The handle is valid and was checked for INVALID_HANDLE_VALUE, so it is safe to use with both
    // functions, and the struct that's used to hold the entry is initialized with the correct size, so it is safe to use it with
    // both functions as well.
    let mut ok = unsafe { Process32FirstW(handle, &mut struct_process_entry) };
    while ok != 0 {
        processes.insert(
            struct_process_entry.th32ProcessID,
            exe_name(&struct_process_entry.szExeFile),
        );
        // SAFETY: See above for explanation on why this is safe to use with the handle and struct.
        ok = unsafe { Process32NextW(handle, &mut struct_process_entry) };
    }

    // SAFETY: The handle is valid and was created by CreateToolhelp32Snapshot, so it is safe to close it with CloseHandle.
    let _ = unsafe { CloseHandle(handle) };

    processes
}

fn exe_name(raw: &[u16]) -> String {
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let name = String::from_utf16_lossy(&raw[..end]);
    name
}

fn display_or_dash<T: Display>(state: Option<T>) -> String {
    state.map_or_else(|| "-".to_string(), |s| s.to_string())
}
