use std::{ffi::c_void, fmt, net::Ipv4Addr};
use std::collections::HashMap;
use std::fmt::Formatter;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
        MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
        MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN,
        MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
        MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    },
    Networking::WinSock::AF_INET,
};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, PROCESSENTRY32W, TH32CS_SNAPPROCESS, Process32NextW};

struct Process {
    pid: u32,
    name: Option<String>,
}
impl fmt::Display for Process{
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{} ({})", name, self.pid),
            None => write!(f, "{}", self.pid),
        }
    }
}

struct TcpRow {
    local_port: u16,
    remote_port: u16,
    state: PortState,
    local_addr: Ipv4Addr,
    remote_addr: Ipv4Addr,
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

impl fmt::Display for PortState {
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
    let buf = fetch_table();
    let snapshot = processes_snapshot();
    let tcp_rows = parse_table(&buf, &snapshot);
    for row in tcp_rows {
        println!(
            "Local Port: {} Remote Port: {} State: {} Remote Address: {} Local Address: {} Process: {}",
            row.local_port, row.remote_port, row.state, row.remote_addr, row.local_addr, row.process
        );
    }
}

fn fetch_table() -> Vec<u32> {
    let mut pdwsize: u32 = 0;
    let mut buf: Vec<u32>;

    // SAFETY: This is safe because we are just passing a null pointer to
    // the function to get the required buffer size. The function will not dereference the null pointer.
    let _ = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut pdwsize,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };

    loop {
        buf = vec![0u32; pdwsize.div_ceil(4) as usize];
        pdwsize = (buf.len() * 4) as u32;
        let buf_ptr: *mut c_void = buf.as_mut_ptr().cast::<c_void>();

        // SAFETY: This is safe because the pointer is valid for pdwsize bytes, and that is exactly what was
        // requested from the function and is what was allocated in the buffer.
        // The function will not write more than pdwsize bytes to the buffer, and then even if there is an issue
        // with buffer size, it will loop back and try again, but the buffer will still be reallocated to the correct size.
        let tcp_table = unsafe {
            GetExtendedTcpTable(
                buf_ptr,
                &mut pdwsize,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };

        if tcp_table == NO_ERROR {
            break;
        } else if tcp_table == ERROR_INSUFFICIENT_BUFFER {
            continue;
        } else {
            panic!("{}", tcp_table);
        }
    }

    if buf.is_empty() {
        panic!("Buffer is empty");
    }

    buf
}

fn parse_table(buf: &[u32], processes: &HashMap<u32, String>) -> Vec<TcpRow> {
    let row_count = match buf.first() {
        Some(count) => *count as usize,
        None => panic!("Buffer is empty"),
    };

    let Some(needed) = row_count
        .checked_mul(size_of::<MIB_TCPROW_OWNER_PID>())
        .and_then(|n| n.checked_add(size_of::<u32>()))
    else {
        panic!("row count overflows");
    };

    if needed > buf.len() * size_of::<u32>() {
        panic!("table claims more rows than the buffer holds");
    }

    let row_ptr = buf[1..].as_ptr().cast::<MIB_TCPROW_OWNER_PID>();

    // SAFETY: the checks above ensure that needed <= buf.len() * size_of::<u32>(),
    // so row_count rows fit in buf[1..]. buf is u32-aligned and the row struct is all u32 fields.
    // buf was zero-initialized, then filled by the OS, and every u32 bit pattern is valid for the row's fields.
    // rows start directly after the 4-byte count with no padding, as documented for the table struct
    // (the row struct has 4-byte alignment). rows borrows from buf, which outlives it and isn't mutated meanwhile.
    let rows = unsafe { std::slice::from_raw_parts(row_ptr, row_count) };

    let mut tcp_rows: Vec<TcpRow> = Vec::new();

    for row in rows {
        let local_port = u16::from_be(row.dwLocalPort as u16);
        let remote_port = u16::from_be(row.dwRemotePort as u16);
        let remote_addr = Ipv4Addr::from(row.dwRemoteAddr.to_le_bytes());
        let local_addr = Ipv4Addr::from(row.dwLocalAddr.to_le_bytes());
        let state = PortState::from(row.dwState);
        let pid = row.dwOwningPid;
        let name = processes.get(&pid);
        let process = Process {
            pid,
            name: name.cloned(),
        };

        let entry = TcpRow {
            local_port,
            remote_port,
            state,
            remote_addr,
            local_addr,
            process,
        };

        tcp_rows.push(entry);
    }

    tcp_rows
}

fn processes_snapshot() -> HashMap<u32, String>{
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
    while ok != 0{
        processes.insert(struct_process_entry.th32ProcessID, exe_name(&struct_process_entry.szExeFile));
        // SAFETY: See above for explanation on why this is safe to use with the handle and struct.
        ok = unsafe { Process32NextW(handle, &mut struct_process_entry) };
    }

    // SAFETY: The handle is valid and was created by CreateToolhelp32Snapshot, so it is safe to close it with CloseHandle.
    let _ = unsafe {CloseHandle(handle)};

    processes
}

fn exe_name(raw: &[u16]) -> String{
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let name = String::from_utf16_lossy(&raw[..end]);
    name
}

