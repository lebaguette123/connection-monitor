use super::fetch_buffer;
use crate::models::{Connection, PortState, Process, Protocol};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

pub fn fetch_table() -> Vec<u32> {
    fetch_buffer(|ptr, size| unsafe {
        // SAFETY: fetch_buffer passes either null with a size of 0 (the probe)
        // or a pointer valid for *size bytes.
        GetExtendedTcpTable(ptr, size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })
}

pub fn parse_table(buf: &[u32], processes: &HashMap<u32, String>) -> Vec<Connection> {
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

    let mut connections: Vec<Connection> = Vec::with_capacity(row_count);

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
        let remote_endpoint = if remote_addr.is_unspecified() {
            None
        } else {
            Some(SocketAddr::new(IpAddr::from(remote_addr), remote_port))
        };

        let entry = Connection {
            protocol: Protocol::Tcp,
            local_endpoint: SocketAddr::new(IpAddr::from(local_addr), local_port),
            remote_endpoint,
            state: Some(state),
            process,
        };

        connections.push(entry);
    }

    connections
}
