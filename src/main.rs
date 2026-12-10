use std::{ffi::c_void, fmt, net::Ipv4Addr};

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
        MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
        MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN,
        MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    },
    Networking::WinSock::AF_INET,
};

struct TcpRow {
    local_port: u16,
    remote_port: u16,
    state: PortState,
    local_addr: Ipv4Addr,
    remote_addr: Ipv4Addr,
    pid: u32,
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
    unsafe {
        let mut pdwsize: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut pdwsize,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );

        let mut buf: Vec<u32>;

        loop {
            buf = vec![0u32; pdwsize.div_ceil(4) as usize];
            pdwsize = (buf.len() * 4) as u32;
            let buf_ptr: *mut c_void = buf.as_mut_ptr().cast::<c_void>();

            let tcp_table = GetExtendedTcpTable(
                buf_ptr,
                &mut pdwsize,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );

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

        let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let row_count = (*table_ptr).dwNumEntries as usize;

        let Some(needed) = row_count
            .checked_mul(size_of::<MIB_TCPROW_OWNER_PID>())
            .and_then(|n| n.checked_add(4))
        else {
            panic!("row count overflows");
        };

        if needed > buf.len() * 4 {
            panic!("table claims more rows than the buffer holds");
        }

        let first_row_ptr: *const MIB_TCPROW_OWNER_PID =
            std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(first_row_ptr, row_count);

        let mut tcp_rows: Vec<TcpRow> = Vec::new();

        for row in rows {
            let local_port = u16::from_be(row.dwLocalPort as u16);
            let remote_port = u16::from_be(row.dwRemotePort as u16);
            let remote_addr = Ipv4Addr::from(row.dwRemoteAddr.to_le_bytes());
            let local_addr = Ipv4Addr::from(row.dwLocalAddr.to_le_bytes());
            let state = PortState::from(row.dwState);
            let pid = row.dwOwningPid;

            let entry = TcpRow {
                local_port,
                remote_port,
                state,
                remote_addr,
                local_addr,
                pid,
            };

            tcp_rows.push(entry);
        }

        for row in tcp_rows {
            println!(
                "Local Port: {} Remote Port: {} State: {} Remote Address: {} Local Address: {} PID: {}",
                row.local_port,
                row.remote_port,
                row.state,
                row.remote_addr,
                row.local_addr,
                row.pid
            );
        }
    }
}
