use std::fmt;
use std::fmt::{Display, Formatter};
use std::net::SocketAddr;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
    MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
    MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD,
    MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
};

pub struct Process {
    pub pid: u32,
    pub name: Option<String>,
}
impl Display for Process {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{} ({})", name, self.pid),
            None => write!(f, "{}", self.pid),
        }
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Copy, Clone, Debug)]
pub enum Protocol {
    Tcp,
    Udp,
}
impl Display for Protocol {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "TCP"),
            Self::Udp => write!(f, "UDP"),
        }
    }
}
pub struct Connection {
    pub protocol: Protocol,
    pub local_endpoint: SocketAddr,
    pub remote_endpoint: Option<SocketAddr>,
    pub state: Option<PortState>,
    pub process: Process,
}

pub enum PortState {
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
