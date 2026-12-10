use std::ffi::c_void;

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL},
    Networking::WinSock::AF_INET,
};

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

        println!("{}", buf[0]);
    }
}
