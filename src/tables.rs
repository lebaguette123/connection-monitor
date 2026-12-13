use std::ffi::c_void;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};

pub mod tcp4;
pub mod tcp6;
pub mod udp4;
pub mod udp6;


fn fetch_buffer(call: impl Fn(*mut c_void, &mut u32) -> u32) -> Vec<u32>{
    let mut pdwsize: u32 = 0;
    let mut buf: Vec<u32>;
    
    let _ = call(std::ptr::null_mut(), &mut pdwsize);

    loop {
        buf = vec![0u32; pdwsize.div_ceil(4) as usize];
        pdwsize = (buf.len() * 4) as u32;
        let buf_ptr: *mut c_void = buf.as_mut_ptr().cast::<c_void>();
        
        let result = call(buf_ptr, &mut pdwsize);

        if result == NO_ERROR {
            break;
        } else if result == ERROR_INSUFFICIENT_BUFFER {
            continue;
        } else {
            panic!("{}", result);
        }
    }

    if buf.is_empty() {
        panic!("Buffer is empty");
    }

    buf
}