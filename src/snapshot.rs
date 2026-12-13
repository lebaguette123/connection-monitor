use crate::models::Connection;
use crate::processes::exe_name;
use crate::tables::{tcp4, tcp6, udp4, udp6};
use std::collections::HashMap;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

pub fn processes_snapshot() -> HashMap<u32, String> {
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

pub fn collect_connections() -> Vec<Connection> {
    let processes = processes_snapshot();

    let mut connections = Vec::new();
    connections.extend(tcp4::parse_table(&tcp4::fetch_table(), &processes));
    connections.extend(tcp6::parse_table(&tcp6::fetch_table(), &processes));
    connections.extend(udp4::parse_table(&udp4::fetch_table(), &processes));
    connections.extend(udp6::parse_table(&udp6::fetch_table(), &processes));

    connections.sort_by_key(|c| {
        (
            c.local_endpoint.port(),
            c.protocol,
            c.local_endpoint.ip(),
            c.remote_endpoint,
        )
    });

    connections
}
