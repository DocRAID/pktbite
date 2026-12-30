//! Passive packet analysis shared by the capture pipeline, offline reader and TUI.

#[cfg(all(windows, target_env = "msvc", feature = "npcap"))]
mod win32_sync {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Threading::{
        WaitOnAddress, WakeByAddressAll, WakeByAddressSingle,
    };

    // pcap 2.x pulls in windows-sys 0.36, whose windows.lib can resolve
    // std's waits to enclave-only vertdll.dll (rust-lang/rust#165915).
    #[link(name = "synchronization")]
    unsafe extern "system" {}

    // MSVC searches from the referring object. A link directive alone can
    // still leave the test harness bound to vertdll when std refers first.
    type Wait = unsafe extern "system" fn(*const c_void, *const c_void, usize, u32) -> i32;
    type Wake = unsafe extern "system" fn(*const c_void);
    #[used]
    static SYNC_IMPORTS: (Wait, Wake, Wake) =
        (WaitOnAddress, WakeByAddressSingle, WakeByAddressAll);
}

pub mod buffer;
pub mod dashboard;
pub mod detail;
pub mod export;
pub mod extension;
pub mod filter;
pub mod flow;
pub mod function;
pub mod live;
pub mod model;
pub mod offline;
pub mod parse;
mod pattern;
pub mod pcap_io;
pub mod profile;
mod source;
pub mod spill;
pub(crate) mod staged;
pub mod stream;
pub mod testall;
pub mod view;
