//! Signal handlers request normal shutdown; file work stays on the main thread.
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
mod platform {
    use super::*;
    use signal_hook::{
        consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM},
        flag, low_level, SigId,
    };
    use std::{
        io,
        sync::{Arc, LazyLock},
    };

    static STOP: LazyLock<Arc<AtomicBool>> = LazyLock::new(Arc::default);

    pub struct Guard(Vec<SigId>);

    pub fn install() -> io::Result<Guard> {
        let mut guard = Guard(Vec::with_capacity(4));
        for number in [SIGHUP, SIGINT, SIGTERM, SIGQUIT] {
            guard.0.push(flag::register(number, STOP.clone())?);
        }
        Ok(guard)
    }

    pub fn requested() -> bool {
        STOP.load(Ordering::Acquire)
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            for id in self.0.drain(..) {
                low_level::unregister(id);
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        io, thread,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
        CTRL_SHUTDOWN_EVENT,
    };

    static STOP: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);

    pub struct Guard;

    unsafe extern "system" fn control(event: u32) -> i32 {
        let closing = matches!(
            event,
            CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
        );
        if !closing && !matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
            return 0;
        }
        STOP.store(true, Ordering::Release);
        // Returning from a console-close callback lets Windows kill the process.
        // Wait on this OS callback thread only, within the console close timeout.
        if closing {
            let started = Instant::now();
            while !DONE.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(4) {
                thread::sleep(Duration::from_millis(10));
            }
        }
        1
    }

    pub fn install() -> io::Result<Guard> {
        // SAFETY: control has the HandlerRoutine ABI and only uses static state.
        if unsafe { SetConsoleCtrlHandler(Some(control), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Guard)
    }

    pub fn requested() -> bool {
        STOP.load(Ordering::Acquire)
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            DONE.store(true, Ordering::Release);
            // SAFETY: unregister the same static callback after cleanup.
            unsafe { SetConsoleCtrlHandler(Some(control), 0) };
        }
    }
}

pub use platform::{install, requested};
