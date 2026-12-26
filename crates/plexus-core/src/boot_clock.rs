//! The time since the computer started, with the time that it slept.
//!
//! `std::time::Instant` stands still on macOS and Linux while the computer
//! sleeps, so nothing measured with it notices a night with a closed lid.

/// Milliseconds since the start. None on Windows, where this crate can't ask
/// (it takes no unsafe code) and doesn't have to: `Instant` goes on there.
pub fn milliseconds() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use rustix::time::{clock_gettime, ClockId};
        #[cfg(target_os = "linux")]
        const CLOCK: ClockId = ClockId::Boottime;
        #[cfg(target_os = "macos")]
        const CLOCK: ClockId = ClockId::Monotonic;

        let time = clock_gettime(CLOCK);
        let seconds = u64::try_from(time.tv_sec).ok()?;
        let nanos = u64::try_from(time.tv_nsec).ok()?;
        seconds.checked_mul(1000)?.checked_add(nanos / 1_000_000)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}
