#[cfg(not(windows))]
pub(super) use plexus_core::boot_clock::milliseconds;

#[cfg(windows)]
#[allow(unsafe_code)]
pub(super) fn milliseconds() -> Option<u64> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount64() -> u64;
    }
    // SAFETY: GetTickCount64 takes no parameters and returns the current clock value.
    Some(unsafe { GetTickCount64() })
}
