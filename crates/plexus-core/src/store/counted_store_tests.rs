//! Test-only instrumentation for store boundary calls.

use std::cell::Cell;

thread_local! {
    static CALLS: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

pub(super) fn record(fenced: bool) {
    CALLS.with(|calls| {
        if let Some((total, fenced_total)) = calls.get() {
            calls.set(Some((total + 1, fenced_total + usize::from(fenced))));
        }
    });
}

pub(super) fn count_calls(work: impl FnOnce()) -> usize {
    count_calls_by_kind(work).0
}

pub(super) fn count_calls_by_kind(work: impl FnOnce()) -> (usize, usize) {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            CALLS.with(|calls| calls.set(None));
        }
    }
    let _guard = Guard;
    CALLS.with(|calls| calls.set(Some((0, 0))));
    work();
    CALLS.with(|calls| calls.get().unwrap())
}
