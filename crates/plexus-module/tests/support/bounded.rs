#[path = "../../../plexus-core/tests/support/bounded.rs"]
mod shared;

#[allow(unused_imports)]
pub use shared::{
    child_output, kill_and_wait_within, recv_option_within, recv_within, Task, HANG_GUARD,
};
