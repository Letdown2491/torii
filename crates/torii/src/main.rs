//! The torii binary. The relay itself is the library (lib.rs).

/// The static musl builds (the release tarballs) use
/// mimalloc: musl's own allocator serialises allocations across threads, and
/// cut the benchmark's query throughput to a quarter of glibc's.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    #[cfg(target_env = "musl")]
    purge_at_once();
    torii::main()
}

/// mimalloc keeps freed memory for a second before handing it back, and with
/// REQs on a couple of hundred blocking threads that more than doubled
/// torii's peak memory. Handing it back at once costs about 6% of peak query
/// throughput. `MIMALLOC_PURGE_DELAY`, if set, still decides.
#[cfg(target_env = "musl")]
fn purge_at_once() {
    // mimalloc's mi_option_purge_delay, the same in its v2 and v3.
    const PURGE_DELAY: std::ffi::c_int = 15;
    unsafe extern "C" {
        fn mi_option_set(option: std::ffi::c_int, value: std::ffi::c_long);
    }
    if std::env::var_os("MIMALLOC_PURGE_DELAY").is_none() {
        // SAFETY: mi_option_set only stores the option, and may be called at
        // any time; the value is a delay in milliseconds.
        unsafe { mi_option_set(PURGE_DELAY, 0) };
    }
}
