// SPDX-License-Identifier: LGPL-3.0-only

//! Separate, untimed host binary. Measure requested payload across the pool.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Meter;

#[global_allocator]
static ALLOCATOR: Meter = Meter;
static CALLS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn record(ptr: *mut u8, old: usize, new: usize) -> *mut u8 {
    if !ptr.is_null() {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(new, Relaxed);
        let delta = new.wrapping_sub(old);
        let live = LIVE.fetch_add(delta, Relaxed).wrapping_add(delta);
        PEAK.fetch_max(live, Relaxed);
    }
    ptr
}

// SAFETY: All four calls forward the caller's pointer, layout and size unchanged
// to System. The counters never allocate, unwind or access the allocation.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(unsafe { System.alloc(layout) }, 0, layout.size())
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(unsafe { System.alloc_zeroed(layout) }, 0, layout.size())
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(
            unsafe { System.realloc(ptr, layout, size) },
            layout.size(),
            size,
        )
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

// Read/reset only between probes, after the worker pool has joined the work.
pub fn begin() -> usize {
    let live = LIVE.load(Relaxed);
    PEAK.store(live, Relaxed);
    CALLS.store(0, Relaxed);
    BYTES.store(0, Relaxed);
    live
}

pub fn read(start: usize) -> [usize; 5] {
    [
        CALLS.load(Relaxed),
        BYTES.load(Relaxed),
        start,
        PEAK.load(Relaxed),
        LIVE.load(Relaxed),
    ]
}

// Run in its own process with `rustc --test heap.rs` so other tests cannot
// allocate between begin and read.
#[test]
fn counts_requests_and_live_payload() {
    let before = begin();
    let mut v = vec![0_u8; 1024];
    v.reserve_exact(1024);
    std::hint::black_box(&v);
    drop(v);
    let [calls, bytes, baseline, peak, end] = read(before);
    assert_eq!((calls, bytes), (2, 3072));
    assert_eq!((peak - baseline, end), (2048, baseline));
}
