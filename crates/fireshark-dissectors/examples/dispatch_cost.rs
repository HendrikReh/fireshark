//! Offline, single-threaded decode sample. Build the identical example on
//! each revision and alternate binaries. See docs/benchmarks/dispatch.md.
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use fireshark_dissectors::decode_packet;

struct Meter;
#[global_allocator]
static ALLOCATOR: Meter = Meter;
static COUNT: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);

fn record(size: usize) {
    if COUNT.load(Relaxed) {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size, Relaxed);
    }
}

// SAFETY: all operations pass the original pointers, layouts and sizes to
// System. The counters never allocate. Only this example uses the wrapper.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        unsafe { System.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn decode(frames: &[&[u8]], rounds: usize) {
    for _ in 0..rounds {
        for frame in frames {
            black_box(decode_packet(black_box(frame)).expect("synthetic Ethernet fixture"));
        }
    }
}

fn sample(name: &str, frames: &[&[u8]]) {
    let rounds = 400_000 / frames.len();
    let packets = rounds * frames.len();
    decode(frames, rounds / 10);
    // Measure allocations separately so atomic increments do not distort timing.
    CALLS.store(0, Relaxed);
    BYTES.store(0, Relaxed);
    COUNT.store(true, Relaxed);
    decode(frames, 1);
    COUNT.store(false, Relaxed);

    let start = Instant::now();
    decode(frames, rounds);
    let elapsed = start.elapsed().as_nanos();
    println!(
        "{name},{packets},{elapsed},{},{},{}",
        frames.len(),
        CALLS.load(Relaxed),
        BYTES.load(Relaxed)
    );
}

fn main() {
    macro_rules! frame {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../../fixtures/bytes/ethernet_ipv4_",
                $name,
                ".bin"
            ))
            .as_slice()
        };
    }
    let dns = [frame!("udp_dns"), frame!("udp_dns_response")];
    let http = frame!("tcp_http_get");
    let plain = [frame!("tcp"), frame!("udp"), frame!("udp_not_quic")];
    println!(
        "mix,packets,elapsed_ns,frames_per_round,allocations_per_round,requested_bytes_per_round"
    );
    sample("plain", &plain);
    sample("dns", &dns);
    sample("http", &[http]);
    sample("dns_tcp", &[frame!("tcp_dns"), frame!("tcp_dns_response")]);
    sample(
        "mixed",
        &[
            plain[0],
            dns[0],
            http,
            frame!("udp_quic"),
            plain[1],
            dns[1],
            frame!("tcp_tls_client_hello"),
            plain[2],
        ],
    );
}
