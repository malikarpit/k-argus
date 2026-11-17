//! T04 actual native clock sampling boundary; physical UTC accuracy and full
//! cross-host delivery remain separate qualification obligations.
#[cfg(not(target_os = "linux"))]
use kargus_mesh::clock_sample::ClockSampleError;
use kargus_mesh::clock_sample::SystemClockSampler;
#[cfg(target_os = "linux")]
use kargus_mesh::freshness::{FreshnessLease, OriginClockDomain};

mod allocation_oracle {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
        static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    }
    pub struct CountingSystem;
    fn record() {
        let _ = ENABLED.try_with(|enabled| {
            if enabled.get() {
                ALLOCATIONS.with(|count| count.set(count.get() + 1));
            }
        });
    }
    unsafe impl GlobalAlloc for CountingSystem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record();
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record();
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            record();
            unsafe { System.realloc(pointer, layout, size) }
        }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { System.dealloc(pointer, layout) }
        }
    }
    pub fn count(action: impl FnOnce()) -> usize {
        ENABLED.with(|enabled| assert!(!enabled.get()));
        ALLOCATIONS.with(|count| count.set(0));
        ENABLED.with(|enabled| enabled.set(true));
        struct Disable;
        impl Drop for Disable {
            fn drop(&mut self) {
                ENABLED.with(|enabled| enabled.set(false));
            }
        }
        let guard = Disable;
        action();
        drop(guard);
        ALLOCATIONS.with(Cell::get)
    }
}

#[global_allocator]
static ALLOCATOR: allocation_oracle::CountingSystem = allocation_oracle::CountingSystem;

#[test]
fn system_sampler_uses_native_quality_and_preserves_lease_coordinates() {
    let sampler = SystemClockSampler::new().unwrap();
    #[cfg(target_os = "linux")]
    {
        let mut sampled = None;
        let allocations = allocation_oracle::count(|| {
            sampled = Some(sampler.capture());
        });
        let snapshot = match sampled.unwrap() {
            Ok(s) => s,
            Err(kargus_mesh::clock_sample::ClockSampleError::Freshness(
                kargus_mesh::freshness::FreshnessError::ClockQuality,
            )) => {
                assert_eq!(allocations, 0, "native refusal capture allocated");
                println!("clock_sample outcome=REFUSED source=LinuxKernelQualityUnsynchronized physical_accuracy=NOT_QUALIFIED independent_hosts=NOT_RUN");
                return;
            }
            Err(e) => panic!("native positive requires synchronized bounded kernel quality; preserve refusal if unavailable: {e:?}"),
        };
        assert_eq!(allocations, 0, "native successful capture allocated");
        assert_ne!(snapshot.boot_id(), [0; 16]);
        assert!(snapshot.span_ns() > 0);
        let validity = snapshot
            .assessment()
            .boottime_ns
            .checked_add(1_000_000_000)
            .unwrap();
        let binding = snapshot
            .origin_binding(OriginClockDomain::Boottime, validity)
            .unwrap();
        let receiver = snapshot.receiver_sample().unwrap();
        let mut lease = FreshnessLease::admit_in_domain(
            &binding,
            snapshot.boot_id(),
            OriginClockDomain::Boottime,
            validity,
            &receiver,
            [7; 32],
        )
        .unwrap();
        lease.check_live(&receiver, [7; 32]).unwrap();
        println!("clock_sample outcome=PASS source=LinuxKernelQuality span_ns={} uncertainty_ns={} physical_accuracy=NOT_QUALIFIED independent_hosts=NOT_RUN",snapshot.span_ns(),snapshot.assessment().uncertainty_ns);
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(matches!(
            sampler.capture(),
            Err(ClockSampleError::Unsupported)
        ));
        println!("clock_sample outcome=REFUSED source=NonLinuxNominalFallback physical_accuracy=NOT_QUALIFIED");
    }
}

#[test]
fn sampler_allocation_oracle_has_a_positive_control() {
    let allocations = allocation_oracle::count(|| {
        std::hint::black_box(Box::new([1_u8; 64]));
    });
    assert!(allocations > 0);
}
