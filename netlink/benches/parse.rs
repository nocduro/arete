// `cargo bench --bench parse`: time per case. One arena is reset between
// iterations, as long-running callers do, so the numbers are parse cost
// rather than chunk allocation.
//
// Compare two versions of the crate with criterion baselines:
//   cargo bench --bench parse -- --save-baseline before
//   (change the code)
//   cargo bench --bench parse -- --baseline before

mod common;

use bumpalo::Bump;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;

fn bench(c: &mut Criterion) {
    for case in common::cases() {
        let mut group = c.benchmark_group(case.name);
        if !case.input.is_empty() {
            group.throughput(Throughput::Bytes(case.input.len() as u64));
        }
        let mut arena = Bump::new();
        group.bench_function("run", |b| {
            b.iter(|| {
                arena.reset();
                (case.run)(&arena, black_box(&case.input));
            })
        });
        group.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
