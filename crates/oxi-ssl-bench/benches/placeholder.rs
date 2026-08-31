//! Placeholder bench so the harness wiring exists before there is code to time.

use criterion::{Criterion, criterion_group, criterion_main};

fn placeholder(c: &mut Criterion) {
    c.bench_function("noop", |b| b.iter(|| std::hint::black_box(0u64)));
}

criterion_group!(benches, placeholder);
criterion_main!(benches);
