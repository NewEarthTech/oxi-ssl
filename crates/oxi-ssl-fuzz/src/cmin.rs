//! Corpus minimization: the fewest, smallest inputs that reach every
//! counter a set of inputs reaches.

use std::path::PathBuf;
use std::time::Duration;

use crate::profile::Layout;
use crate::runner::{End, Runner};
use crate::targets::Target;

/// For each counter, the smallest input in `inputs` that reaches it, with
/// `seeds` counted as already kept: returns the inputs to add to the seeds.
/// Each input runs alone in a child of `exe`; inputs that crash are left
/// out.
///
/// # Errors
///
/// When a child cannot be spawned or a profile cannot be read.
pub fn minimize(
    target: &'static Target,
    exe: PathBuf,
    layout: Layout,
    work: PathBuf,
    seeds: &[Vec<u8>],
    inputs: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    let mut runner = Runner::new(
        exe,
        target,
        work,
        &crate::repository_root(),
        Some(layout),
        Duration::from_millis(target.timeout_ms),
        target.memory_mb << 20,
    )
    .map_err(|error| error.to_string())?;
    let counters = usize::try_from(layout.counters).unwrap_or(0);
    let mut covered = vec![false; counters];
    let batch = runner.run(seeds)?;
    if let End::Clean(hits) = &batch.end {
        for (covered, &hit) in covered.iter_mut().zip(hits) {
            *covered |= hit != 0;
        }
    }
    let mut order: Vec<&Vec<u8>> = inputs.iter().collect();
    order.sort_by_key(|input| input.len());
    let mut kept = Vec::new();
    for input in order {
        let batch = runner.run(std::slice::from_ref(input))?;
        let End::Clean(hits) = &batch.end else {
            continue;
        };
        if !batch.failures.is_empty() {
            continue;
        }
        let mut new = false;
        for (covered, &hit) in covered.iter_mut().zip(hits) {
            if hit != 0 && !*covered {
                *covered = true;
                new = true;
            }
        }
        if new {
            kept.push(input.clone());
        }
    }
    Ok(kept)
}
