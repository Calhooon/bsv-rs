#![cfg(test)]
//! A claim of growth (linear in the input, not its square) held by a count
//! of work, never by a clock.
//!
//! A ratio of two timings is read off the machine's clock: a slow or loaded
//! host, a cache that holds the small input and not the large one, or a
//! neighbour's burst during one of the timings moves it, and a test pinned
//! at eight between linear's four and quadratic's sixteen has failed at 8.2
//! with nothing quadratic in the code. A count of the operation the slow
//! form repeats (the pairs hashed, the objects linked, the copies judged) is
//! the same number on every host and under any load, so its ratio is exact
//! and the same figure holds with no room for the machine.
//!
//! A count holds only the slow form it counts: a step that grows with the
//! square of the input and asks nothing counted (a scan of the entries held
//! so far) passes it, where a ratio of two timings would have seen it.
//!
//! [`assert_count_grows_within`] is that check. [`least_time_ratio`] is the
//! form for the few claims no counter reaches (a scan over a `Vec`, which
//! hashes, links and allocates nothing): two closures timed in turn, each
//! the least of its timings (a stall only lengthens a run). A test sets the
//! operation beside a copy of the same input, at the same size, so a slow
//! host, a busy allocator or a cold cache slows both sides alike: a ratio of
//! two sizes does not have that property, and one at sixteen times the input
//! failed under load (the large side's timings slowed four times, the small
//! side's not at all).
//!
//! `tests/arch_wall_clock_bounds.rs` refuses a test that reads the clock
//! anywhere but here or in a file it lists with its reason.

use std::time::{Duration, Instant};

/// Asserts that a count of work grows within `bound` times when its input
/// grows `scale` times: `big <= bound * small`, and `small` is no zero (the
/// counter is reached). `what` names the input and the count in the failure.
pub(crate) fn assert_count_grows_within(
    what: &str,
    scale: u64,
    bound: u64,
    (small, big): (u64, u64),
) {
    println!("{what}: {small} then {big}");
    assert!(small > 0, "{what}: the count is never reached ({small})");
    assert!(
        big <= bound * small,
        "{what}: {scale} times the input, {small} then {big}, ratio {:.1} \
         (at most {bound}; linear about {scale}, quadratic about {})",
        big as f64 / small as f64,
        scale * scale
    );
}

/// The least of `runs` timings of `base` and of `subject`, taken in turn
/// (base, subject, base, subject, ...) so a slow stretch of the host reaches
/// both, with the ratio of the subject's least to the base's. Each closure is
/// run once untimed before the timings.
pub(crate) fn least_time_ratio(
    runs: usize,
    mut base: impl FnMut(),
    mut subject: impl FnMut(),
) -> (Duration, Duration, f64) {
    base();
    subject();
    let time = |run: &mut dyn FnMut()| {
        let started = Instant::now();
        run();
        started.elapsed()
    };
    let (mut least_base, mut least_subject) = (Duration::MAX, Duration::MAX);
    for _ in 0..runs {
        least_base = least_base.min(time(&mut base));
        least_subject = least_subject.min(time(&mut subject));
    }
    let ratio = least_subject.as_secs_f64() / least_base.as_secs_f64().max(1e-9);
    println!("least times {least_base:?} then {least_subject:?}, ratio {ratio:.1}");
    (least_base, least_subject, ratio)
}

#[test]
fn a_count_inside_its_bound_passes() {
    assert_count_grows_within("linear", 4, 8, (100, 400));
    assert_count_grows_within("at the bound", 4, 8, (100, 800));
}

#[test]
#[should_panic(expected = "ratio 16.0")]
fn a_count_past_its_bound_is_refused() {
    assert_count_grows_within("quadratic", 4, 8, (100, 1_600));
}

#[test]
#[should_panic(expected = "the count is never reached")]
fn a_count_never_reached_is_refused() {
    assert_count_grows_within("unreached", 4, 8, (0, 0));
}

#[test]
fn the_least_times_are_taken_of_each_side() {
    let (mut base_runs, mut subject_runs) = (0, 0);
    let (base, subject, ratio) = least_time_ratio(3, || base_runs += 1, || subject_runs += 1);
    assert_eq!(
        (base_runs, subject_runs),
        (4, 4),
        "one untimed run and three timed each"
    );
    assert!(base <= Duration::from_secs(1) && subject <= Duration::from_secs(1));
    assert!(ratio.is_finite());
}
