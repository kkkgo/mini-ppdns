// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Counting what happens, for whoever wants to know how things are going.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How often something has happened. `usize`, because the 32-bit targets have
/// no wider atomics; there it starts over after four billion.
#[derive(Default)]
pub struct Counter(AtomicUsize);

impl Counter {
    pub fn add_one(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}
