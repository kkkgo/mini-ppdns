// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Locks that stay usable after a panic.
//!
//! A panic ends a program built to abort on it. In one built to unwind it ends
//! the query it came from, and everything else is to go on, while the locks of
//! the standard library would hand it on to everybody who takes them later.
//! What is guarded by the ones here is therefore only ever changed in steps
//! that each leave it fit for use: a panic between two of them may lose what
//! was being worked on, and nothing else.

use std::sync::{MutexGuard, PoisonError, RwLockReadGuard, RwLockWriteGuard};

#[derive(Default)]
pub struct Mutex<T>(std::sync::Mutex<T>);

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Mutex<T> {
        Mutex(std::sync::Mutex::new(value))
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
pub struct RwLock<T>(std::sync::RwLock<T>);

impl<T> RwLock<T> {
    pub const fn new(value: T) -> RwLock<T> {
        RwLock(std::sync::RwLock::new(value))
    }

    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[test]
    fn a_panic_under_a_lock_does_not_reach_the_next_holder() {
        let (mutex, rwlock) = (Mutex::new(1), RwLock::new(1));
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let (_held, _written) = (mutex.lock(), rwlock.write());
            panic!("while both are held");
        }));
        assert!(panicked.is_err());
        *mutex.lock() += 1;
        *rwlock.write() += 1;
        assert_eq!((*mutex.lock(), *rwlock.read()), (2, 2));
    }
}
