//! A map that forgets its oldest entries, so that an untrusted capture with many
//! unfinished hellos cannot fill the memory.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

pub(crate) const MAX_ENTRIES: usize = 8192;
pub(crate) const MAX_BYTES: usize = 16 << 20;

pub(crate) trait Size {
    /// Collected bytes. Small fields of a fixed size do not count.
    fn bytes(&self) -> usize;
}

pub(crate) struct Recent<K, V> {
    entries: HashMap<K, (u64, V)>,
    order: VecDeque<(u64, K)>,
    bytes: usize,
    serial: u64,
}

impl<K, V> Default for Recent<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            serial: 0,
        }
    }
}

impl<K: Copy + Eq + Hash, V: Size> Recent<K, V> {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(_, value)| value)
    }

    pub fn insert(&mut self, key: K, value: V) {
        self.remove(&key);
        self.serial += 1;
        self.bytes += value.bytes();
        self.order.push_back((self.serial, key));
        self.entries.insert(key, (self.serial, value));
        self.evict();
    }

    /// Change an entry, which can grow.
    pub fn update<T>(&mut self, key: &K, change: impl FnOnce(&mut V) -> T) -> Option<T> {
        let (_, value) = self.entries.get_mut(key)?;
        let before = value.bytes();
        let result = change(value);
        self.bytes = self.bytes - before + value.bytes();
        self.evict();
        Some(result)
    }

    pub fn remove(&mut self, key: &K) {
        if let Some((_, value)) = self.entries.remove(key) {
            self.bytes -= value.bytes();
        }
    }

    fn evict(&mut self) {
        while self.order.len() > MAX_ENTRIES || self.bytes > MAX_BYTES {
            let Some((serial, key)) = self.order.pop_front() else {
                return;
            };
            if self.entries.get(&key).is_some_and(|(s, _)| *s == serial) {
                self.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Size for Vec<u8> {
        fn bytes(&self) -> usize {
            self.len()
        }
    }

    #[test]
    fn memory_stays_bounded_and_recent_entries_survive() {
        let mut recent = Recent::default();
        for key in 0..=u16::MAX {
            recent.insert(key, Vec::new());
            recent.update(&key, |value: &mut Vec<u8>| value.resize(8000, 0));
        }
        assert!(recent.bytes <= MAX_BYTES && recent.order.len() <= MAX_ENTRIES);
        let held: usize = recent.entries.values().map(|(_, value)| value.len()).sum();
        assert_eq!(held, recent.bytes);
        assert!(held > MAX_BYTES / 2);
        assert!(recent.get(&u16::MAX).is_some() && recent.get(&0).is_none());

        // Entries without content are limited as well.
        for key in 0..=u16::MAX {
            recent.insert(key, Vec::new());
        }
        assert!(recent.entries.len() <= MAX_ENTRIES);
        // Inserting a key again and removing it leaves nothing behind.
        for key in 0..=u16::MAX {
            recent.insert(key, vec![0; 10]);
            recent.insert(key, vec![0; 20]);
            recent.remove(&key);
        }
        assert!(recent.is_empty() && recent.bytes == 0);
    }
}
