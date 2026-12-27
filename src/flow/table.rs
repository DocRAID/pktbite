use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::Hash;

// Relinking an existing key on a hit needs neither a second hash lookup
// nor an allocation. Only explicit removal can move another slot.
struct Slot<K, V> {
    key: K,
    value: V,
    older: Option<usize>,
    newer: Option<usize>,
}

pub(super) struct Table<K, V> {
    index: HashMap<K, usize>,
    slots: Vec<Slot<K, V>>,
    capacity: usize,
    oldest: Option<usize>,
    newest: Option<usize>,
    pub evictions: u64,
}

impl<K: Clone + Eq + Hash, V: Default> Table<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            capacity,
            oldest: None,
            newest: None,
            evictions: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    fn detach(&mut self, i: usize) {
        let older = self.slots[i].older;
        let newer = self.slots[i].newer;
        if let Some(j) = older {
            self.slots[j].newer = newer;
        } else {
            self.oldest = newer;
        }
        if let Some(j) = newer {
            self.slots[j].older = older;
        } else {
            self.newest = older;
        }
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let i = self.index.remove(key)?;
        self.detach(i);
        let removed = self.slots.swap_remove(i);
        // The old last slot now occupies i. Repair its index and both links
        // without counting an eviction or changing the recency of survivors.
        if let Some(slot) = self.slots.get(i) {
            *self.index.get_mut(&slot.key).expect("indexed slot") = i;
            let (older, newer) = (slot.older, slot.newer);
            if let Some(j) = older {
                self.slots[j].newer = Some(i);
            } else {
                self.oldest = Some(i);
            }
            if let Some(j) = newer {
                self.slots[j].older = Some(i);
            } else {
                self.newest = Some(i);
            }
        }
        Some(removed.value)
    }

    pub fn touch(&mut self, key: &K) -> Option<&mut V> {
        if self.capacity == 0 {
            return None;
        }
        let i = if let Some(&i) = self.index.get(key) {
            if self.newest == Some(i) {
                return Some(&mut self.slots[i].value);
            }
            self.detach(i);
            i
        } else {
            let slot = Slot {
                key: key.clone(),
                value: V::default(),
                older: None,
                newer: None,
            };
            let i = if self.len() == self.capacity {
                let i = self.oldest.expect("nonempty table");
                self.detach(i);
                self.index.remove(&self.slots[i].key);
                self.evictions += 1;
                self.slots[i] = slot;
                i
            } else {
                self.slots.push(slot);
                self.len() - 1
            };
            self.index.insert(key.clone(), i);
            i
        };
        self.slots[i].older = self.newest;
        self.slots[i].newer = None;
        if let Some(j) = self.newest {
            self.slots[j].newer = Some(i);
        } else {
            self.oldest = Some(i);
        }
        self.newest = Some(i);
        Some(&mut self.slots[i].value)
    }

    // Keep only the best `limit` indices; never copy entire flow tables or
    // their transport histories to produce a dashboard refresh.
    pub fn top<T>(
        &self,
        limit: usize,
        bytes: impl Fn(&V) -> u64,
        row: impl Fn(&K, &V) -> T,
    ) -> Vec<T> {
        let limit = limit.min(self.len());
        if limit == 0 {
            return Vec::new();
        }
        let mut best = BinaryHeap::with_capacity(limit);
        for (i, slot) in self.slots.iter().enumerate() {
            let item = Reverse((bytes(&slot.value), Reverse(i)));
            if best.len() < limit {
                best.push(item);
            } else if item < *best.peek().unwrap() {
                *best.peek_mut().unwrap() = item;
            }
        }
        best.into_sorted_vec()
            .into_iter()
            .map(|Reverse((_, Reverse(i)))| {
                let slot = &self.slots[i];
                row(&slot.key, &slot.value)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_preserves_victims_and_moved_slot_lookups() {
        let mut table = Table::new(4);
        for key in 1u64..=4 {
            *table.touch(&key).unwrap() = key;
        }
        // Recency 1,2,4,3: removing 1 moves 4, which has two neighbors.
        assert_eq!(*table.touch(&3).unwrap(), 3);
        assert_eq!(table.remove(&1), Some(1));
        assert_eq!(table.remove(&1), None);
        assert_eq!(*table.touch(&4).unwrap(), 4);
        *table.touch(&5).unwrap() = 5;
        assert_eq!(table.evictions, 0);
        *table.touch(&6).unwrap() = 6;
        assert_eq!(table.evictions, 1);
        assert_eq!(table.top(4, |v| *v, |k, _| *k), [6, 5, 4, 3]);

        // Removing 6 moves the new newest slot; removing 5 moves the oldest.
        assert_eq!(table.remove(&6), Some(6));
        assert_eq!(table.remove(&5), Some(5));
        assert_eq!(table.remove(&4), Some(4));
        assert_eq!(table.remove(&3), Some(3));
        assert_eq!(table.len(), 0);
        assert_eq!(table.evictions, 1);
        assert_eq!(*table.touch(&1).unwrap(), 0);
    }
}
