use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::Hash;

// Slots never move relative to one another. Relinking an existing key on a hit
// needs neither a second hash lookup nor an allocation.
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
