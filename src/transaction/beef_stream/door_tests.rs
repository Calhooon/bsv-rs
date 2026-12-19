//! The door's test-only parts (#91): the unit tests' doors that plant a
//! value uncounted, a walk of each collection's bytes read afresh, and the
//! door's own tests.
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

/// The unit tests' doors: the tests that plant a value in an index (a
/// cursor's codec, a hand-built state) reach the collections directly, so
/// what they plant is not counted.
mod planted {
    use std::ops::DerefMut;

    use super::super::*;

    impl<T> DerefMut for List<T> {
        fn deref_mut(&mut self) -> &mut [T] {
            &mut self.0
        }
    }

    impl<T> List<T> {
        /// Plants a value, uncounted.
        pub(crate) fn push(&mut self, value: T) {
            self.0.push(value);
        }
    }

    impl<T> FromIterator<T> for Boxed<T> {
        fn from_iter<I: IntoIterator<Item = T>>(values: I) -> Self {
            Self(values.into_iter().collect())
        }
    }

    impl<T> DerefMut for One<T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.0
        }
    }

    impl<T> DerefMut for Boxed<T> {
        fn deref_mut(&mut self) -> &mut [T] {
            &mut self.0
        }
    }

    impl<T> From<Box<[T]>> for Boxed<T> {
        fn from(values: Box<[T]>) -> Self {
            Self(values)
        }
    }

    impl<T> From<Vec<T>> for Boxed<T> {
        fn from(values: Vec<T>) -> Self {
            Self(values.into_boxed_slice())
        }
    }

    impl<K, V> DerefMut for Table<K, V> {
        fn deref_mut(&mut self) -> &mut SeededHashMap<K, V> {
            &mut self.map
        }
    }

    impl<K> DerefMut for Set<K> {
        fn deref_mut(&mut self) -> &mut SeededHashSet<K> {
            &mut self.set
        }
    }

    impl<K> From<SeededHashSet<K>> for Set<K> {
        fn from(set: SeededHashSet<K>) -> Self {
            Self { set, room: Room(0) }
        }
    }

    impl<K, V> DerefMut for Ordered<K, V> {
        fn deref_mut(&mut self) -> &mut BTreeMap<K, V> {
            &mut self.map
        }
    }

    impl<K> DerefMut for OrderedSet<K> {
        fn deref_mut(&mut self) -> &mut BTreeSet<K> {
            &mut self.set
        }
    }
}

/// A collection's bytes read afresh from its room and its values, for the
/// tests that hold the ledger's running count to them.
pub(crate) trait Walked {
    fn walked(&self) -> u64;
}

mod walked {
    use super::super::*;
    use super::Walked;

    impl Ledger {
        /// Of the bytes held, the roots copied out for a kept verdict.
        pub(crate) fn answered(&self) -> u64 {
            self.answered
        }
    }

    impl<T: Owns> Walked for List<T> {
        fn walked(&self) -> u64 {
            self.owned()
        }
    }

    impl<K: Eq + Hash + Owns, V: Owns> Walked for Table<K, V> {
        fn walked(&self) -> u64 {
            assert!(
                self.room.0 >= buckets_of(self.map.capacity()),
                "a room read low"
            );
            let own = self
                .map
                .iter()
                .map(|(k, v)| k.owned().saturating_add(v.owned()));
            own.fold(self.bytes(), u64::saturating_add)
        }
    }

    impl<K: Eq + Hash> Walked for Set<K> {
        fn walked(&self) -> u64 {
            assert!(
                self.room.0 >= buckets_of(self.set.capacity()),
                "a room read low"
            );
            self.bytes()
        }
    }

    impl<K: Owns, V: Owns> Walked for Ordered<K, V> {
        fn walked(&self) -> u64 {
            let own = self
                .map
                .iter()
                .map(|(k, v)| k.owned().saturating_add(v.owned()));
            own.fold(
                tree_bytes::<K, V>(self.map.len(), self.rooted),
                u64::saturating_add,
            )
        }
    }

    impl<K> Walked for OrderedSet<K> {
        fn walked(&self) -> u64 {
            tree_bytes::<K, ()>(self.set.len(), self.rooted)
        }
    }

    impl<T: Walked> Walked for Option<T> {
        fn walked(&self) -> u64 {
            self.as_ref().map_or(0, Walked::walked)
        }
    }
}

mod tests {
    use super::super::*;

    #[test]
    fn a_table_reads_its_buckets_from_its_capacity_91() {
        let mut ledger = Ledger::default();
        let mut table: Table<u64, u64> = Table::default();
        for i in 0..1000 {
            table.put(&mut ledger, i, i).unwrap();
            assert_eq!(table_bytes::<(u64, u64)>(table.room.0), ledger.held());
        }
        let buckets = table.map.capacity() / 7 * 8;
        assert!(buckets.is_power_of_two(), "{buckets}");
    }

    #[test]
    fn an_ask_past_the_limit_allocates_nothing_91() {
        let mut ledger = Ledger::default();
        ledger.begin(Some(10));
        let mut list: List<u64> = List::new();
        assert_eq!(
            list.put(&mut ledger, 1),
            Err(Over {
                needed: 32,
                limit: 10
            })
        );
        assert_eq!((list.len(), ledger.held()), (0, 0));
    }

    /// A value handed to a door that declines is let go with what it owns
    /// given back, so a declined fold leaves the figure as it stood and the
    /// same budget declines again with the same figure (#91; a box of a
    /// held transaction's spends once kept its scripts counted).
    #[test]
    fn a_declined_door_gives_back_what_its_value_holds_91() {
        let mut ledger = Ledger::default();
        let script = Boxed::of(&mut ledger, &[7; 100]).unwrap();
        ledger.begin(Some(100));
        assert!(One::build(&mut ledger, script).is_err());
        assert_eq!(ledger.held(), 0, "a declined box");

        let mut ledger = Ledger::default();
        let script = Boxed::of(&mut ledger, &[7; 100]).unwrap();
        ledger.begin(Some(100));
        let mut table: Table<u64, Boxed<u8>> = Table::default();
        assert!(table.put(&mut ledger, 1, script).is_err());
        assert_eq!((table.len(), ledger.held()), (0, 0), "a declined table");
    }
}
