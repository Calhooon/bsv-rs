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

    /// The buckets a table really has: its clone keeps them, and once
    /// cleared its capacity reads all of them, no slot deleted among them.
    /// `None` for a table of no entries, whose clear frees no deleted slot.
    fn real_room<K: Clone, V: Clone>(map: &SeededHashMap<K, V>) -> Option<usize> {
        let mut empty = map.clone();
        empty.clear();
        (!map.is_empty()).then(|| buckets_of(empty.capacity()))
    }

    impl<T: Owns> Walked for List<T> {
        fn walked(&self) -> u64 {
            self.owned()
        }
    }

    impl<K: Eq + Hash + Owns + Clone, V: Owns + Clone> Walked for Table<K, V> {
        fn walked(&self) -> u64 {
            let real = real_room(&self.map).unwrap_or(self.room.0);
            assert_eq!(self.room.0, real, "the room a table keeps");
            let own = self
                .map
                .iter()
                .map(|(k, v)| k.owned().saturating_add(v.owned()));
            own.fold(self.bytes(), u64::saturating_add)
        }
    }

    impl<K: Eq + Hash + Clone> Walked for Set<K> {
        fn walked(&self) -> u64 {
            let mut empty = self.set.clone();
            empty.clear();
            let real = buckets_of(empty.capacity());
            assert!(
                self.set.is_empty() || self.room.0 == real,
                "the room a set keeps: {} read, {real} held",
                self.room.0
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
            own.fold(tree_bytes::<K, V>(self.map.len()), u64::saturating_add)
        }
    }

    impl<K: Eq + Hash + Owns + Clone, V: Owns + Clone> Walked for Hashed<K, V> {
        /// The count of its length, the room it keeps held to it: one of
        /// the two rooms the count covers.
        fn walked(&self) -> u64 {
            let (n, room) = (self.map.len(), self.room.0);
            let least = least_buckets(n);
            assert!(room == least || room == 2 * least, "{n} in {room}");
            let real = real_room(&self.map).unwrap_or(room);
            assert_eq!(room, real, "{n}: the room the table keeps");
            let owned: u64 = self.map.iter().map(|(k, v)| k.owned() + v.owned()).sum();
            ordered::hashed_bytes::<(K, V)>(n) + owned
        }
    }

    impl<K> Walked for OrderedSet<K> {
        fn walked(&self) -> u64 {
            tree_bytes::<K, ()>(self.set.len())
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
        list.put(&mut ledger, 1).unwrap();
        // Four places asked for with the one held beside them.
        assert_eq!(
            list.put(&mut ledger, 2),
            Err(Over {
                needed: 40,
                limit: 10
            })
        );
        assert_eq!((list.len(), ledger.held()), (1, 8));
    }

    /// A list of one keeps one place, so a held transaction of many inputs asks
    /// for one offset a parent it waits on (#91): four places each once took an
    /// admitted parse past twice its budget on a 32-bit target.
    #[test]
    fn a_list_grows_from_one_place_to_four_to_twice_its_room_91() {
        let (mut ledger, mut list) = (Ledger::default(), List::<u64>::new());
        let rooms = (0..9u64).map(|i| {
            let cost = list.cost(1);
            let before = ledger.held();
            list.put(&mut ledger, i).unwrap();
            assert_eq!(cost.settled, ledger.held() - before, "{i}");
            ledger.held() / 8
        });
        assert_eq!(rooms.collect::<Vec<_>>(), [1, 4, 4, 4, 8, 8, 8, 8, 16]);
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

    /// A table of waits of the keys below `n`, grown one at a time.
    fn waits(n: u64) -> (Ledger, Hashed<u64, u64>) {
        let (mut ledger, mut table) = (Ledger::default(), Hashed::default());
        for i in 0..n {
            table.get_or_put(&mut ledger, i, || i).unwrap();
        }
        (ledger, table)
    }

    /// The bytes of the table's room.
    fn room_bytes(table: &Hashed<u64, u64>) -> u64 {
        table_bytes::<(u64, u64)>(table.room.0)
    }

    /// The table of waits is counted from its length alone (#91): the same
    /// figure whatever was put in and taken out before, and never less than
    /// the room it holds, a rebuild's two rooms together among them. A
    /// table grown past a doubling and taken down again counts what a table
    /// grown to the same length counts, so a cursor read back counts what
    /// its reader counted.
    #[test]
    fn a_table_of_waits_counts_its_length_whatever_came_before_91() {
        use super::Walked;
        let (mut ledger, mut table) = waits(0);
        let mut most = 0;
        for i in 0..3000u64 {
            let before = room_bytes(&table);
            table.get_or_put(&mut ledger, i, || i).unwrap();
            let after = room_bytes(&table);
            // A rebuild holds the old room beside the new: inside the count.
            assert!(after == before || before + after <= ledger.held(), "{i}");
            assert_eq!(table.walked(), ledger.held(), "{i} put");
            most = most.max(ledger.held());
        }
        assert_eq!(ledger.held(), waits(3000).0.held());
        for i in 0..3000u64 {
            let (before, held) = (room_bytes(&table), ledger.held());
            table.remove(&mut ledger, &i).unwrap();
            let after = room_bytes(&table);
            assert!(after == before || before + after <= held, "{i}: a rebuild");
            assert_eq!(table.walked(), ledger.held(), "{i} taken");
            let fresh = waits(2999 - i).0.held();
            assert_eq!(ledger.held(), fresh, "{i}: as one grown to it");
        }
        assert_eq!((ledger.held(), table.room.0, ledger.peak()), (0, 0, most));
    }

    /// Entries put in and taken out in turn at the length where the table
    /// doubles do not rebuild it each time (#91): the room is given back at
    /// four times the least alone, so what the rebuilds copy stays within a
    /// few entries a turn whatever the table holds (a table rebuilt at every
    /// turn copies all it holds, twice). The slots a removal leaves behind
    /// make the table double again once they fill it, by the process's hash
    /// seed: the count reads none of it.
    #[test]
    fn a_table_of_waits_put_and_taken_in_turn_keeps_its_room_91() {
        use super::Walked;
        for edge in [3u64, 7, 14, 28, 56, 112, 448, 3584] {
            let (mut ledger, mut table) = waits(edge);
            let (turns, mut copied) = (4 * edge + 200, 0);
            for key in edge..edge + turns {
                let room = table.room.0;
                table.get_or_put(&mut ledger, key, || 0).unwrap();
                copied += if table.room.0 == room { 0 } else { edge + 1 };
                let room = table.room.0;
                table.remove(&mut ledger, &key).unwrap();
                copied += if table.room.0 == room { 0 } else { edge };
                assert_eq!(table.walked(), ledger.held(), "{edge}: {key}");
            }
            let most = 6 * turns + 3 * (edge + 1);
            assert!(copied <= most, "{edge}: {copied} copied in {turns} turns");
        }
    }

    /// A value put under a key an ordered map holds takes the place of the one
    /// there (#91): the figure stands, at every length, a new node's among
    /// them, and the value replaced is answered.
    #[test]
    fn a_key_put_again_in_an_ordered_map_takes_no_place_91() {
        let (mut ledger, mut map) = (Ledger::default(), Ordered::<u64, u64>::default());
        for n in 0..40u64 {
            assert_eq!(map.insert_or_back(&mut ledger, n, n), Ok(None), "{n}");
            let held = ledger.held();
            assert_eq!(held, tree_bytes::<u64, u64>(map.len()), "{n}");
            assert_eq!(
                map.insert_or_back(&mut ledger, 0, n),
                Ok(Some(n.saturating_sub(1)))
            );
            assert_eq!(ledger.held(), held, "{n}: put again");
        }
    }

    /// No cost is worked out past zero (#91), with overflow checked as every
    /// test is: what a collection of `n` is counted at never falls as `n`
    /// grows, a growth's cost never falls below what it keeps, and two costs
    /// together keep that.
    #[test]
    fn what_a_collection_is_counted_at_never_falls_as_it_grows_91() {
        type Pair = ([u8; 32], u64);
        let (mut costs, mut list) = (vec![Cost::default()], List::<u64>::new());
        let mut ledger = Ledger::default();
        for n in 0..9_000usize {
            let _ = (tree_step::<u64, Pair>(n), tree_less::<u64, Pair>(n + 1));
            let more = ordered::hashed_bytes::<Pair>(n + 1);
            assert!(more >= ordered::hashed_bytes::<Pair>(n), "{n}");
            costs.push(hashed_cost::<Pair>(least_buckets(n), n, n % 97));
            costs.push(list.cost(n % 97));
            list.put(&mut ledger, 0).unwrap();
        }
        for pair in costs.windows(2) {
            let both = [pair[0], pair[0].beside(pair[1]), pair[0].then(pair[1])];
            assert!(both.iter().all(|c| c.peak >= c.settled), "{both:?}");
        }
    }

    /// A key a table holds already, put again where the table has no room
    /// left, grows nothing (#91): the map's own insert asks for one place
    /// more before it looks the key up, so a table full to its capacity once
    /// doubled there with nothing asked of the ledger.
    #[test]
    fn a_key_put_again_in_a_full_table_grows_nothing_91() {
        use super::Walked;
        for full in [3u64, 7, 14, 28, 56, 112, 448, 3584] {
            let mut ledger = Ledger::default();
            let (mut table, mut set) = (Table::<u64, u64>::default(), Set::<u64>::default());
            for i in 0..full {
                table.put(&mut ledger, i, i).unwrap();
                set.put(&mut ledger, i).unwrap();
            }
            assert_eq!((table.capacity(), set.capacity()), (table.len(), set.len()));
            let held = ledger.held();
            // A bound at what is held: what grows nothing asks nothing.
            ledger.begin(Some(held));
            assert_eq!(table.put(&mut ledger, 0, 9), Ok(Some(0)), "{full}");
            assert_eq!(set.put(&mut ledger, 0), Ok(false), "{full}");
            assert_eq!(table.get(&0), Some(&9), "{full}: the value replaced");
            assert_eq!((table.len(), set.len()), (table.capacity(), set.capacity()));
            assert_eq!(table.walked() + set.walked(), held, "{full}");
            assert_eq!(ledger.held(), held, "{full}");
        }
    }

    /// The table of waits filled to its edge at each doubling from 64
    /// buckets to 32,768, one woken and one held in turn there until its
    /// deleted slots have made it rebuild, then woken down to 15 and to none
    /// (#91): after every call the room it keeps is the room it has
    /// (`walked`), and what it counts covers that room.
    #[test]
    fn a_table_of_waits_cycled_at_every_doubling_counts_its_room_91() {
        use super::Walked;
        let (mut ledger, mut table) = waits(0);
        let (mut oldest, mut next, mut rebuilt, mut worst) = (0u64, 0u64, 0, 0f64);
        for edge in (6..=15).map(|bits| (1u64 << bits) / 8 * 7) {
            while next - oldest < edge {
                table.get_or_put(&mut ledger, next, || 0).unwrap();
                next += 1;
            }
            let turns = 3 * edge;
            for turn in 0..turns {
                let room = table.room.0;
                table.remove(&mut ledger, &oldest).unwrap();
                table.get_or_put(&mut ledger, next, || 0).unwrap();
                (oldest, next) = (oldest + 1, next + 1);
                rebuilt += usize::from(table.room.0 != room);
                // The walk clones the table: each turn of a small one, and
                // every rebuild and one turn in 512 of a large one.
                if edge <= 448 || table.room.0 != room || turn % 512 == 0 {
                    assert_eq!(table.walked(), ledger.held(), "{edge}: turn {turn}");
                }
                worst = worst.max(room_bytes(&table) as f64 / ledger.held() as f64);
            }
        }
        assert!(rebuilt > 0, "no table rebuilt for its deleted slots");
        while oldest < next {
            table.remove(&mut ledger, &oldest).unwrap();
            oldest += 1;
            let n = next - oldest;
            if n <= 448 || n % 512 == 0 {
                assert_eq!(table.walked(), ledger.held(), "down to {n}");
            }
            if n > 0 {
                worst = worst.max(room_bytes(&table) as f64 / ledger.held() as f64);
            }
            if n == 15 {
                assert_eq!(ledger.held(), waits(15).0.held(), "as one grown to 15");
            }
        }
        println!("{rebuilt} rebuilds; the room at most {worst:.3} of the figure");
        assert!(worst <= 1.0, "{worst}");
        assert_eq!(ledger.held(), 0);
    }

    /// A place the limit refuses is not made: the table, its room and the
    /// figure as they stood (#91).
    #[test]
    fn a_table_of_waits_declined_changes_nothing_91() {
        for n in [0u64, 3, 14, 15] {
            let (mut ledger, mut table) = waits(n);
            let (held, room) = (ledger.held(), (table.room.0, table.capacity()));
            let step = table.cost_after(0, 1);
            ledger.begin(Some(held));
            let over = table.get_or_put(&mut ledger, n, || n).map(|_| ()).err();
            if step == Cost::default() {
                assert_eq!(over, None, "{n}: a place inside the count");
                continue;
            }
            assert!(over.is_some(), "{n}");
            let stands = (table.len() as u64, ledger.held());
            assert_eq!(stands, (n, held), "{n}");
            assert_eq!((table.room.0, table.capacity()), room, "{n}: its room");
            assert_eq!(
                ledger.judge_cost(step).err(),
                over,
                "{n}: the cost is the ask"
            );
        }
    }
}
