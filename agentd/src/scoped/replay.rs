//! In-process index for a single, exclusively owned offline worker and workspace.
//! Entries are never evicted. No restart can recreate the authority from this index.
use std::collections::HashMap;

pub(super) type Key = (String, u64, String);

pub(super) struct Book<T> {
    entries: HashMap<Key, (String, Option<T>)>,
    active: Option<Key>,
    capacity: usize,
    sealed: bool,
}

impl<T> Book<T> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            active: None,
            capacity,
            sealed: false,
        }
    }

    /// Only the caller receiving None may allocate an instance. A Started
    /// result can already be read while its workspace is still occupied.
    pub(super) fn reserve_or_replay(&mut self, key: &Key, input: &str) -> Result<Option<&T>, u16> {
        if self.entries.contains_key(key) {
            let (digest, saved) = &self.entries[key];
            if input != digest {
                return Err(abi::EINVAL);
            }
            return saved.as_ref().map(Some).ok_or(abi::EAGAIN);
        }
        if self.sealed {
            return Err(abi::EIO);
        }
        if self.active.is_some() || self.entries.len() >= self.capacity {
            return Err(abi::EAGAIN);
        }
        self.active = Some(key.clone());
        self.entries.insert(key.clone(), (input.to_owned(), None));
        Ok(None)
    }

    /// Only before allocation, persistent intent or any other side effect.
    pub(super) fn cancel(&mut self, key: &Key) -> Result<(), u16> {
        if self.active.as_ref() != Some(key) || !matches!(self.entries.get(key), Some((_, None))) {
            return Err(abi::EIO);
        }
        self.entries.remove(key);
        self.active = None;
        Ok(())
    }

    pub(super) fn publish(&mut self, key: &Key, saved: T) -> Result<(), u16> {
        if self.sealed || self.active.as_ref() != Some(key) {
            return Err(abi::EIO);
        }
        let slot = &mut self.entries.get_mut(key).ok_or(abi::EIO)?.1;
        if slot.is_some() {
            return Err(abi::EIO);
        }
        *slot = Some(saved);
        Ok(())
    }

    pub(super) fn finish(&mut self, key: &Key) -> Result<(), u16> {
        if self.active.as_ref() != Some(key) || self.entries.get(key).is_none_or(|e| e.1.is_none())
        {
            return Err(abi::EIO);
        }
        self.active = None;
        Ok(())
    }

    pub(super) fn seal(&mut self) {
        self.sealed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Barrier, Mutex};

    fn key(name: &str, epoch: u64, id: &str) -> Key {
        (name.into(), epoch, id.into())
    }

    #[test]
    fn simultaneous_requests_have_one_owner_and_never_reopen() {
        let book = Mutex::new(Book::<u16>::new(2));
        let gate = Barrier::new(2);
        let k = key("service", 1, "request");
        std::thread::scope(|s| {
            let attempt = || {
                gate.wait();
                book.lock()
                    .unwrap()
                    .reserve_or_replay(&k, "input")
                    .map(|v| v.copied())
            };
            let other = s.spawn(attempt);
            let results = [attempt(), other.join().unwrap()];
            assert!(results.contains(&Ok(None)) && results.contains(&Err(abi::EAGAIN)));
        });
        let mut book = book.into_inner().unwrap();
        assert_eq!(book.reserve_or_replay(&k, "changed"), Err(abi::EINVAL));
        assert_eq!(
            book.reserve_or_replay(&key("other", 1, "request"), "input"),
            Err(abi::EAGAIN)
        );
        assert_eq!(
            book.reserve_or_replay(&key("service", 2, "request"), "input"),
            Err(abi::EAGAIN)
        );
        book.publish(&k, 7).unwrap();
        assert_eq!(book.reserve_or_replay(&k, "input"), Ok(Some(&7)));
        assert_eq!(book.publish(&k, 9), Err(abi::EIO));
        book.finish(&k).unwrap();
        let other = key("other", 1, "request");
        assert_eq!(book.reserve_or_replay(&other, "input"), Ok(None));
        book.publish(&other, abi::EIO).unwrap();
        book.finish(&other).unwrap();
        assert_eq!(book.reserve_or_replay(&other, "input"), Ok(Some(&abi::EIO)));
        assert_eq!(book.reserve_or_replay(&k, "input"), Ok(Some(&7)));
        assert_eq!(book.reserve_or_replay(&k, "changed"), Err(abi::EINVAL));
        assert_eq!(
            book.reserve_or_replay(&key("service", 2, "request"), "input"),
            Err(abi::EAGAIN)
        );
    }

    #[test]
    fn only_an_unallocated_reservation_can_be_cancelled() {
        let mut book = Book::new(1);
        let k = key("p", 1, "r");
        let other = key("p", 1, "q");
        book.reserve_or_replay(&k, "input").unwrap();
        assert_eq!(book.cancel(&other), Err(abi::EIO));
        book.cancel(&k).unwrap();
        book.reserve_or_replay(&other, "input").unwrap();
        book.publish(&other, 7).unwrap();
        assert_eq!(book.cancel(&other), Err(abi::EIO));
        book.finish(&other).unwrap();
        assert_eq!(book.reserve_or_replay(&other, "input"), Ok(Some(&7)));
    }

    #[test]
    fn uncertain_work_retains_capacity_and_corrupt_results_close_the_writer() {
        let mut book = Book::<u16>::new(3);
        let k = key("p", 1, "r");
        let other = key("p", 1, "q");
        book.reserve_or_replay(&k, "a").unwrap();
        assert_eq!(book.finish(&k), Err(abi::EIO));
        assert_eq!(book.publish(&other, 13), Err(abi::EIO));
        book.seal();
        assert_eq!(book.reserve_or_replay(&k, "a"), Err(abi::EAGAIN));
        assert_eq!(book.reserve_or_replay(&k, "b"), Err(abi::EINVAL));
        assert_eq!(book.reserve_or_replay(&other, "a"), Err(abi::EIO));
        assert_eq!(book.publish(&k, 7), Err(abi::EIO));
    }
}
