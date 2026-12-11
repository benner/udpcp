// SPDX-FileCopyrightText: 2026 Nerijus Bendžiūnas
// SPDX-License-Identifier: MIT

//! Set of chunk sequence numbers, one bit per chunk of a transfer.

use crate::protocol::BITMAP_BITS_PER_WORD;

pub(crate) struct ChunkSet {
    words: Vec<u64>,
}

impl ChunkSet {
    pub(crate) fn new(total_chunks: u32) -> Self {
        ChunkSet {
            words: vec![0u64; total_chunks.div_ceil(BITMAP_BITS_PER_WORD) as usize],
        }
    }

    pub(crate) fn insert(&mut self, seq: u32) -> bool {
        let (word, bit) = Self::locate(seq);
        let newly_added = self.words[word] & bit == 0;
        self.words[word] |= bit;

        newly_added
    }

    pub(crate) fn contains(&self, seq: u32) -> bool {
        let (word, bit) = Self::locate(seq);

        self.words[word] & bit != 0
    }

    pub(crate) fn remove(&mut self, seq: u32) {
        let (word, bit) = Self::locate(seq);
        self.words[word] &= !bit;
    }

    fn locate(seq: u32) -> (usize, u64) {
        (
            (seq / BITMAP_BITS_PER_WORD) as usize,
            1u64 << (seq % BITMAP_BITS_PER_WORD),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_reports_only_the_first_addition() {
        let mut set = ChunkSet::new(130);

        assert!(set.insert(129));
        assert!(!set.insert(129));
        assert!(set.insert(64));
    }

    #[test]
    fn contains_only_inserted_chunks() {
        let mut set = ChunkSet::new(130);
        set.insert(64);

        assert!(set.contains(64));
        assert!(!set.contains(63));
        assert!(!set.contains(65));
    }

    #[test]
    fn removed_chunk_can_be_inserted_again() {
        let mut set = ChunkSet::new(130);
        set.insert(63);
        set.insert(64);

        set.remove(63);

        assert!(set.insert(63));
        assert!(!set.insert(64));
    }
}
