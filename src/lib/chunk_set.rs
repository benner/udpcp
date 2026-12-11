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

    pub(crate) fn absent_below(&self, upto: u32) -> impl Iterator<Item = u32> + '_ {
        let words_in_range = upto.div_ceil(BITMAP_BITS_PER_WORD) as usize;

        self.words[..words_in_range]
            .iter()
            .enumerate()
            .filter(|&(_, &word)| word != u64::MAX)
            .flat_map(|(index, &word)| {
                let first_seq = index as u32 * BITMAP_BITS_PER_WORD;
                let mut absent = !word;

                std::iter::from_fn(move || {
                    if absent == 0 {
                        return None;
                    }

                    let seq = first_seq + absent.trailing_zeros();
                    absent &= absent - 1;

                    Some(seq)
                })
            })
            .take_while(move |&seq| seq < upto)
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
    fn absent_below_lists_gaps_in_order_across_words() {
        let mut set = ChunkSet::new(200);
        (0..200)
            .filter(|seq| ![3, 63, 64, 130, 199].contains(seq))
            .for_each(|seq| {
                set.insert(seq);
            });

        assert_eq!(
            set.absent_below(200).collect::<Vec<u32>>(),
            vec![3, 63, 64, 130, 199]
        );
    }

    #[test]
    fn absent_below_stops_at_the_bound() {
        let set = ChunkSet::new(200);

        assert_eq!(
            set.absent_below(3).collect::<Vec<u32>>(),
            vec![0, 1, 2],
            "bound inside the first word"
        );
        assert_eq!(set.absent_below(64).count(), 64, "bound on a word edge");
        assert_eq!(set.absent_below(0).count(), 0);
        assert_eq!(
            set.absent_below(200).count(),
            200,
            "unused bits of the last word are not chunks"
        );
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
