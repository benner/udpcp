// SPDX-FileCopyrightText: 2026 Nerijus Bendžiūnas
// SPDX-License-Identifier: MIT

//! The `--chunk` value: a fixed size, or a size picked from the route MTU.

use std::fmt;
use std::str::FromStr;

use udpcp::DEFAULT_CHUNK_SIZE;

const AUTO: &str = "auto";
const MAX: &str = "max";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkChoice {
    Auto,
    Max,
    Bytes(u32),
}

impl ChunkChoice {
    /// Turn the choice into a chunk size. `largest_fitting` is the largest
    /// chunk the route MTU allows, when the system could report one.
    pub fn resolve(self, largest_fitting: Option<u32>) -> u32 {
        match self {
            ChunkChoice::Bytes(bytes) => bytes,
            ChunkChoice::Max => largest_fitting.unwrap_or(DEFAULT_CHUNK_SIZE),
            ChunkChoice::Auto => {
                largest_fitting.map_or(DEFAULT_CHUNK_SIZE, |fit| fit.min(DEFAULT_CHUNK_SIZE))
            }
        }
    }

    pub fn needs_route_mtu(self) -> bool {
        !matches!(self, ChunkChoice::Bytes(_))
    }
}

impl FromStr for ChunkChoice {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case(AUTO) {
            return Ok(ChunkChoice::Auto);
        }

        if value.eq_ignore_ascii_case(MAX) {
            return Ok(ChunkChoice::Max);
        }

        value
            .parse()
            .map(ChunkChoice::Bytes)
            .map_err(|_| format!("expected a number of bytes, `{AUTO}` or `{MAX}`"))
    }
}

impl fmt::Display for ChunkChoice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChunkChoice::Auto => formatter.write_str(AUTO),
            ChunkChoice::Max => formatter.write_str(MAX),
            ChunkChoice::Bytes(bytes) => write!(formatter, "{bytes}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_words_and_numbers() {
        assert_eq!("auto".parse(), Ok(ChunkChoice::Auto));
        assert_eq!("MAX".parse(), Ok(ChunkChoice::Max));
        assert_eq!("980".parse(), Ok(ChunkChoice::Bytes(980)));
    }

    #[test]
    fn rejects_anything_else_with_the_accepted_forms() {
        let error = "big".parse::<ChunkChoice>().unwrap_err();

        assert!(error.contains("auto") && error.contains("max"), "{error}");
        assert!("-1".parse::<ChunkChoice>().is_err());
        assert!("1400B".parse::<ChunkChoice>().is_err());
    }

    #[test]
    fn display_round_trips() {
        for choice in [ChunkChoice::Auto, ChunkChoice::Max, ChunkChoice::Bytes(980)] {
            assert_eq!(choice.to_string().parse(), Ok(choice));
        }
    }

    #[test]
    fn fixed_size_ignores_the_route() {
        assert_eq!(ChunkChoice::Bytes(980).resolve(Some(1465)), 980);
        assert_eq!(ChunkChoice::Bytes(9000).resolve(Some(989)), 9000);
    }

    #[test]
    fn auto_never_exceeds_the_default() {
        assert_eq!(ChunkChoice::Auto.resolve(Some(989)), 989);
        assert_eq!(ChunkChoice::Auto.resolve(Some(1465)), DEFAULT_CHUNK_SIZE);
        assert_eq!(ChunkChoice::Auto.resolve(Some(65_500)), DEFAULT_CHUNK_SIZE);
        assert_eq!(ChunkChoice::Auto.resolve(None), DEFAULT_CHUNK_SIZE);
    }

    #[test]
    fn max_takes_everything_the_route_allows() {
        assert_eq!(ChunkChoice::Max.resolve(Some(989)), 989);
        assert_eq!(ChunkChoice::Max.resolve(Some(65_500)), 65_500);
        assert_eq!(ChunkChoice::Max.resolve(None), DEFAULT_CHUNK_SIZE);
    }
}
