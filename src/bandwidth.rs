// SPDX-FileCopyrightText: 2026 Nerijus Bendžiūnas
// SPDX-License-Identifier: MIT

use std::fmt;
use std::str::FromStr;

const BYTES_PER_KIB: u64 = 1024;
const BYTES_PER_MIB: u64 = BYTES_PER_KIB * BYTES_PER_KIB;
const BYTES_PER_GIB: u64 = BYTES_PER_MIB * BYTES_PER_KIB;
const BYTES_PER_KB: f64 = 1e3;
const BYTES_PER_MB: f64 = 1e6;
const BYTES_PER_GB: f64 = 1e9;
const BITS_PER_BYTE: f64 = 8.0;

const ACCEPTED_FORMS: &str = "expected a number with an optional unit: B, KiB, MiB, GiB, KB, MB, GB \
     (each may end in /s), bps, Kbps, Mbps or Gbps; a bare number is KiB/s";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bandwidth {
    bytes_per_second: u64,
}

impl Bandwidth {
    pub const fn from_kib_per_second(kib_per_second: u64) -> Self {
        Self {
            bytes_per_second: kib_per_second * BYTES_PER_KIB,
        }
    }

    pub fn bytes_per_second(self) -> u64 {
        self.bytes_per_second
    }
}

fn bytes_per_unit(unit: &str) -> Option<f64> {
    let bytes = match unit {
        "" => BYTES_PER_KIB as f64,
        "bps" => 1.0 / BITS_PER_BYTE,
        "kbps" => BYTES_PER_KB / BITS_PER_BYTE,
        "mbps" => BYTES_PER_MB / BITS_PER_BYTE,
        "gbps" => BYTES_PER_GB / BITS_PER_BYTE,
        _ => match unit.strip_suffix("/s").unwrap_or(unit) {
            "b" => 1.0,
            "kib" => BYTES_PER_KIB as f64,
            "mib" => BYTES_PER_MIB as f64,
            "gib" => BYTES_PER_GIB as f64,
            "kb" => BYTES_PER_KB,
            "mb" => BYTES_PER_MB,
            "gb" => BYTES_PER_GB,
            _ => return None,
        },
    };

    Some(bytes)
}

impl FromStr for Bandwidth {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let unit_start = text
            .find(|character: char| !(character.is_ascii_digit() || character == '.'))
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(unit_start);

        let amount: f64 = number
            .parse()
            .map_err(|_| format!("invalid rate `{text}`: {ACCEPTED_FORMS}"))?;
        let bytes_per_unit = bytes_per_unit(&unit.trim().to_ascii_lowercase())
            .ok_or_else(|| format!("unknown unit in `{text}`: {ACCEPTED_FORMS}"))?;

        let bytes_per_second = (amount * bytes_per_unit).round();
        if bytes_per_second >= u64::MAX as f64 {
            return Err(format!("rate `{text}` is too large"));
        }

        let slowest_limited_rate = if amount > 0.0 { 1 } else { 0 };

        Ok(Self {
            bytes_per_second: (bytes_per_second as u64).max(slowest_limited_rate),
        })
    }
}

impl fmt::Display for Bandwidth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.bytes_per_second;

        if bytes == 0 {
            return write!(formatter, "0");
        }

        let (divisor, unit) = [
            (BYTES_PER_GIB, "GiB/s"),
            (BYTES_PER_MIB, "MiB/s"),
            (BYTES_PER_KIB, "KiB/s"),
        ]
        .into_iter()
        .find(|(divisor, _)| bytes.is_multiple_of(*divisor))
        .unwrap_or((1, "B/s"));

        write!(formatter, "{}{}", bytes / divisor, unit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> u64 {
        text.parse::<Bandwidth>().unwrap().bytes_per_second()
    }

    #[test]
    fn bare_number_is_kib_per_second() {
        assert_eq!(parsed("512"), 512 * 1024);
    }

    #[test]
    fn zero_means_unlimited_in_any_unit() {
        for text in ["0", "0MiB/s", "0Mbps"] {
            assert_eq!(parsed(text), 0, "{text}");
        }
    }

    #[test]
    fn binary_units_multiply_by_1024() {
        assert_eq!(parsed("3KiB/s"), 3 * 1024);
        assert_eq!(parsed("10MiB/s"), 10 * 1024 * 1024);
        assert_eq!(parsed("1GiB/s"), 1024 * 1024 * 1024);
    }

    #[test]
    fn decimal_units_multiply_by_1000() {
        assert_eq!(parsed("200B/s"), 200);
        assert_eq!(parsed("3KB/s"), 3_000);
        assert_eq!(parsed("10MB/s"), 10_000_000);
        assert_eq!(parsed("1GB/s"), 1_000_000_000);
    }

    #[test]
    fn bit_rates_are_divided_by_eight() {
        assert_eq!(parsed("800bps"), 100);
        assert_eq!(parsed("64Kbps"), 8_000);
        assert_eq!(parsed("100Mbps"), 12_500_000);
        assert_eq!(parsed("1Gbps"), 125_000_000);
    }

    #[test]
    fn per_second_suffix_case_and_spaces_are_optional() {
        for text in [
            "10MiB/s",
            "10MiB",
            "10mib/s",
            "10MIB",
            "10 MiB/s",
            " 10MiB/s ",
        ] {
            assert_eq!(parsed(text), 10 * 1024 * 1024, "{text}");
        }
        assert_eq!(parsed("100mbps"), parsed("100Mbps"));
    }

    #[test]
    fn fractions_are_accepted() {
        assert_eq!(parsed("1.5MiB/s"), 1024 * 1024 * 3 / 2);
        assert_eq!(parsed("0.5"), 512);
    }

    #[test]
    fn tiny_nonzero_rate_stays_limited() {
        assert_eq!(parsed("0.1B/s"), 1);
        assert_eq!(parsed("1bps"), 1);
    }

    #[test]
    fn ambiguous_or_malformed_input_is_rejected() {
        for text in [
            "", "abc", "MiB", "-5", "10K", "10M", "10G", "512/s", "10Mbps/s", "1e3", "1.2.3",
            "10 Mi B",
        ] {
            assert!(text.parse::<Bandwidth>().is_err(), "{text:?} must fail");
        }
    }

    #[test]
    fn rate_beyond_u64_is_rejected() {
        let error = "99999999999999GiB".parse::<Bandwidth>().unwrap_err();

        assert!(error.contains("too large"), "got: {error}");
    }

    #[test]
    fn display_uses_the_largest_exact_binary_unit() {
        let shown = |bytes_per_second| Bandwidth { bytes_per_second }.to_string();

        assert_eq!(shown(0), "0");
        assert_eq!(shown(1500), "1500B/s");
        assert_eq!(shown(512 * 1024), "512KiB/s");
        assert_eq!(shown(10 * 1024 * 1024), "10MiB/s");
        assert_eq!(shown(2 * 1024 * 1024 * 1024), "2GiB/s");
    }

    #[test]
    fn display_output_parses_back_to_the_same_rate() {
        for bytes_per_second in [0, 1, 1500, 512 * 1024, 10 * 1024 * 1024, 12_500_000] {
            let bandwidth = Bandwidth { bytes_per_second };

            assert_eq!(bandwidth.to_string().parse(), Ok(bandwidth));
        }
    }
}
