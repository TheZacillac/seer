//! The A+…F letter scale (with plus and minus, no E) shared by every
//! graded report.
//!
//! `seer headers` and `seer audit` both turn a 0–100 score into a letter;
//! the bands live here once so the same letter means the same thing in both.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A letter grade, declared worst (`F`) to best (`APlus`) so `Ord` compares
/// grades directly (`min` caps a grade).
///
/// Each passing letter spans ten points (A 90–100, B 80s, C 70s, D 60s) and
/// splits by the last digit: 0–2 minus, 3–6 plain, 7–9 plus, with 100 an
/// A+. Below 60 is F, which has no plus or minus. There is no E.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Letter {
    /// Below 60. Also reads the `E` that grade histories saved before E
    /// was dropped.
    #[serde(alias = "E")]
    F,
    #[serde(rename = "D-")]
    DMinus,
    D,
    #[serde(rename = "D+")]
    DPlus,
    #[serde(rename = "C-")]
    CMinus,
    C,
    #[serde(rename = "C+")]
    CPlus,
    #[serde(rename = "B-")]
    BMinus,
    B,
    #[serde(rename = "B+")]
    BPlus,
    #[serde(rename = "A-")]
    AMinus,
    A,
    #[serde(rename = "A+")]
    APlus,
}

impl Letter {
    /// Every letter, worst to best.
    pub const ALL: [Letter; 13] = [
        Letter::F,
        Letter::DMinus,
        Letter::D,
        Letter::DPlus,
        Letter::CMinus,
        Letter::C,
        Letter::CPlus,
        Letter::BMinus,
        Letter::B,
        Letter::BPlus,
        Letter::AMinus,
        Letter::A,
        Letter::APlus,
    ];

    /// Maps a 0–100 score to its band.
    pub fn from_score(score: u32) -> Self {
        if score < 60 {
            return Letter::F;
        }
        let score = score.min(100);
        // Ten points per letter from D (60) up; 100 joins the A band.
        let band = (score.min(99) / 10 - 6) as usize;
        let step = match score % 10 {
            _ if score == 100 => 2,
            0..=2 => 0,
            3..=6 => 1,
            _ => 2,
        };
        Letter::ALL[1 + band * 3 + step]
    }

    /// The letter without its plus or minus (`B+` → `B`).
    pub fn base(self) -> Self {
        match self {
            Letter::F => Letter::F,
            Letter::DMinus | Letter::D | Letter::DPlus => Letter::D,
            Letter::CMinus | Letter::C | Letter::CPlus => Letter::C,
            Letter::BMinus | Letter::B | Letter::BPlus => Letter::B,
            Letter::AMinus | Letter::A | Letter::APlus => Letter::A,
        }
    }

    /// The printed letter (`"A+"`, `"B-"` … `"F"`), identical to its serde
    /// form.
    pub fn as_str(self) -> &'static str {
        match self {
            Letter::APlus => "A+",
            Letter::A => "A",
            Letter::AMinus => "A-",
            Letter::BPlus => "B+",
            Letter::B => "B",
            Letter::BMinus => "B-",
            Letter::CPlus => "C+",
            Letter::C => "C",
            Letter::CMinus => "C-",
            Letter::DPlus => "D+",
            Letter::D => "D",
            Letter::DMinus => "D-",
            Letter::F => "F",
        }
    }
}

impl fmt::Display for Letter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Letter {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let wanted = s.trim().to_ascii_uppercase();
        Letter::ALL
            .into_iter()
            .find(|l| l.as_str() == wanted)
            .ok_or_else(|| {
                format!("invalid grade '{wanted}' (expected A+, A, A-, B+, B, B-, C+, C, C-, D+, D, D- or F)")
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_bands_are_ten_points_split_by_the_last_digit() {
        for (score, letter) in [
            (100, Letter::APlus),
            (97, Letter::APlus),
            (96, Letter::A),
            (93, Letter::A),
            (92, Letter::AMinus),
            (90, Letter::AMinus),
            (89, Letter::BPlus),
            (87, Letter::BPlus),
            (86, Letter::B),
            (83, Letter::B),
            (82, Letter::BMinus),
            (80, Letter::BMinus),
            (79, Letter::CPlus),
            (75, Letter::C),
            (70, Letter::CMinus),
            (69, Letter::DPlus),
            (65, Letter::D),
            (62, Letter::DMinus),
            (60, Letter::DMinus),
            (59, Letter::F),
            (30, Letter::F),
            (0, Letter::F),
            (u32::MAX, Letter::APlus),
        ] {
            assert_eq!(Letter::from_score(score), letter, "score {score}");
        }
        assert_eq!(Letter::BPlus.base(), Letter::B);
    }

    #[test]
    fn letters_order_worst_to_best() {
        let mut sorted = Letter::ALL;
        sorted.sort();
        assert_eq!(sorted, Letter::ALL);
        assert!(Letter::F < Letter::DMinus);
        assert!(Letter::BPlus < Letter::AMinus);
        assert_eq!(Letter::APlus.min(Letter::C), Letter::C);
    }

    #[test]
    fn parses_and_prints_round_trip() {
        for letter in Letter::ALL {
            assert_eq!(letter.as_str().parse::<Letter>(), Ok(letter));
            assert_eq!(letter.to_string(), letter.as_str());
            let json = serde_json::to_string(&letter).unwrap();
            assert_eq!(json, format!("\"{}\"", letter.as_str()));
            assert_eq!(serde_json::from_str::<Letter>(&json).unwrap(), letter);
        }
        assert_eq!(" a+ ".parse::<Letter>(), Ok(Letter::APlus));
        assert_eq!("b-".parse::<Letter>(), Ok(Letter::BMinus));
        assert!("Z".parse::<Letter>().is_err());
        // There is no E grade, and no F+ or F-.
        for bad in ["E", "F+", "F-"] {
            assert!(bad.parse::<Letter>().is_err(), "{bad}");
        }
    }

    /// Grade histories saved while E existed still load: E reads as F.
    #[test]
    fn a_saved_e_reads_as_f() {
        assert_eq!(serde_json::from_str::<Letter>("\"E\"").unwrap(), Letter::F);
    }
}
