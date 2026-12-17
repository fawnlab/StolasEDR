//! Test helpers shared by the crates: deterministic mutation of sample
//! inputs for robustness tests of the parsers. Log lines, process names,
//! file names and HTTP requests come from attackers, and the agent runs as
//! root: a parser must never panic or hang, whatever the input.
//!
//! Not used by the agent itself; public only so the daemon crate's tests
//! can use it.

#![doc(hidden)]

/// Small deterministic generator (xorshift64*), so a failure reproduces.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

/// Tokens that tend to break hand-written parsers.
const TOKENS: &[&str] = &[
    "\"",
    "'",
    "[",
    "]",
    "{",
    "}",
    "(",
    ")",
    ":",
    " ",
    "  ",
    "\t",
    "\\",
    "\0",
    "\n",
    "-",
    "/",
    "../",
    "%",
    "%00",
    "%25",
    "=",
    ",",
    ";",
    "|",
    "@",
    "é",
    "日本語",
    "\u{202e}",
    "\u{feff}",
    "🦀",
    "999999999999999999999999",
    "-1",
    "0",
    "::ffff:",
    "::",
    "255.255.255.256",
    "203.0.113.7",
    "2001:db8::1",
    "port",
    "from",
    "for",
    "user",
    "invalid user",
    "Failed",
    "Accepted",
    "password",
    "sshd[",
    "]:",
    "HTTP/1.1",
    "GET",
    "\"-\"",
    "null",
    "true",
];

/// `count` inputs: random mutations of the seeds (1-4 edits each) plus some
/// random strings of tokens. The same seed list always gives the same set.
pub fn mutations(seeds: &[&str], count: usize) -> Vec<String> {
    let mut rng = Rng::new(0x5701_a5ed);
    let mut out = Vec::with_capacity(count + seeds.len());
    out.extend(seeds.iter().map(|s| (*s).to_owned()));
    for i in 0..count {
        if i % 10 == 9 || seeds.is_empty() {
            let n = 1 + rng.below(30);
            out.push((0..n).map(|_| TOKENS[rng.below(TOKENS.len())]).collect());
            continue;
        }
        let mut chars: Vec<char> = seeds[rng.below(seeds.len())].chars().collect();
        for _ in 0..1 + rng.below(4) {
            mutate(&mut chars, &mut rng);
        }
        out.push(chars.into_iter().collect());
    }
    out
}

fn mutate(chars: &mut Vec<char>, rng: &mut Rng) {
    let len = chars.len();
    let at = rng.below(len + 1);
    match rng.below(7) {
        0 => chars.truncate(at),
        1 => {
            let token: Vec<char> = TOKENS[rng.below(TOKENS.len())].chars().collect();
            chars.splice(at..at, token);
        }
        2 if len > 0 => {
            let end = (at + 1 + rng.below(20)).min(len);
            let start = at.min(end);
            chars.drain(start..end);
        }
        3 if len > 0 => {
            // Repeat a slice many times (long fields, nested brackets).
            let start = at.min(len - 1);
            let end = (start + 1 + rng.below(8)).min(len);
            let piece: Vec<char> = chars[start..end].to_vec();
            let times = 1 + rng.below(200);
            let repeated: Vec<char> = piece
                .iter()
                .copied()
                .cycle()
                .take(piece.len() * times)
                .collect();
            chars.splice(start..start, repeated);
        }
        4 if len > 0 => {
            let pos = at.min(len - 1);
            chars[pos] = char::from_u32(rng.below(0x3000) as u32).unwrap_or('?');
        }
        5 => {
            let digits: String = (0..1 + rng.below(25))
                .map(|_| char::from(b'0' + rng.below(10) as u8))
                .collect();
            chars.splice(at..at, digits.chars());
        }
        _ => chars.rotate_left(at.min(len)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutations_are_deterministic_and_varied() {
        let a = mutations(
            &["Failed password for root from 203.0.113.5 port 22 ssh2"],
            500,
        );
        let b = mutations(
            &["Failed password for root from 203.0.113.5 port 22 ssh2"],
            500,
        );
        assert_eq!(a, b);
        let distinct: std::collections::HashSet<_> = a.iter().collect();
        assert!(distinct.len() > 400);
    }

    /// Parsers of attacker-controlled system files never panic.
    #[test]
    fn core_parsers_survive_mutated_input() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin";
        for input in mutations(&[passwd], 20_000) {
            let _ = crate::users::parse_passwd(&input);
        }
    }
}
