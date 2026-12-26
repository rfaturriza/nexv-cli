use aho_corasick::{Anchored, automaton::Automaton, dfa::DFA, nfa::contiguous::NFA};
use anyhow::{Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use nexv_crypto::LockedBuffer;
use std::{
    collections::{BTreeMap, VecDeque},
    io::{ErrorKind, Read, Write},
};
use zeroize::Zeroize;

const CHUNK: usize = 64 * 1024;
pub const MIN_REDACT_LEN: usize = 6;

enum Matcher {
    Dfa(DFA),
    Nfa(NFA),
}

pub struct Redactor {
    machine: Matcher,
    labels: Vec<Vec<u8>>,
    first: Vec<u8>,
    start_mask: [bool; 256],
    hold: usize,
}

struct Span {
    start: usize,
    end: usize,
    label: usize,
}

/// Merge the union of overlapping matches, including suffixes of an already
/// emitted replacement. The automaton reports matches in end-position order.
#[derive(Default)]
struct Pending {
    spans: VecDeque<Span>,
    covered: usize,
}

impl Pending {
    fn add(&mut self, mut span: Span) {
        while self
            .spans
            .back()
            .is_some_and(|other| other.end > span.start)
        {
            if let Some(other) = self.spans.pop_back()
                && other.start < span.start
            {
                span.start = other.start;
                span.label = other.label;
            }
        }
        self.spans.push_back(span);
    }

    fn emit(
        &mut self,
        labels: &[Vec<u8>],
        start: usize,
        data: &[u8],
        out: &mut impl Write,
    ) -> Result<()> {
        let end = start + data.len();
        let mut cursor = self.covered.max(start);
        while self.spans.front().is_some_and(|span| span.start < end) {
            if let Some(span) = self.spans.pop_front() {
                if span.start >= cursor {
                    out.write_all(&data[cursor - start..span.start - start])?;
                    out.write_all(&labels[span.label])?;
                }
                cursor = cursor.max(span.end);
            }
        }
        if cursor < end {
            out.write_all(&data[cursor - start..])?;
        }
        self.covered = cursor.max(end);
        Ok(())
    }
}

fn percent_encode(value: &[u8], dst: &mut [u8], hex: &[u8; 16], form: bool) -> usize {
    let mut n = 0;
    for &c in value {
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
            dst[n] = c;
            n += 1;
        } else if form && c == b' ' {
            dst[n] = b'+';
            n += 1;
        } else {
            dst[n..n + 3].copy_from_slice(&[
                b'%',
                hex[usize::from(c >> 4)],
                hex[usize::from(c & 15)],
            ]);
            n += 3;
        }
    }
    n
}

fn hex_encode(value: &[u8], dst: &mut [u8], hex: &[u8; 16]) -> usize {
    let mut n = 0;
    for &c in value {
        dst[n] = hex[usize::from(c >> 4)];
        dst[n + 1] = hex[usize::from(c & 15)];
        n += 2;
    }
    n
}

impl Redactor {
    /// # Errors
    /// Compiles all variants in locked scratch memory. Rejects oversized input
    /// and fails closed if the matcher cannot be created.
    pub fn new(values: &BTreeMap<String, LockedBuffer>) -> Result<Self> {
        let size = values.values().map(|v| v.expose().len()).sum::<usize>();
        ensure!(
            size <= 256 * 1024 && values.len() <= 256,
            "too much redaction data"
        );
        let mut scratch = LockedBuffer::new(size * 20 + values.len() * 16)?;
        let mut tail = scratch.expose_mut();
        let mut patterns: Vec<&[u8]> = Vec::new();
        let mut labels = Vec::new();
        let mut first = Vec::new();
        let mut start_mask = [false; 256];
        for (name, secret) in values {
            let raw = secret.expose();
            if raw.len() < MIN_REDACT_LEN {
                continue;
            }
            let mut variants = vec![raw];
            for engine in [STANDARD, URL_SAFE] {
                let (buf, rest) = tail.split_at_mut(raw.len().div_ceil(3) * 4);
                tail = rest;
                let len = engine.encode_slice(raw, buf)?;
                let padded = &buf[..len];
                let n = padded
                    .iter()
                    .rposition(|&c| c != b'=')
                    .map_or(0, |pos| pos + 1);
                variants.extend([padded, &padded[..n]]);
            }
            for hex in [b"0123456789ABCDEF", b"0123456789abcdef"] {
                let (hex_buf, rest) = tail.split_at_mut(raw.len() * 2);
                tail = rest;
                let hex_len = hex_encode(raw, hex_buf, hex);
                variants.push(&hex_buf[..hex_len]);
                for form in [false, true] {
                    let (buf, rest) = tail.split_at_mut(raw.len() * 3);
                    tail = rest;
                    let n = percent_encode(raw, buf, hex, form);
                    variants.push(&buf[..n]);
                }
            }
            variants.sort_unstable();
            variants.dedup();
            for pattern in variants {
                if !start_mask[usize::from(pattern[0])] {
                    start_mask[usize::from(pattern[0])] = true;
                    first.push(pattern[0]);
                }
                patterns.push(pattern);
                labels.push(format!("<redacted:{name}>").into_bytes());
            }
        }
        let hold = patterns.iter().map(|p| p.len()).max().unwrap_or(1) - 1;
        // Literal prefilters can keep plaintext copies for the child's lifetime.
        let machine = match DFA::builder()
            .prefilter(false)
            .byte_classes(true)
            .build(&patterns)
        {
            Ok(dfa) => Matcher::Dfa(dfa),
            Err(_) => Matcher::Nfa(NFA::builder().prefilter(false).build(&patterns)?),
        };
        Ok(Self {
            machine,
            labels,
            first,
            start_mask,
            hold,
        })
    }

    fn skip(&self, data: &[u8]) -> usize {
        match self.first.as_slice() {
            [] => data.len(),
            [a] => memchr::memchr(*a, data).unwrap_or(data.len()),
            [a, b] => memchr::memchr2(*a, *b, data).unwrap_or(data.len()),
            [a, b, c] => memchr::memchr3(*a, *b, *c, data).unwrap_or(data.len()),
            _ => data
                .iter()
                .position(|&b| self.start_mask[usize::from(b)])
                .unwrap_or(data.len()),
        }
    }

    /// # Errors
    /// Retains at most the longest pattern minus one byte. State survives
    /// arbitrary read boundaries. A failed stream never falls back to raw output.
    pub fn copy(&self, input: impl Read, output: impl Write) -> Result<()> {
        match &self.machine {
            Matcher::Dfa(dfa) => self.copy_with(dfa, input, output),
            Matcher::Nfa(nfa) => self.copy_with(nfa, input, output),
        }
    }

    fn copy_with<A: Automaton>(
        &self,
        machine: &A,
        mut input: impl Read,
        mut output: impl Write,
    ) -> Result<()> {
        let mut window = LockedBuffer::new(self.hold + 2 * CHUNK)?;
        let buf = window.expose_mut();
        let (mut left, mut right, mut offset) = (0, 0, 0);
        let mut pending = Pending::default();
        let mut state = machine.start_state(Anchored::No)?;
        loop {
            if right + CHUNK > buf.len() {
                buf.copy_within(left..right, 0);
                right -= left;
                left = 0;
            }
            let n = match input.read(&mut buf[right..right + CHUNK]) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                other => other?,
            };
            let mut i = right;
            right += n;
            while i < right {
                if machine.is_start(state) {
                    i += self.skip(&buf[i..right]);
                    if i == right {
                        break;
                    }
                }
                state = machine.next_state(Anchored::No, state, buf[i]);
                i += 1;
                if machine.is_match(state) {
                    let end = offset + i - left;
                    let mut longest = machine.match_pattern(state, 0);
                    for j in 1..machine.match_len(state) {
                        let pid = machine.match_pattern(state, j);
                        if machine.pattern_len(pid) > machine.pattern_len(longest) {
                            longest = pid;
                        }
                    }
                    pending.add(Span {
                        start: end - machine.pattern_len(longest),
                        end,
                        label: longest.as_usize(),
                    });
                }
            }
            let safe = if n == 0 || machine.is_start(state) {
                right
            } else {
                right.saturating_sub(self.hold).max(left)
            };
            pending.emit(&self.labels, offset, &buf[left..safe], &mut output)?;
            buf[left..safe].zeroize();
            offset += safe - left;
            left = safe;
            output.flush()?;
            if n == 0 {
                return Ok(());
            }
        }
    }
}
