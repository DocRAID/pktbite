use super::{Action, Position, StreamView};

// KMP walks borrowed chunks in either direction without joining a run or
// storing every hit. Only rebuild the prefix table when direction changes.
pub(super) struct Pattern {
    bytes: Vec<u8>,
    prefix: Vec<usize>,
    reverse: bool,
}

impl Pattern {
    fn parse(query: &str) -> Result<Self, String> {
        if query.len() > 64 * 1024 {
            return Err("Search query exceeds 64 KiB".into());
        }
        let bytes = if let Some(hex) = query.strip_prefix("hex:") {
            let mut bytes = Vec::with_capacity(hex.len() / 2);
            let mut high = None;
            for b in hex.bytes().filter(|b| !b.is_ascii_whitespace()) {
                let digit = (b as char).to_digit(16).ok_or("Invalid hex digit")? as u8;
                if let Some(value) = high.take() {
                    bytes.push(value | digit);
                } else {
                    high = Some(digit << 4);
                }
            }
            if high.is_some() {
                return Err("Hex search needs complete byte pairs (hex:de ad)".into());
            }
            bytes
        } else {
            query.as_bytes().to_vec()
        };
        if bytes.is_empty() {
            return Err("Enter text or a hex: query".into());
        }
        let mut pattern = Self {
            prefix: vec![0; bytes.len()],
            bytes,
            reverse: false,
        };
        pattern.prepare();
        Ok(pattern)
    }

    pub(super) fn len(&self) -> usize {
        self.bytes.len()
    }

    fn advance(&self, mut count: usize, b: u8) -> usize {
        while count > 0 && self.bytes[count] != b {
            count = self.prefix[count - 1];
        }
        count + usize::from(self.bytes[count] == b)
    }

    fn prepare(&mut self) {
        for i in 1..self.len() {
            self.prefix[i] = self.advance(self.prefix[i - 1], self.bytes[i]);
        }
    }

    fn locate(&self, bytes: impl Iterator<Item = u8>) -> Option<usize> {
        let mut count = 0;
        for (i, b) in bytes.enumerate() {
            count = self.advance(count, b);
            if count == self.len() {
                return Some(i + 1 - count);
            }
        }
        None
    }
}

impl StreamView {
    pub fn search(&mut self, query: &str) -> Result<(), String> {
        let pattern = Pattern::parse(query)?;
        let Some((position, _)) = self.find(&pattern, None) else {
            self.search = None;
            self.hit = None;
            return Err("No match in the selected direction(s)".into());
        };
        self.search = Some(pattern);
        self.highlight(position);
        Ok(())
    }

    pub(super) fn repeat(&mut self, reverse: bool) -> Action {
        let Some(mut pattern) = self.search.take() else {
            return Action::Find;
        };
        if pattern.reverse != reverse {
            pattern.reverse = reverse;
            pattern.bytes.reverse();
            pattern.prepare();
        }
        let found = self.find(&pattern, self.hit);
        self.search = Some(pattern);
        match found {
            Some((position, wrapped)) => {
                self.highlight(position);
                if wrapped {
                    Action::Message("Search wrapped".into())
                } else {
                    Action::None
                }
            }
            None => Action::Message("No match in the selected direction(s)".into()),
        }
    }

    fn find(&self, pattern: &Pattern, from: Option<Position>) -> Option<(Position, bool)> {
        let count = self.data.runs.len();
        if count == 0 {
            return None;
        }
        let mut index = from.map_or(if pattern.reverse { count - 1 } else { 0 }, |p| p.run);
        let mut wrapped = false;
        for step in 0..count + usize::from(from.is_some()) {
            let run = &self.data.runs[index];
            if self.includes(run) && run.len >= pattern.len() {
                let mut range = 0..run.len;
                // Advance one byte, not one match, so overlaps are searchable.
                // On wrap, the last interval includes the original hit.
                if let Some(prev) = from {
                    if step == 0 {
                        if pattern.reverse {
                            range.end = prev.byte + pattern.len() - 1;
                        } else {
                            range.start = prev.byte + 1;
                        }
                    } else if step == count {
                        if pattern.reverse {
                            range.start = prev.byte;
                        } else {
                            range.end = prev.byte + pattern.len();
                        }
                    }
                }
                if range.len() >= pattern.len() {
                    let bytes = self.data.bytes(run, range.clone());
                    let hit = if pattern.reverse {
                        pattern
                            .locate(bytes.rev())
                            .map(|i| range.end - i - pattern.len())
                    } else {
                        pattern.locate(bytes).map(|i| range.start + i)
                    };
                    if let Some(byte) = hit {
                        return Some((Position { run: index, byte }, wrapped));
                    }
                }
            }
            if pattern.reverse {
                if index == 0 {
                    wrapped = true;
                    index = count;
                }
                index -= 1;
            } else {
                index += 1;
                if index == count {
                    wrapped = true;
                    index = 0;
                }
            }
        }
        None
    }
}
