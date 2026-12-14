use std::fmt::Write as _;

use chrono::Local;

#[derive(Default)]
pub struct Log {
    text: String,
}

impl Log {
    pub fn push(&mut self, message: impl std::fmt::Display) {
        const MAX: usize = 256 * 1024;
        let message = message.to_string();
        let mut lines = message.lines();
        if let Some(first) = lines.next() {
            let _ = writeln!(self.text, "{}  {first}", Local::now().format("%H:%M:%S"));
            for line in lines {
                let _ = writeln!(self.text, "          {line}");
            }
        }
        if self.text.len() > MAX {
            let start = self.text.ceil_char_boundary(self.text.len() - MAX * 3 / 4);
            let cut = self.text[start..]
                .find('\n')
                .map_or(start, |i| start + i + 1);
            self.text.drain(..cut);
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn clear(&mut self) {
        self.text.clear();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retention_is_bounded_and_utf8_safe() {
        let mut log = Log::default();
        for _ in 0..500 {
            log.push("Я".repeat(500));
        }
        log.push("newest");
        assert!(log.text().len() <= 256 * 1024);
        assert!(log.text().ends_with("newest\n"));
    }
}
