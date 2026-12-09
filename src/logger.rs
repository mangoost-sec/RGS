use std::fmt::Write as _;

use chrono::Local;

#[derive(Default)]
pub struct Log {
    text: String,
}

impl Log {
    pub fn push(&mut self, message: impl std::fmt::Display) {
        let message = message.to_string();
        let mut lines = message.lines();
        if let Some(first) = lines.next() {
            let _ = writeln!(self.text, "{}  {first}", Local::now().format("%H:%M:%S"));
            for line in lines {
                let _ = writeln!(self.text, "          {line}");
            }
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn clear(&mut self) {
        self.text.clear();
    }
}
