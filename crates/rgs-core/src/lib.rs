//! Local, deterministic IoC matching and SIEM filter generation.
mod config;
mod generator;
mod parser;
mod pcre;
pub mod templates;

pub use config::{Config, MAX_CONFIG, MAX_RULES, Rule};
pub use generator::{MAX_OUTPUT, Target};
pub use parser::{
    Analysis, CompiledRule, MAX_INPUT, MAX_LINE, Omitted, Reason, Selection, analyze,
};
