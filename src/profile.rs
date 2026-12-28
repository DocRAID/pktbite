use crate::{
    filter::DisplayFilter,
    model::{AnalysisLevel, Packet, Protocol},
    staged::StagedFile,
};
use ratatui::style::Color;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    path::Path,
    str::FromStr,
};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum TimeMode {
    #[default]
    Utc,
    Epoch,
    Relative,
}

impl TimeMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Utc => "UTC",
            Self::Epoch => "Epoch",
            Self::Relative => "Relative",
        }
    }

    pub fn format(self, timestamp: Option<u64>, origin: Option<u64>) -> String {
        let Some(ns) = timestamp else {
            return "unavailable".into();
        };
        const SECOND: u64 = 1_000_000_000;
        let seconds = ns / SECOND;
        match self {
            Self::Utc => format!(
                "{:02}:{:02}:{:02}.{:06}",
                seconds / 3600 % 24,
                seconds / 60 % 60,
                seconds % 60,
                ns / 1000 % 1_000_000
            ),
            Self::Epoch => format!("{}.{:09}", seconds, ns % SECOND),
            Self::Relative => {
                let Some(base) = origin else {
                    return "-".into();
                };
                let diff = ns.abs_diff(base);
                let sign = if ns < base { "-" } else { "" };
                format!("{sign}{}.{:09}", diff / SECOND, diff % SECOND)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    No,
    Time,
    Iface,
    Proto,
    Len,
    Src,
    Dst,
    Info,
    Caplen,
    Direction,
    Sport,
    Dport,
    Stream,
    Rtt,
    DnsTime,
    Vlan,
    Flags,
    Seq,
    Ack,
    Linktype,
    Expert,
}

impl Column {
    pub const DEFAULT: [Self; 8] = [
        Self::No,
        Self::Time,
        Self::Iface,
        Self::Proto,
        Self::Len,
        Self::Src,
        Self::Dst,
        Self::Info,
    ];

    pub fn name(self) -> &'static str {
        use Column::*;
        match self {
            No => "no",
            Time => "time",
            Iface => "iface",
            Proto => "proto",
            Len => "len",
            Src => "src",
            Dst => "dst",
            Info => "info",
            Caplen => "caplen",
            Direction => "direction",
            Sport => "sport",
            Dport => "dport",
            Stream => "stream",
            Rtt => "rtt",
            DnsTime => "dns_time",
            Vlan => "vlan",
            Flags => "flags",
            Seq => "seq",
            Ack => "ack",
            Linktype => "linktype",
            Expert => "expert",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Settings {
    columns: Vec<Column>,
    widths: BTreeMap<Column, u16>,
    time_mode: TimeMode,
    colors: Vec<String>,
    history: Vec<String>,
    preview: bool,
    display_filter: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            columns: Column::DEFAULT.to_vec(),
            widths: BTreeMap::new(),
            time_mode: TimeMode::Utc,
            colors: Vec::new(),
            history: Vec::new(),
            preview: true,
            display_filter: String::new(),
        }
    }
}

#[derive(Default)]
pub struct Profile {
    settings: Settings,
    rules: Vec<(Color, DisplayFilter)>,
}

pub const MAX_INPUT_BYTES: usize = 4096;

/// History and startup values enter the same single-line editor as pasted input.
pub fn validate_input(text: &str, used: usize) -> Result<(), String> {
    if text.len() > MAX_INPUT_BYTES.saturating_sub(used) {
        return Err(format!(
            "Input rejected: {MAX_INPUT_BYTES} byte limit. Edit or Esc to cancel"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(
            "Input rejected: no line breaks or control characters. Edit or Esc to cancel".into(),
        );
    }
    Ok(())
}

const MAX_HISTORY: usize = 64;
const MAX_PROFILE: u64 = 1024 * 1024;

fn invalid(msg: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn validate_columns(cols: &[Column]) -> Result<(), String> {
    if cols.is_empty() {
        return Err("Select at least one column".into());
    }
    for (i, c) in cols.iter().enumerate() {
        if cols[..i].contains(c) {
            return Err(format!("Duplicate column: {}", c.name()));
        }
    }
    Ok(())
}

impl Profile {
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut data = String::new();
        File::open(path)?
            .take(MAX_PROFILE + 1)
            .read_to_string(&mut data)?;
        if data.len() as u64 > MAX_PROFILE {
            return Err(invalid("profile exceeds 1 MiB"));
        }
        let mut settings: Settings = serde_json::from_str(&data).map_err(invalid)?;
        validate_columns(&settings.columns).map_err(invalid)?;
        if settings
            .widths
            .iter()
            .any(|(col, width)| !settings.columns.contains(col) || !(3..=256).contains(width))
        {
            return Err(invalid("invalid profile column width or unknown column"));
        }
        if settings.history.len() > MAX_HISTORY {
            return Err(invalid("too many history entries"));
        }
        for input in std::iter::once(&settings.display_filter).chain(&settings.history) {
            validate_input(input, 0).map_err(invalid)?;
            DisplayFilter::parse(input).map_err(invalid)?;
        }
        let rules = std::mem::take(&mut settings.colors);
        let mut profile = Self {
            settings,
            rules: Vec::new(),
        };
        for rule in rules {
            if rule.trim() == "-" {
                return Err(invalid("a saved color rule must have a color and a filter"));
            }
            profile
                .add_rule(&rule, AnalysisLevel::Deep)
                .map_err(invalid)?;
        }
        Ok(profile)
    }

    /// Save-as only. A typo must not replace either a recording or another profile.
    pub fn save(&mut self, path: &Path, active: &DisplayFilter) -> io::Result<()> {
        validate_input(active.raw(), 0).map_err(invalid)?;
        let previous =
            std::mem::replace(&mut self.settings.display_filter, active.raw().to_owned());
        let result = self.write_settings(path);
        if result.is_err() {
            self.settings.display_filter = previous;
        }
        result
    }

    fn write_settings(&self, path: &Path) -> io::Result<()> {
        let contents = serde_json::to_vec_pretty(&self.settings).map_err(invalid)?;
        if contents.len() as u64 > MAX_PROFILE {
            return Err(invalid("profile exceeds 1 MiB"));
        }
        let staged = StagedFile::new(path)?;
        let mut output = staged.create()?;
        output.write_all(&contents)?;
        output.sync_all()?;
        drop(output);
        staged.publish()
    }

    pub fn initial_filter(&self) -> &str {
        &self.settings.display_filter
    }
    pub fn history(&self) -> &[String] {
        &self.settings.history
    }
    pub fn columns(&self) -> &[Column] {
        &self.settings.columns
    }
    pub fn width(&self, col: Column) -> Option<u16> {
        self.settings.widths.get(&col).copied()
    }
    pub fn column_spec(&self) -> String {
        self.columns()
            .iter()
            .map(|&c| match self.width(c) {
                Some(width) => format!("{}:{width}", c.name()),
                None => c.name().to_owned(),
            })
            .collect::<Vec<_>>()
            .join(",")
    }
    pub fn time_mode(&self) -> TimeMode {
        self.settings.time_mode
    }
    pub fn set_time_mode(&mut self, mode: TimeMode) {
        self.settings.time_mode = mode;
    }
    pub fn cycle_time(&mut self) {
        self.settings.time_mode = match self.time_mode() {
            TimeMode::Utc => TimeMode::Epoch,
            TimeMode::Epoch => TimeMode::Relative,
            TimeMode::Relative => TimeMode::Utc,
        };
    }
    pub fn preview(&self) -> bool {
        self.settings.preview
    }
    pub fn toggle_preview(&mut self) {
        self.settings.preview = !self.settings.preview;
    }
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn remember(&mut self, filter: &DisplayFilter) -> Result<(), String> {
        let value = filter.raw();
        validate_input(value, 0)?;
        if value.is_empty() {
            return Ok(());
        }
        if let Some(index) = self.settings.history.iter().position(|s| s == value) {
            self.settings.history[..=index].rotate_right(1);
        } else {
            self.settings.history.insert(0, value.to_owned());
            self.settings.history.truncate(MAX_HISTORY);
        }
        Ok(())
    }

    pub fn set_columns(&mut self, input: &str) -> Result<(), String> {
        validate_input(input, 0)?;
        let mut columns = Vec::new();
        let mut widths = BTreeMap::new();
        for word in input.split(',') {
            let (name, width) = match word.trim().split_once(':') {
                Some((name, value)) => {
                    let width = value
                        .trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|n| (3..=256).contains(n))
                        .ok_or("Column widths must be between 3 and 256")?;
                    (name.trim(), Some(width))
                }
                None => (word.trim(), None),
            };
            let col = Column::deserialize(serde::de::value::StrDeserializer::<
                serde::de::value::Error,
            >::new(name))
            .map_err(|_| format!("Unknown column: {name}"))?;
            if let Some(width) = width {
                widths.insert(col, width);
            }
            columns.push(col);
        }
        validate_columns(&columns)?;
        self.settings.columns = columns;
        self.settings.widths = widths;
        Ok(())
    }

    pub fn validate_level(&self, level: AnalysisLevel) -> Result<(), String> {
        for (_, filter) in &self.rules {
            filter.validate_level(level)?;
        }
        Ok(())
    }

    pub fn add_rule(&mut self, rule: &str, level: AnalysisLevel) -> Result<(), String> {
        validate_input(rule, 0)?;
        if rule.trim() == "-" {
            self.settings.colors.clear();
            self.rules.clear();
            return Ok(());
        }
        let (color, text) = rule
            .split_once(':')
            .ok_or("Use color:filter, e.g. lightred:retrans")?;
        let color = Color::from_str(color.trim()).map_err(|_| format!("Unknown color: {color}"))?;
        let filter = DisplayFilter::parse(text)?;
        filter.validate_level(level)?;
        if filter.is_empty() {
            return Err("Color rule needs a filter".into());
        }
        self.settings.colors.push(rule.to_owned());
        self.rules.push((color, filter));
        Ok(())
    }

    pub fn color(&self, p: &Packet) -> Color {
        for (color, filter) in &self.rules {
            if filter.matches(p) {
                return *color;
            }
        }
        match p.parsed.protocol {
            Protocol::Tcp => Color::Cyan,
            Protocol::Udp => Color::Magenta,
            Protocol::Icmp | Protocol::Icmpv6 => Color::Yellow,
            Protocol::Arp => Color::Green,
            _ => Color::Gray,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn widths_and_capture_relative_time_survive_profiles_and_clock_reversal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("time.json");
        let mut profile = Profile::default();
        profile.set_columns("time:21,src:48,dst:48,info").unwrap();
        profile.set_time_mode(TimeMode::Relative);
        for bad in ["time:1", "time:257", "time:x", "time:12,time"] {
            assert!(profile.set_columns(bad).is_err());
        }
        profile.save(&path, &DisplayFilter::default()).unwrap();
        let profile = Profile::load(&path).unwrap();
        assert_eq!(profile.column_spec(), "time:21,src:48,dst:48,info");
        assert_eq!(profile.time_mode().format(Some(0), Some(1)), "-0.000000001");
        assert_eq!(TimeMode::Utc.format(Some(0), None), "00:00:00.000000");
        assert_eq!(TimeMode::Epoch.format(None, Some(0)), "unavailable");
    }

    #[test]
    fn invalid_or_uneditable_saved_filters_never_reach_the_history_editor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external.json");
        for value in [
            "tcp and",
            "udp\n",
            "tcp\u{1b}[0m",
            "udp\u{2028}tcp",
            &"x".repeat(MAX_INPUT_BYTES + 1),
        ] {
            for profile in [
                serde_json::json!({"history":[value]}),
                serde_json::json!({"display_filter": value}),
            ] {
                std::fs::write(&path, profile.to_string()).unwrap();
                assert!(Profile::load(&path).is_err());
            }
        }
    }

    #[test]
    fn programmatic_history_and_color_rules_must_fit_the_same_editor_as_loaded_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let mut profile = Profile::default();
        let valid = DisplayFilter::parse("tcp").unwrap();
        profile.remember(&valid).unwrap();
        for text in ["tcp\nand udp", &"x".repeat(MAX_INPUT_BYTES + 1)] {
            let filter = DisplayFilter::parse(text).unwrap();
            assert!(profile.remember(&filter).is_err());
            assert!(profile
                .add_rule(&format!("red:{text}"), AnalysisLevel::Deep)
                .is_err());
            assert!(profile.save(&path, &filter).is_err());
            assert!(!path.exists());
        }
        assert!(profile.set_columns("time,\ninfo").is_err());
        profile.save(&path, &valid).unwrap();
        assert!(profile.save(&path, &DisplayFilter::default()).is_err());
        assert_eq!(profile.initial_filter(), "tcp");
        let loaded = Profile::load(&path).unwrap();
        assert_eq!(loaded.history(), &["tcp"]);
        assert_eq!(loaded.rule_count(), 0);
    }

    #[test]
    fn saved_profile_retains_order_history_and_first_matching_rule() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ops.json");
        let mut profile = Profile::default();
        profile.set_columns("no, proto, rtt, dns_time").unwrap();
        assert!(profile.set_columns("no,no").is_err());
        assert!(profile.set_columns("oops").is_err());
        profile
            .add_rule("red:tcp dport 443", AnalysisLevel::Standard)
            .unwrap();
        profile
            .add_rule("blue:tcp", AnalysisLevel::Standard)
            .unwrap();
        assert!(profile
            .add_rule("green:port 90000", AnalysisLevel::Standard)
            .is_err());
        let filter = DisplayFilter::parse("tcp").unwrap();
        profile.remember(&filter).unwrap();
        profile.remember(&filter).unwrap();
        profile.save(&path, &filter).unwrap();
        profile.add_rule("-", AnalysisLevel::Standard).unwrap();
        assert!(profile.save(&path, &filter).is_err());
        let p = Profile::load(&path).unwrap();
        assert_eq!(
            p.columns(),
            &[Column::No, Column::Proto, Column::Rtt, Column::DnsTime]
        );
        assert_eq!(p.history(), &["tcp"]);
        assert_eq!(p.initial_filter(), "tcp");
        let mut packet = Packet::default();
        packet.parsed.protocol = Protocol::Tcp;
        packet.parsed.dst_port = Some(443);
        assert_eq!(p.color(&packet), Color::Red);
        packet.parsed.dst_port = Some(80);
        assert_eq!(p.color(&packet), Color::Blue);
    }
}
