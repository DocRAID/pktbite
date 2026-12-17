use crate::{
    filter::DisplayFilter,
    model::{Packet, Protocol},
};
use ratatui::style::Color;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    str::FromStr,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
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
    colors: Vec<String>,
    history: Vec<String>,
    preview: bool,
    display_filter: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            columns: Column::DEFAULT.to_vec(),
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
        DisplayFilter::parse(&settings.display_filter).map_err(invalid)?;
        if settings.history.len() > MAX_HISTORY {
            return Err(invalid("too many history entries"));
        }
        let rules = std::mem::take(&mut settings.colors);
        let mut profile = Self {
            settings,
            rules: Vec::new(),
        };
        for rule in rules {
            profile.add_rule(&rule).map_err(invalid)?;
        }
        Ok(profile)
    }

    /// Save-as only. A typo must not replace either a recording or another profile.
    pub fn save(&mut self, path: &Path, active: &DisplayFilter) -> io::Result<()> {
        self.settings.display_filter = active.raw().to_owned();
        let contents = serde_json::to_vec_pretty(&self.settings).map_err(invalid)?;
        if contents.len() as u64 > MAX_PROFILE {
            return Err(invalid("profile exceeds 1 MiB"));
        }
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut output = tempfile::NamedTempFile::new_in(dir)?;
        output.write_all(&contents)?;
        output.as_file().sync_all()?;
        output.persist_noclobber(path).map_err(|e| e.error)?;
        Ok(())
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
    pub fn preview(&self) -> bool {
        self.settings.preview
    }
    pub fn toggle_preview(&mut self) {
        self.settings.preview = !self.settings.preview;
    }
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn remember(&mut self, filter: &DisplayFilter) {
        let value = filter.raw();
        if value.is_empty() {
            return;
        }
        self.settings.history.retain(|s| s != value);
        self.settings.history.insert(0, value.to_owned());
        self.settings.history.truncate(MAX_HISTORY);
    }

    pub fn set_columns(&mut self, input: &str) -> Result<(), String> {
        let mut columns = Vec::new();
        for word in input.split(',') {
            let name = word.trim();
            let col = Column::deserialize(serde::de::value::StrDeserializer::<
                serde::de::value::Error,
            >::new(name))
            .map_err(|_| format!("Unknown column: {name}"))?;
            columns.push(col);
        }
        validate_columns(&columns)?;
        self.settings.columns = columns;
        Ok(())
    }

    pub fn add_rule(&mut self, rule: &str) -> Result<(), String> {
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
    fn saved_profile_retains_order_history_and_first_matching_rule() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ops.json");
        let mut profile = Profile::default();
        profile.set_columns("no, proto, rtt, dns_time").unwrap();
        assert!(profile.set_columns("no,no").is_err());
        assert!(profile.set_columns("oops").is_err());
        profile.add_rule("red:tcp dport 443").unwrap();
        profile.add_rule("blue:tcp").unwrap();
        assert!(profile.add_rule("green:port 90000").is_err());
        let filter = DisplayFilter::parse("tcp").unwrap();
        profile.remember(&filter);
        profile.remember(&filter);
        profile.save(&path, &filter).unwrap();
        profile.add_rule("-").unwrap();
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
