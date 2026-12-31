use clap::ValueEnum;
use pktbite::{
    filter::DisplayFilter,
    model::{FlowKey, Packet},
};
use serde::{Deserialize, Serialize};
use std::{env, fs, io, net::IpAddr, path::PathBuf, sync::Arc};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
pub enum View {
    #[default]
    Dashboard,
    Map,
    Globe,
    Wiremap,
    Flows,
    Heatmap,
    Packets,
}

pub const VIEWS: [(View, &str, &str); 7] = [
    (View::Dashboard, "Overview", "01"),
    (View::Map, "World map", "02"),
    (View::Globe, "Globe", "03"),
    (View::Wiremap, "Wiremap", "04"),
    (View::Flows, "Flow graph", "05"),
    (View::Heatmap, "Heatmap", "06"),
    (View::Packets, "Packets", "07"),
];

#[derive(Clone, Debug)]
pub enum Scope {
    Band(crate::analytics::Band),
    FlowLabel(&'static str),
    Heat(Arc<crate::analytics::HeatFilter>),
    Host(IpAddr),
    Protocol(&'static str),
    Time(u64, u64),
    Session(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Constraint {
    Host(IpAddr),
    Protocol(&'static str),
    Time(u64, u64),
    Session(FlowKey, u64),
    Frame(u64),
    Band(crate::analytics::Band),
    FlowLabel(&'static str),
    Heat(Arc<crate::analytics::HeatFilter>),
}

#[derive(Clone, Debug, Default)]
pub struct Query {
    display: DisplayFilter,
    scopes: Vec<Constraint>,
}

impl Query {
    pub fn parse(s: &str) -> Result<Self, String> {
        Self::default().with_display(s)
    }

    pub fn with_display(&self, s: &str) -> Result<Self, String> {
        Ok(Self {
            display: DisplayFilter::parse(s)?,
            scopes: self.scopes.clone(),
        })
    }

    pub fn text(&self) -> &str {
        self.display.raw()
    }
    pub fn is_empty(&self) -> bool {
        self.display.is_empty() && self.scopes.is_empty()
    }
    pub fn scoped(&self) -> bool {
        !self.scopes.is_empty()
    }
    pub fn clear_scopes(&mut self) {
        self.scopes.clear();
    }
    pub fn same(&self, other: &Self) -> bool {
        self.text() == other.text() && self.scopes == other.scopes
    }

    pub fn narrow(&mut self, scope: Scope, representative: Option<&Packet>) -> bool {
        let constraint = match scope {
            Scope::Band(band) => Constraint::Band(band),
            Scope::FlowLabel(label) => Constraint::FlowLabel(label),
            Scope::Heat(filter) => Constraint::Heat(filter),
            Scope::Host(ip) => Constraint::Host(ip),
            Scope::Protocol(p) => Constraint::Protocol(p),
            Scope::Time(a, b) => Constraint::Time(a.min(b), a.max(b)),
            Scope::Session(id) => {
                let Some(p) = representative.filter(|p| p.frame.id == id) else {
                    return false;
                };
                match p.flow_key() {
                    Some(flow) => Constraint::Session(flow, p.analysis.session),
                    None => Constraint::Frame(id),
                }
            }
        };
        if self.scopes.contains(&constraint) {
            return false;
        }
        self.scopes.push(constraint);
        true
    }

    pub fn summary(&self) -> String {
        self.scopes
            .iter()
            .map(|s| match s {
                Constraint::Session(key, id) => format!("{key} · session {id}"),
                Constraint::Protocol(label) | Constraint::FlowLabel(label) => label.to_string(),
                Constraint::Heat(filter) => filter.summary(),
                Constraint::Host(ip) => format!("host {ip}"),
                Constraint::Time(a, b) => format!("{} – {} UTC", clock(*a), clock(*b)),
                Constraint::Frame(id) => format!("frame {id}"),
                Constraint::Band(band) => band.label.clone(),
            })
            .collect::<Vec<_>>()
            .join("  /  ")
    }

    pub fn matches(&self, p: &Packet) -> bool {
        self.scopes.iter().all(|s| match s {
            Constraint::Session(key, id) => p.analysis.session == *id && p.in_flow(key),
            Constraint::Host(ip) => p.parsed.src == Some(*ip) || p.parsed.dst == Some(*ip),
            Constraint::Protocol(label) => p.parsed.protocol.name() == *label,
            Constraint::Band(band) => band.matches(p),
            Constraint::FlowLabel(label) => p.parsed.label() == *label,
            Constraint::Heat(filter) => filter.matches(p),
            Constraint::Time(a, b) => p
                .frame
                .timestamp()
                .is_some_and(|ts| (*a..=*b).contains(&ts)),
            Constraint::Frame(id) => p.frame.id == *id,
        }) && self.display.matches(p)
    }
}

pub fn clock(ns: u64) -> String {
    let s = ns / 1_000_000_000;
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        s / 3600 % 24,
        s / 60 % 60,
        s % 60,
        ns / 1_000_000 % 1000
    )
}

#[derive(Serialize, Deserialize)]
#[serde(default)]
pub struct Layout {
    pub font_size: u8,
    pub sidebar: bool,
    pub detail: bool,
    pub list: bool,
    pub width: f32,
    pub height: f32,
    pub motion: bool,
    pub view: View,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            font_size: Self::DEFAULT_REM,
            sidebar: true,
            detail: true,
            list: true,
            width: 285.,
            height: 186.,
            motion: true,
            view: View::Dashboard,
        }
    }
}

impl Layout {
    pub const DEFAULT_REM: u8 = 16;

    pub fn set_font_size(&mut self, size: u8) {
        self.font_size = size.clamp(12, 24);
    }

    fn file() -> io::Result<PathBuf> {
        let root = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| io::Error::other("No configuration directory"))?;
        Ok(root.join("pktbite-gui/layout.json"))
    }
    pub fn load() -> io::Result<Self> {
        match fs::read(Self::file()?) {
            Ok(buf) => {
                let mut layout: Self = serde_json::from_slice(&buf)?;
                layout.set_font_size(layout.font_size);
                Ok(layout)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err),
        }
    }
    pub fn save(&self) -> io::Result<()> {
        let path = Self::file()?;
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer_pretty(&mut file, self)?;
        file.persist(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_rejects_lookalikes_and_accepts_reply() {
        let mut p = Packet::default();
        p.frame.id = 4;
        p.frame.iface = "eth0".into();
        p.parsed.src = Some("10.0.0.1".parse().unwrap());
        p.parsed.dst = Some("10.0.0.2".parse().unwrap());
        p.analysis.session = 3;
        let mut q = Query::default();
        assert!(q.narrow(Scope::Session(4), Some(&p)));
        p.frame.id = 6;
        std::mem::swap(&mut p.parsed.src, &mut p.parsed.dst);
        assert!(q.matches(&p));
        p.analysis.session = 5;
        assert!(!q.matches(&p));
        p.analysis.session = 3;
        p.frame.iface = "eth1".into();
        assert!(!q.matches(&p));
    }
    #[test]
    fn transport_scope_keeps_decoded_applications() {
        let mut q = Query::default();
        q.narrow(Scope::Protocol("UDP"), None);
        let mut packet = Packet::default();
        packet.parsed.protocol = pktbite::model::Protocol::Udp;
        packet.parsed.application = Some("DNS");
        assert!(q.matches(&packet));
        packet.parsed.protocol = pktbite::model::Protocol::Tcp;
        assert!(!q.matches(&packet));
    }
    #[test]
    fn changing_display_filter_retains_click_scope_until_explicitly_removed() {
        let mut q = Query::parse("udp").unwrap();
        q.narrow(Scope::Time(10, 20), None);
        assert!(q.same(&q.with_display("udp").unwrap()));
        let mut q = q.with_display("frame.len == 0").unwrap();
        let mut packet = Packet::default();
        assert!(!q.matches(&packet));
        packet.frame.ts_ns = 10;
        assert!(q.matches(&packet));
        packet.frame.ts_ns = 21;
        assert!(!q.matches(&packet));
        q.clear_scopes();
        assert!(q.matches(&packet));
        packet.frame.original_len = 1;
        assert!(!q.matches(&packet));
    }
    #[test]
    fn time_brush_preserves_epoch_and_excludes_missing() {
        let mut q = Query::parse("frame.len == 0").unwrap();
        q.narrow(Scope::Time(7, 0), None);
        let mut p = Packet::default();
        assert!(q.matches(&p));
        p.frame.timestamp_missing = true;
        assert!(!q.matches(&p));
        p.frame.timestamp_missing = false;
        p.frame.ts_ns = 7;
        assert!(q.matches(&p));
        p.frame.original_len = 1;
        assert!(!q.matches(&p));
    }
}
