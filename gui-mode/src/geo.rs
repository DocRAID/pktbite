mod ground;
mod summary;

use crate::{
    AppView, Scope, View, button,
    state::GlobeStyle,
    theme::{ACCENT, AMBER, BG, BORDER, CONTROL, DIM, GREEN, PANEL, RAIL, TEXT},
    ui_px,
};
use gpui::{prelude::FluentBuilder, *};
pub(crate) use ground::globe_preview;
use ground::{Ground, Projection, Terrain};
use maxminddb::{Reader, geoip2};
use pktbite::model::{Packet, VlanStack};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
    f32::consts::{PI, TAU},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    rc::Rc,
    sync::{Arc, LazyLock},
    time::Instant,
};

const CYAN: u32 = 0x81dfff;
const ORANGE: u32 = 0xffad52;
// shortcut: cap crowded scenes by traffic rank; use a viewport budget when low-volume nodes must remain visible at scale.
const MAX_NODES: usize = 180;
const MAX_EDGES: usize = 280;

#[derive(Clone, Copy, Debug, PartialEq)]
struct V3(f32, f32, f32);

impl V3 {
    const ZERO: Self = Self(0., 0., 0.);

    fn add(self, b: Self) -> Self {
        Self(self.0 + b.0, self.1 + b.1, self.2 + b.2)
    }

    fn scale(self, t: f32) -> Self {
        Self(self.0 * t, self.1 * t, self.2 * t)
    }

    fn lerp(self, b: Self, t: f32) -> Self {
        self.scale(1. - t).add(b.scale(t))
    }

    fn dot(self, b: Self) -> f32 {
        self.0 * b.0 + self.1 * b.1 + self.2 * b.2
    }

    fn unit(self) -> Self {
        self.scale(1. / self.dot(self).sqrt().max(f32::EPSILON))
    }

    fn distance(self, b: Self) -> f32 {
        (self.0 - b.0).hypot(self.1 - b.1)
    }

    fn point(self) -> Point<Pixels> {
        point(px(self.0), px(self.1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Coord {
    lon: f32,
    lat: f32,
}

impl Coord {
    fn sphere(self) -> V3 {
        let (sin_lon, cos_lon) = self.lon.to_radians().sin_cos();
        let (sin_lat, cos_lat) = self.lat.to_radians().sin_cos();
        V3(sin_lon * cos_lat, sin_lat, cos_lon * cos_lat)
    }

    fn from_sphere(p: V3) -> Self {
        Self {
            lon: p.0.atan2(p.2).to_degrees(),
            lat: p.1.atan2(p.0.hypot(p.2)).to_degrees(),
        }
    }

    fn lerp(self, b: Self, t: f32) -> Self {
        Self {
            lon: self.lon + (b.lon - self.lon) * t,
            lat: self.lat + (b.lat - self.lat) * t,
        }
    }
}

struct Ring {
    flat: Vec<Coord>,
    sphere: Vec<V3>,
}

struct World {
    rings: Vec<Ring>,
    centers: HashMap<&'static str, Coord>,
}

fn world() -> &'static World {
    static WORLD: LazyLock<World> = LazyLock::new(|| {
        let mut world = World {
            rings: Vec::new(),
            centers: HashMap::new(),
        };
        for line in include_str!("../assets/natural-earth-world.txt").lines() {
            let coord = |word: &str| {
                let (lon, lat) = word.split_once(',').unwrap();
                Coord {
                    lon: lon.parse().unwrap(),
                    lat: lat.parse().unwrap(),
                }
            };
            if let Some(center) = line.strip_prefix('@') {
                let (iso, position) = center.split_once(' ').unwrap();
                world.centers.insert(iso, coord(position));
            } else {
                let flat: Vec<_> = line.split_ascii_whitespace().map(coord).collect();
                let mut sphere = Vec::new();
                for (&a, &b) in flat.iter().zip(flat.iter().cycle().skip(1)) {
                    let steps = ((a.lon - b.lon).abs().max((a.lat - b.lat).abs()) / 4.)
                        .ceil()
                        .max(1.) as usize;
                    sphere.extend((0..steps).map(|i| a.lerp(b, i as f32 / steps as f32).sphere()));
                }
                world.rings.push(Ring { flat, sphere });
            }
        }
        world
    });
    &WORLD
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Domain {
    iface: Arc<str>,
    link: u32,
    index: Option<u32>,
    vlan: VlanStack,
}

impl Domain {
    fn label(&self) -> String {
        let iface = if self.iface.is_empty() {
            "capture"
        } else {
            &self.iface
        };
        let suffix = self.index.map_or_else(String::new, |i| format!(" #{i}"));
        let vlan = if self.vlan.ids().is_empty() {
            "Untagged".into()
        } else {
            format!("VLAN {}", self.vlan)
        };
        format!("{iface}{suffix}  /  {vlan}  ·  LINKTYPE {}", self.link)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct HostKey {
    domain: Domain,
    ip: IpAddr,
}

fn hosts(packet: &Packet) -> Option<(HostKey, HostKey)> {
    let (src, dst) = (packet.parsed.src?, packet.parsed.dst?);
    let domain = Domain {
        iface: packet.frame.iface.clone(),
        link: packet.frame.linktype,
        index: packet.parsed.if_index,
        vlan: packet.parsed.vlans.clone(),
    };
    Some((
        HostKey {
            domain: domain.clone(),
            ip: src,
        },
        HostKey { domain, ip: dst },
    ))
}

fn subnet(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(u32::from(ip) & !255)),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (u128::MAX << 64))),
    }
}

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && c == 0)
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_local(mapped.into());
            }
            let parts = ip.segments();
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || (parts[0] == 0x2001 && parts[1] == 0x0db8)
        }
    }
}

#[derive(Default)]
struct Location {
    coord: Option<Coord>,
    region: Option<Arc<str>>,
    city: Option<Arc<str>>,
    asn: Option<u32>,
}

fn lookup_location(ip: IpAddr, db: &Reader<impl AsRef<[u8]>>) -> Option<Location> {
    let record = db.lookup(ip).ok()?.decode::<geoip2::City>().ok()??;
    let coord = record
        .location
        .longitude
        .zip(record.location.latitude)
        .filter(|&(lon, lat)| lon.abs() <= 180. && lat.abs() <= 90.)
        .map(|(lon, lat)| Coord {
            lon: lon as f32,
            lat: lat as f32,
        })
        .or_else(|| world().centers.get(record.country.iso_code?).copied())?;
    Some(Location {
        coord: Some(coord),
        region: record
            .country
            .names
            .english
            .or(record.country.iso_code)
            .map(Arc::from),
        city: record.city.names.english.map(Arc::from),
        asn: None,
    })
}

fn locate(ip: IpAddr, city: Option<&Reader<Vec<u8>>>, asn: Option<&Reader<Vec<u8>>>) -> Location {
    static COUNTRIES: LazyLock<Reader<&[u8]>> = LazyLock::new(|| {
        Reader::from_source(include_bytes!("../assets/dbip-country-lite.mmdb").as_slice())
            .expect("invalid bundled DB-IP Country Lite database")
    });
    let ip = ip.to_canonical();
    if is_local(ip) {
        return Location::default();
    }
    let mut result = city
        .and_then(|db| lookup_location(ip, db))
        .or_else(|| lookup_location(ip, &COUNTRIES))
        .unwrap_or_default();
    result.asn = asn
        .and_then(|db| db.lookup(ip).ok())
        .and_then(|r| r.decode::<geoip2::Asn>().ok().flatten())
        .and_then(|r| r.autonomous_system_number);
    result
}

#[derive(Default, Clone, Copy)]
struct Traffic {
    packets: u64,
    bytes: u64,
    frame: u64,
}

impl Traffic {
    fn push(&mut self, packet: &Packet) {
        self.packets += 1;
        self.bytes += u64::from(packet.frame.original_len);
        self.frame = self.frame.max(packet.frame.id);
    }

    fn include(&mut self, other: Self) {
        self.packets += other.packets;
        self.bytes += other.bytes;
        self.frame = self.frame.max(other.frame);
    }

    fn label(self) -> String {
        format!("{} packets  ·  {} B", self.packets, self.bytes)
    }
}

#[derive(Default)]
struct Graph {
    hosts: BTreeMap<HostKey, Traffic>,
    edges: BTreeMap<(HostKey, HostKey), Traffic>,
    has_location: bool,
    skipped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Region {
    Local,
    Unknown,
    Country(Arc<str>),
    City(Arc<str>, i16, i16),
    Cell(i16, i16),
    Asn(u32),
}

impl Region {
    fn of(host: &HostKey, location: &Location, by_asn: bool, by_city: bool) -> Self {
        if is_local(host.ip) {
            return Self::Local;
        }
        if let Some(asn) = location.asn.filter(|_| by_asn) {
            return Self::Asn(asn);
        }
        if let Some(Coord { lon, lat }) = location.coord {
            if by_city && let Some(city) = &location.city {
                return Self::City(
                    city.clone(),
                    (lon * 100.).round() as i16,
                    (lat * 100.).round() as i16,
                );
            }
            return location.region.clone().map_or_else(
                || Self::Cell((lon / 10.).floor() as i16, (lat / 10.).floor() as i16),
                Self::Country,
            );
        }
        Self::Unknown
    }

    fn label(&self) -> SharedString {
        match self {
            Self::Local => "Private / reserved".into(),
            Self::Unknown => "Unknown location".into(),
            Self::Country(name) | Self::City(name, ..) => SharedString::from(name.as_ref()),
            Self::Cell(x, y) => format!("{}°, {}°", y * 10 + 5, x * 10 + 5).into(),
            Self::Asn(n) => format!("AS{n}").into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Group {
    Geographic(Region),
    Wire(Domain, IpAddr),
}

impl Group {
    fn label(&self) -> SharedString {
        match self {
            Self::Geographic(region) => region.label(),
            Self::Wire(_, ip) => format!("{ip}/{}", if ip.is_ipv4() { 24 } else { 64 }).into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NodeKey {
    Group(Group),
    Host(HostKey),
}

#[derive(Clone, Copy)]
enum Place {
    Located(Coord, V3),
    Shelf(V3),
}

struct PlaceNode {
    label: SharedString,
    location: Option<Place>,
    wire: V3,
}

struct Node {
    host: HostKey,
    geo: usize,
    wire: usize,
    count: usize,
    traffic: Traffic,
    pinned: bool,
}

#[derive(Clone, Copy, Default)]
struct Flights {
    starts: [Option<Instant>; 2],
}

impl Flights {
    const TRAVEL: f32 = 1.6;
    const FADE: f32 = 0.4;

    fn launch(&mut self, now: Instant) {
        // Coalesce bursts without replacing a marker still travelling or fading.
        let spacing = (Self::TRAVEL + Self::FADE) / self.starts.len() as f32;
        if self.starts[0].is_none_or(|last| now.duration_since(last).as_secs_f32() >= spacing) {
            self.starts = [Some(now), self.starts[0]];
        }
    }

    fn sample(&self, now: Instant) -> impl Iterator<Item = (f32, f32)> {
        self.starts.iter().flatten().filter_map(move |&start| {
            let age = now.duration_since(start).as_secs_f32();
            let progress = (age / Self::TRAVEL).min(1.);
            let opacity = ((Self::TRAVEL + Self::FADE - age) / Self::FADE).min(1.);
            (opacity > 0.).then_some((progress, opacity))
        })
    }
}

struct Edge {
    a: usize,
    b: usize,
    traffic: Traffic,
    flights: Flights,
    representative: (HostKey, HostKey),
    largest: u64,
    frame: u64,
    returning: bool,
}

struct Lane {
    label: SharedString,
    top: f32,
    bottom: f32,
}

#[derive(Default)]
struct Mesh {
    geo: Vec<PlaceNode>,
    wire: Vec<PlaceNode>,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    lanes: Vec<Lane>,
    members: BTreeMap<HostKey, usize>,
    node_order: Vec<usize>,
    edge_order: Vec<usize>,
    shelf: bool,
}

impl Mesh {
    fn edge_index(&self, a: &HostKey, b: &HostKey) -> Option<usize> {
        let pair = (*self.members.get(a)?, *self.members.get(b)?);
        self.edges.binary_search_by_key(&pair, |e| (e.a, e.b)).ok()
    }
}

#[derive(Default)]
struct Spot {
    index: usize,
    hits: usize,
    bytes: u64,
    sphere: Option<V3>,
}

type Readers = (Option<Reader<Vec<u8>>>, Option<Reader<Vec<u8>>>);

#[derive(Clone, Debug)]
enum Selection {
    Node(HostKey),
    Edge {
        hosts: (HostKey, HostKey),
        from_packet: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Map,
    Globe,
    Wire,
}

impl Mode {
    fn weight(self) -> [f32; 3] {
        let mut weight = [0.; 3];
        weight[self as usize] = 1.;
        weight
    }
}

#[derive(Clone, Copy)]
struct Transition {
    from: [f32; 3],
    to: Mode,
    since: Instant,
}

impl Transition {
    fn sample(self, now: Instant) -> [f32; 3] {
        let t = (now.saturating_duration_since(self.since).as_secs_f32() / 0.48).min(1.);
        let t = t * t * (3. - 2. * t);
        let target = self.to.weight();
        std::array::from_fn(|i| self.from[i] * (1. - t) + target[i] * t)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Camera {
    zoom: f32,
    pan: V3,
    yaw: f32,
    pitch: f32,
}

impl Default for Camera {
    fn default() -> Self {
        Self {
            zoom: 1.,
            pan: V3::ZERO,
            yaw: 0.25,
            pitch: 0.34,
        }
    }
}

struct Drag {
    start: Point<Pixels>,
    previous: Point<Pixels>,
    moved: bool,
    node: Option<HostKey>,
    last: Instant,
}

pub struct Bookmark {
    camera: [Camera; 3],
    framed: bool,
    grouped: Option<bool>,
    by_asn: bool,
    expanded: HashSet<Group>,
    selected: Option<Selection>,
    picked_frame: Option<u64>,
}

#[derive(Default)]
pub struct Geo {
    readers: Readers,
    locations: HashMap<IpAddr, Location>,
    graph: Graph,
    revision: Option<u64>,
    mesh: Rc<Mesh>,
    mesh_key: Option<(bool, bool, bool, bool)>,
    camera: [Camera; 3],
    framed: bool,
    mode: Option<Mode>,
    transition: Option<Transition>,
    grouped: Option<bool>,
    by_asn: bool,
    expanded: HashSet<Group>,
    pins: HashSet<HostKey>,
    positions: HashMap<HostKey, V3>,
    inertia: Option<(Instant, V3)>,
    selected: Option<Selection>,
    picked_frame: Option<u64>,
    drag: Option<Drag>,
    hits: Rc<RefCell<Hits>>,
    ground: Option<Entity<Ground>>,
    terrain: Rc<RefCell<Terrain>>,
    details: Option<summary::Details>,
    session_page: Option<usize>,
    traffic_update: Option<Instant>,
    focus: Option<FocusHandle>,
    regions: Vec<(SharedString, u64)>,
    region_total: f32,
    show_regions: bool,
    regions_scroll: UniformListScrollHandle,
}

impl Geo {
    pub fn bookmark(&self) -> Bookmark {
        Bookmark {
            camera: self.camera,
            framed: self.framed,
            grouped: self.grouped,
            by_asn: self.by_asn,
            expanded: self.expanded.clone(),
            selected: self.selected.clone(),
            picked_frame: self.picked_frame,
        }
    }

    pub fn restore(&mut self, state: Bookmark) {
        self.camera = state.camera;
        self.framed = state.framed;
        self.grouped = state.grouped;
        self.by_asn = state.by_asn;
        self.expanded = state.expanded;
        self.selected = state.selected;
        self.picked_frame = state.picked_frame;
        self.mesh_key = None;
        self.inertia = None;
    }

    pub fn install(&mut self, db: Reader<Vec<u8>>) -> Result<(), String> {
        let kind = &db.metadata.database_type;
        if kind.contains("ASN") {
            self.readers.1 = Some(db);
        } else if kind.contains("City") || kind.contains("Country") || kind.contains("Enterprise") {
            self.readers.0 = Some(db);
        } else {
            return Err(format!("Unsupported MMDB type: {kind}"));
        }
        self.locations.clear();
        self.revision = None;
        Ok(())
    }

    pub fn reset(&mut self) {
        *self = Self {
            readers: std::mem::take(&mut self.readers),
            ..Self::default()
        };
    }

    fn rebuild(&mut self, revision: u64, packets: &[Arc<Packet>], visible: &[usize], now: Instant) {
        if self.revision == Some(revision) {
            return;
        }
        let mut graph = Graph::default();
        for packet in visible.iter().filter_map(|&i| packets.get(i)) {
            let Some((a, b)) = hosts(packet) else {
                graph.skipped += 1;
                continue;
            };
            graph.hosts.entry(a.clone()).or_default().push(packet);
            if a != b {
                graph.hosts.entry(b.clone()).or_default().push(packet);
            }
            graph.edges.entry((a, b)).or_default().push(packet);
        }
        if self.locations.len() > 32_768 {
            self.locations.clear();
        }
        for key in graph.hosts.keys() {
            self.locations.entry(key.ip).or_insert_with(|| {
                locate(key.ip, self.readers.0.as_ref(), self.readers.1.as_ref())
            });
        }
        let mut regions = BTreeMap::<Region, u64>::new();
        for (host, traffic) in &graph.hosts {
            let location = &self.locations[&host.ip];
            graph.has_location |= location.coord.is_some();
            let region = Region::of(host, location, false, false);
            *regions.entry(region).or_default() += traffic.bytes;
        }
        self.region_total = regions.values().sum::<u64>().max(1) as f32;
        self.regions.clear();
        self.regions.extend(
            regions
                .into_iter()
                .map(|(region, bytes)| (region.label(), bytes)),
        );
        self.regions
            .sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
        self.graph = graph;
        self.revision = Some(revision);
        self.mesh_key = None;
        self.traffic_update = Some(now);
    }

    fn weights(&mut self, mode: Mode, motion: bool, now: Instant) -> [f32; 3] {
        if self.mode != Some(mode) {
            self.transition = if motion {
                self.mode.map(|last| Transition {
                    from: self
                        .transition
                        .map_or_else(|| last.weight(), |t| t.sample(now)),
                    to: mode,
                    since: now,
                })
            } else {
                None
            };
            self.mode = Some(mode);
            self.drag = None;
        }
        if motion && let Some(transition) = self.transition {
            let weights = transition.sample(now);
            if weights != mode.weight() {
                return weights;
            }
        }
        self.transition = None;
        mode.weight()
    }

    fn by_city(&self, mode: Mode) -> bool {
        mode != Mode::Wire && !self.by_asn && self.camera[mode as usize].zoom >= 1.65
    }

    fn layout(&self, requested: Mode) -> (Mode, bool) {
        let unlocated =
            requested != Mode::Wire && !self.graph.hosts.is_empty() && !self.graph.has_location;
        let mode = if unlocated { Mode::Wire } else { requested };
        let grouped = self.grouped.unwrap_or_else(|| {
            let threshold = if self.by_city(mode) { 3. } else { 1.65 };
            (!unlocated || self.graph.hosts.len() > MAX_NODES)
                && self.camera[mode as usize].zoom < threshold
        });
        (mode, grouped)
    }

    fn mesh(&mut self, weights: [f32; 3], mode: Mode, grouped: bool) -> Rc<Mesh> {
        let key = (
            grouped,
            weights[0] + weights[1] > 0.,
            weights[2] > 0.,
            self.by_city(mode),
        );
        if self.mesh_key == Some(key) {
            return self.mesh.clone();
        }
        let mut map = BTreeMap::<NodeKey, Spot>::new();
        let mut wire = BTreeMap::<(Domain, NodeKey), Spot>::new();
        let mut joint = BTreeMap::<(usize, usize), usize>::new();
        let mut mesh = Mesh::default();
        let mut overlaps = BTreeMap::new();
        for (host, traffic) in &self.graph.hosts {
            let location = &self.locations[&host.ip];
            let geo_group = Group::Geographic(Region::of(host, location, self.by_asn, key.3));
            let wire_group = Group::Wire(host.domain.clone(), subnet(host.ip));
            let pinned = self.pins.contains(host);
            let node_key = |group: &Group| {
                if grouped && !pinned && !self.expanded.contains(group) {
                    NodeKey::Group(group.clone())
                } else {
                    NodeKey::Host(host.clone())
                }
            };
            let map_len = map.len();
            let ms = map.entry(node_key(&geo_group)).or_insert_with(|| Spot {
                index: map_len,
                ..Spot::default()
            });
            if let Some(c) = location.coord {
                ms.sphere = Some(ms.sphere.unwrap_or(V3::ZERO).add(c.sphere()));
            }
            ms.hits += 1;
            let wire_len = wire.len();
            let ws = wire
                .entry((host.domain.clone(), node_key(&wire_group)))
                .or_insert_with(|| Spot {
                    index: wire_len,
                    ..Spot::default()
                });
            ws.hits += 1;
            ws.bytes += traffic.bytes;
            let ni = *joint
                .entry((
                    if key.1 { ms.index } else { 0 },
                    if key.2 { ws.index } else { 0 },
                ))
                .or_insert_with(|| {
                    let index = mesh.nodes.len();
                    mesh.nodes.push(Node {
                        host: host.clone(),
                        geo: ms.index,
                        wire: ws.index,
                        count: 0,
                        traffic: Traffic::default(),
                        pinned,
                    });
                    index
                });
            let node = &mut mesh.nodes[ni];
            if traffic.frame > node.traffic.frame {
                node.host = host.clone();
            }
            node.count += 1;
            node.traffic.include(*traffic);
            mesh.members.insert(host.clone(), ni);
        }
        let mut geo: Vec<_> = map
            .into_iter()
            .map(|(name, spot)| {
                let label = match &name {
                    NodeKey::Host(host) => {
                        let loc = &self.locations[&host.ip];
                        loc.city.as_ref().map_or_else(
                            || host.ip.to_string().into(),
                            |city| format!("{} · {city}", host.ip).into(),
                        )
                    }
                    NodeKey::Group(group) => format!("{} · {}", group.label(), spot.hits).into(),
                };
                let location = spot.sphere.map(|p| {
                    let coord = Coord::from_sphere(p);
                    let nth = overlaps
                        .entry(((coord.lon * 100.) as i32, (coord.lat * 100.) as i32))
                        .or_insert(0usize);
                    let angle = *nth as f32 * 2.4;
                    let radius = (*nth as f32).sqrt() * 8.;
                    *nth += 1;
                    Place::Located(coord, V3(radius * angle.cos(), radius * angle.sin(), 0.))
                });
                (spot.index, label, location)
            })
            .collect();
        let shelf_count = geo.iter().filter(|entry| entry.2.is_none()).count();
        mesh.shelf = shelf_count != 0;
        let mut shelf = 0;
        geo.sort_unstable_by_key(|e| e.0);
        mesh.geo = geo
            .into_iter()
            .map(|(_, label, location)| {
                let location = location.unwrap_or_else(|| {
                    let columns = shelf_count.div_ceil(12);
                    let rows = shelf_count.div_ceil(columns);
                    let p = V3(
                        (shelf % columns + 1) as f32 / (columns + 1) as f32,
                        (shelf / columns + 1) as f32 / (rows + 1) as f32,
                        0.,
                    );
                    shelf += 1;
                    Place::Shelf(p)
                });
                PlaceNode {
                    label,
                    location: Some(location),
                    wire: V3::ZERO,
                }
            })
            .collect();

        let mut wl = Vec::with_capacity(wire.len());
        let mut top = 0.;
        let mut entries = wire.into_iter().peekable();
        while let Some(((domain, name), spot)) = entries.next() {
            let mut lane = vec![(name, spot)];
            while entries
                .peek()
                .is_some_and(|((other, _), _)| *other == domain)
            {
                let ((_, name), spot) = entries.next().unwrap();
                lane.push((name, spot));
            }
            // Put the busiest endpoint between its peers without inventing a router.
            let fan = (3..=15).contains(&lane.len());
            let columns = lane.len().clamp(1, 4);
            let rows = if fan {
                lane.sort_by_key(|(_, spot)| std::cmp::Reverse(spot.bytes));
                (lane.len() - 1).div_ceil(2)
            } else {
                lane.len().div_ceil(columns)
            };
            let height = 42. + rows as f32 * 46.;
            mesh.lanes.push(Lane {
                label: domain.label().into(),
                top,
                bottom: top + height,
            });
            for (i, (name, spot)) in lane.into_iter().enumerate() {
                let label = match name {
                    NodeKey::Group(group) => format!("{} · {}", group.label(), spot.hits).into(),
                    NodeKey::Host(host) => host.ip.to_string().into(),
                };
                let (x, row) = if fan && i == 0 {
                    (0.5, (rows - 1) as f32 * 0.5)
                } else if fan {
                    (if i % 2 == 1 { 0.16 } else { 0.84 }, ((i - 1) / 2) as f32)
                } else {
                    (
                        (i % columns + 1) as f32 / (columns + 1) as f32,
                        (i / columns) as f32,
                    )
                };
                wl.push((
                    spot.index,
                    PlaceNode {
                        label,
                        location: None,
                        wire: V3(x, top + 45. + row * 46., 0.),
                    },
                ));
            }
            top += height + 12.;
        }
        let height = top.max(1.);
        for lane in &mut mesh.lanes {
            lane.top /= height;
            lane.bottom /= height;
        }
        wl.sort_unstable_by_key(|e| e.0);
        mesh.wire = wl
            .into_iter()
            .map(|(_, mut node)| {
                node.wire.1 /= height;
                node
            })
            .collect();

        for (key, position) in &self.positions {
            if let Some(&i) = mesh.members.get(key) {
                mesh.wire[mesh.nodes[i].wire].wire = *position;
            }
        }
        let mut aggregate = BTreeMap::<(usize, usize), (Edge, Option<&Edge>)>::new();
        for ((a, b), &traffic) in &self.graph.edges {
            let pair = (mesh.members[a], mesh.members[b]);
            if pair.0 == pair.1 && a != b {
                // Summing member endpoints counted this internal packet at both ends.
                let total = &mut mesh.nodes[pair.0].traffic;
                total.bytes -= traffic.bytes;
                total.packets -= traffic.packets;
            }
            let (edge, previous) = aggregate.entry(pair).or_insert_with(|| {
                (
                    Edge {
                        a: pair.0,
                        b: pair.1,
                        traffic: Traffic::default(),
                        flights: Flights::default(),
                        representative: (a.clone(), b.clone()),
                        largest: traffic.bytes,
                        frame: traffic.frame,
                        returning: false,
                    },
                    None,
                )
            });
            // Node indices and the busiest member of a group can change on every snapshot.
            if previous.is_none() {
                *previous = self.mesh.edge_index(a, b).map(|i| &self.mesh.edges[i]);
            }
            edge.traffic.include(traffic);
            if (traffic.bytes, traffic.frame) > (edge.largest, edge.frame) {
                edge.largest = traffic.bytes;
                edge.frame = traffic.frame;
                edge.representative = (a.clone(), b.clone());
            }
        }
        let paired: HashSet<_> = aggregate
            .keys()
            .filter(|&&(a, b)| a != b && aggregate.contains_key(&(b, a)))
            .copied()
            .collect();
        let update = self.traffic_update.take();
        mesh.edges = aggregate
            .into_iter()
            .map(|(key, (mut edge, previous))| {
                edge.returning = paired.contains(&key);
                if let Some(old) = previous {
                    edge.flights = old.flights;
                }
                if let Some(now) = update
                    && previous.is_none_or(|old| old.traffic.frame != edge.traffic.frame)
                {
                    edge.flights.launch(now);
                }
                edge
            })
            .collect();
        mesh.node_order = (0..mesh.nodes.len()).collect();
        mesh.node_order.sort_by_key(|&i| {
            std::cmp::Reverse((mesh.nodes[i].pinned, mesh.nodes[i].traffic.bytes))
        });
        mesh.edge_order = (0..mesh.edges.len()).collect();
        mesh.edge_order
            .sort_by_key(|&i| std::cmp::Reverse(mesh.edges[i].traffic.bytes));
        self.details = None;
        self.mesh = Rc::new(mesh);
        self.mesh_key = Some(key);
        self.mesh.clone()
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Stage {
    bounds: Bounds<Pixels>,
    area: Bounds<Pixels>,
    camera: [Camera; 3],
    weights: [f32; 3],
}

impl Stage {
    fn new(bounds: Bounds<Pixels>, camera: [Camera; 3], weights: [f32; 3], shelf: bool) -> Self {
        let mut area = bounds;
        if shelf {
            let width = px(152.).min(bounds.size.width * 0.25);
            area.origin.x += width;
            area.size.width -= width;
        }
        Self {
            bounds,
            area,
            camera,
            weights,
        }
    }

    fn center(self, mode: Mode) -> V3 {
        let bounds = if mode == Mode::Wire {
            self.bounds
        } else {
            self.area
        };
        let p = bounds.center();
        let cam = self.camera[mode as usize];
        V3(p.x.into(), p.y.into(), 0.).add(cam.pan)
    }

    fn map(self, pos: Coord) -> V3 {
        let s = (f32::from(self.area.size.width) * 0.96 / 360.)
            .min(f32::from(self.area.size.height) * 0.92 / 180.)
            * self.camera[0].zoom;
        self.center(Mode::Map)
            .add(V3(pos.lon * s, -pos.lat * s, 0.))
    }

    fn globe_radius(self) -> f32 {
        f32::from(self.area.size.width.min(self.area.size.height)) * 0.441 * self.camera[1].zoom
    }

    fn rotation(self) -> Rotation {
        let (sy, cy) = self.camera[1].yaw.sin_cos();
        let (sp, cp) = self.camera[1].pitch.sin_cos();
        Rotation { sy, cy, sp, cp }
    }

    fn globe(self, camera_pos: V3) -> V3 {
        let radius = self.globe_radius();
        self.center(Mode::Globe)
            .add(V3(camera_pos.0, -camera_pos.1, camera_pos.2).scale(radius))
    }

    fn wire(self, p: V3) -> V3 {
        self.center(Mode::Wire).add(
            V3(
                (p.0 - 0.5) * f32::from(self.bounds.size.width) * 0.91,
                (p.1 - 0.5) * f32::from(self.bounds.size.height) * 0.87,
                0.,
            )
            .scale(self.camera[2].zoom),
        )
    }

    fn shelf(self, p: V3) -> V3 {
        let width = f32::from(self.area.left() - self.bounds.left());
        let height = f32::from(self.bounds.size.height);
        V3(
            f32::from(self.bounds.left()) + p.0 * width,
            f32::from(self.bounds.center().y) + (p.1 - 0.5) * (height - 44.).max(0.),
            0.,
        )
    }

    fn projections(self, geo: Place, wire: V3) -> [V3; 3] {
        let [m, g] = match geo {
            Place::Shelf(p) => [self.shelf(p); 2],
            Place::Located(coord, offset) => [
                self.map(coord).add(offset),
                self.globe(self.rotation().apply(coord.sphere()))
                    .add(offset),
            ],
        };
        [m, g, self.wire(wire)]
    }

    fn blend(self, points: [V3; 3], globe_visible: bool) -> (V3, f32) {
        let [a, b, c] = self.weights;
        (
            points[0]
                .scale(a)
                .add(points[1].scale(b))
                .add(points[2].scale(c)),
            a + c + if globe_visible { b } else { 0. },
        )
    }
}

#[derive(Clone, Copy)]
struct Rotation {
    sy: f32,
    cy: f32,
    sp: f32,
    cp: f32,
}

impl Rotation {
    fn apply(self, p: V3) -> V3 {
        let x = p.0 * self.cy - p.2 * self.sy;
        let z = p.0 * self.sy + p.2 * self.cy;
        V3(x, p.1 * self.cp - z * self.sp, p.1 * self.sp + z * self.cp)
    }
}

fn angle_delta(a: f32, b: f32, period: f32) -> f32 {
    (b - a + period / 2.).rem_euclid(period) - period / 2.
}

fn horizon(a: V3, b: V3) -> V3 {
    a.lerp(b, a.2 / (a.2 - b.2)).unit()
}

fn append_ring(path: &mut PathBuilder, points: impl IntoIterator<Item = V3>) {
    let mut points = points.into_iter();
    if let Some(first) = points.next() {
        path.move_to(first.point());
        for p in points {
            path.line_to(p.point());
        }
        path.close();
    }
}

fn built(window: &mut Window, builder: PathBuilder, rgb24: u32, alpha: f32) {
    if let Ok(path) = builder.build() {
        window.paint_path(path, tint(rgb24, alpha));
    }
}

fn tint(rgb24: u32, alpha: f32) -> Hsla {
    let color: Hsla = rgb(rgb24).into();
    color.opacity(alpha)
}

fn rect(left: f32, top: f32, right: f32, bottom: f32) -> Bounds<Pixels> {
    Bounds::new(
        point(px(left), px(top)),
        size(px((right - left).max(0.)), px((bottom - top).max(0.))),
    )
}

fn disc(window: &mut Window, p: V3, r: f32, color: Hsla) {
    window.paint_quad(quad(
        rect(p.0 - r, p.1 - r, p.0 + r, p.1 + r),
        px(r),
        color,
        px(0.),
        color,
        BorderStyle::Solid,
    ));
}

fn terrain_paths(stage: Stage, mode: Mode, style: GlobeStyle) -> Vec<(Path, u32)> {
    let atlas = mode == Mode::Globe && style == GlobeStyle::Atlas;
    let minimal = mode == Mode::Globe && style == GlobeStyle::Minimal;
    let fill = mode == Mode::Map || style != GlobeStyle::Wireframe;
    let mut fill_land = PathBuilder::fill();
    let mut border = PathBuilder::stroke(px(if atlas { 0.58 } else { 0.75 }));
    let mut grid = PathBuilder::stroke(px(0.65));
    if mode == Mode::Map {
        let top = stage.map(Coord {
            lon: -180.,
            lat: 90.,
        });
        let end = stage.map(Coord {
            lon: 180.,
            lat: -90.,
        });
        for lon in (-180..=180).step_by(30) {
            let x = stage
                .map(Coord {
                    lon: lon as f32,
                    lat: 0.,
                })
                .0;
            grid.move_to(V3(x, top.1, 0.).point());
            grid.line_to(V3(x, end.1, 0.).point());
        }
        for lat in (-90..=90).step_by(30) {
            let y = stage
                .map(Coord {
                    lon: 0.,
                    lat: lat as f32,
                })
                .1;
            grid.move_to(V3(top.0, y, 0.).point());
            grid.line_to(V3(end.0, y, 0.).point());
        }
        for ring in &world().rings {
            append_ring(&mut fill_land, ring.flat.iter().map(|&p| stage.map(p)));
            append_ring(&mut border, ring.flat.iter().map(|&p| stage.map(p)));
        }
    } else {
        let rotation = stage.rotation();
        let mut rotated = Vec::new();
        let mut clipped = Vec::new();
        for ring in &world().rings {
            rotated.clear();
            rotated.extend(ring.sphere.iter().map(|&p| rotation.apply(p)));
            let Some(start) = rotated.iter().position(|p| p.2 >= 0.) else {
                continue;
            };
            clipped.clear();
            let first = rotated[start];
            clipped.push(stage.globe(first));
            if !minimal {
                border.move_to(stage.globe(first).point());
            }
            let mut a = first;
            let mut exit: Option<V3> = None;
            for &b in rotated.iter().cycle().skip(start + 1).take(rotated.len()) {
                match (a.2 >= 0., b.2 >= 0.) {
                    (true, true) => {
                        let p = stage.globe(b);
                        clipped.push(p);
                        if !minimal {
                            border.line_to(p.point());
                        }
                    }
                    (true, false) => {
                        let q = horizon(a, b);
                        let p = stage.globe(q);
                        clipped.push(p);
                        if !minimal {
                            border.line_to(p.point());
                        }
                        exit = Some(q);
                    }
                    (false, true) => {
                        let q = horizon(a, b);
                        if let Some(end) = exit.take() {
                            let angle = end.1.atan2(end.0);
                            let delta = angle_delta(angle, q.1.atan2(q.0), TAU);
                            let steps = (delta.abs() * 18.).ceil().max(1.) as usize;
                            clipped.extend((1..=steps).map(|i| {
                                let theta = angle + delta * i as f32 / steps as f32;
                                stage.globe(V3(theta.cos(), theta.sin(), 0.))
                            }));
                        }
                        if !minimal {
                            border.move_to(stage.globe(q).point());
                        }
                        let p = stage.globe(b);
                        clipped.push(p);
                        if !minimal {
                            border.line_to(p.point());
                        }
                    }
                    (false, false) => {}
                }
                a = b;
            }
            if fill {
                append_ring(&mut fill_land, clipped.iter().copied());
            }
        }
        static GRATICULE: LazyLock<Vec<Vec<V3>>> = LazyLock::new(|| {
            let parallels = (-75..=75).step_by(15).map(|lat| {
                (-180..=180)
                    .step_by(4)
                    .map(|lon| {
                        Coord {
                            lon: lon as f32,
                            lat: lat as f32,
                        }
                        .sphere()
                    })
                    .collect()
            });
            let meridians = (-180..180).step_by(15).map(|lon| {
                (-90..=90)
                    .step_by(4)
                    .map(|lat| {
                        Coord {
                            lon: lon as f32,
                            lat: lat as f32,
                        }
                        .sphere()
                    })
                    .collect()
            });
            parallels.chain(meridians).collect()
        });
        let lines = if minimal {
            &[][..]
        } else {
            GRATICULE.as_slice()
        };
        for line in lines {
            let mut open = false;
            for &vertex in line {
                let p = rotation.apply(vertex);
                if p.2 < 0. {
                    open = false;
                } else if open {
                    grid.line_to(stage.globe(p).point());
                } else {
                    grid.move_to(stage.globe(p).point());
                    open = true;
                }
            }
        }
    }
    let [land, lines, outline] = if mode == Mode::Map {
        [Some(CONTROL), Some(BORDER), Some(0x5c6065)]
    } else {
        match style {
            GlobeStyle::Atlas => [Some(0x173767), Some(0x48729e), Some(0x669bd2)],
            GlobeStyle::Classic => [Some(0x273c4e), Some(0x2c4458), Some(0x55748b)],
            GlobeStyle::Wireframe => [None, Some(0x225560), Some(0x66bbbc)],
            GlobeStyle::Minimal => [Some(0x41454b), None, None],
        }
    };
    [(fill_land, land), (grid, lines), (border, outline)]
        .into_iter()
        .filter_map(|(path, color)| {
            let color = color?;
            Some((path.build().ok()?, color))
        })
        .collect()
}

fn great_circle(a: V3, b: V3, t: f32) -> V3 {
    let cosine = a.dot(b).clamp(-1., 1.);
    let normal = b.add(a.scale(-cosine));
    if cosine > 0.9999 {
        return a.lerp(b, t).unit();
    }
    let direction = if normal.dot(normal) < 1e-8 {
        let axis = if a.1.abs() > 0.9 {
            V3(1., 0., 0.)
        } else {
            V3(0., 1., 0.)
        };
        axis.add(a.scale(-a.dot(axis))).unit()
    } else {
        normal.unit()
    };
    let theta = cosine.acos() * t;
    a.scale(theta.cos()).add(direction.scale(theta.sin()))
}

#[derive(Clone, Copy)]
struct Anchor {
    geo: Place,
    points: [V3; 3],
}

struct Route {
    ends: [Anchor; 2],
    returning: bool,
}

impl Route {
    fn sample(&self, stage: Stage, rotation: Rotation, t: f32) -> (V3, f32, Option<f32>) {
        let [a, b] = self.ends;
        if stage.weights[2] == 1. {
            return (self.wire(t), 1., None);
        }
        let pulse = (PI * t).sin();
        let mut flat = a.points[0].lerp(b.points[0], t);
        let mut sphere = a.points[1].lerp(b.points[1], t);
        let mut visible = sphere.2 >= 0.;
        let mut map_lon = None;
        if let (Place::Located(a_coord, a_offset), Place::Located(b_coord, b_offset)) =
            (a.geo, b.geo)
        {
            let lon_delta = angle_delta(a_coord.lon, b_coord.lon, 360.);
            let coord = Coord {
                lon: (a_coord.lon + lon_delta * t + 180.).rem_euclid(360.) - 180.,
                lat: a_coord.lat + (b_coord.lat - a_coord.lat) * t,
            };
            let offset = a_offset.lerp(b_offset, t);
            flat = stage.map(coord).add(offset);
            // Keep an endpoint exactly on +180° attached to its point.
            if t == 0. || t == 1. {
                flat = if t == 0. { a.points[0] } else { b.points[0] };
            }
            map_lon = Some(if t == 0. {
                a_coord.lon
            } else if t == 1. {
                b_coord.lon
            } else {
                coord.lon
            });
            let from = a_coord.sphere();
            let to = b_coord.sphere();
            let curve = rotation.apply(great_circle(from, to, t));
            // Foreshorten the lift toward the limb so a fitted arc stays in the viewport.
            let depth = curve.2.max(0.);
            let lift = pulse
                * (0.20 + from.dot(to).clamp(-1., 1.).acos() * 0.09)
                * (0.20 + 0.80 * depth * depth);
            let raised = curve.scale(1. + lift);
            sphere = stage.globe(raised).add(offset);
            if self.returning {
                let tangent = b.points[1].add(a.points[1].scale(-1.));
                let side = V3(-tangent.1, tangent.0, 0.).unit();
                sphere = sphere.add(side.scale(8. * pulse));
            }
            visible = raised.2 >= 0. || raised.0.hypot(raised.1) > 1.;
            let side = if self.returning {
                if lon_delta.abs() > 0.1 {
                    lon_delta.signum()
                } else {
                    (b_coord.lat - a_coord.lat).signum()
                }
            } else {
                1.
            };
            flat.1 -= pulse * (12. + lon_delta.abs() * 0.28) * side;
        } else {
            flat.1 -= 20.
                * pulse
                * if self.returning && a.points[0].0 < b.points[0].0 {
                    -1.
                } else {
                    1.
                };
            sphere.1 -= 19. * pulse;
        }
        for (p, start, end) in [
            (&mut flat, a.points[0], b.points[0]),
            (&mut sphere, a.points[1], b.points[1]),
        ] {
            if start.distance(end) < 1. {
                *p = Self::loop_point(start, t);
            }
        }
        let wire = if stage.weights[2] > 0. {
            self.wire(t)
        } else {
            V3::ZERO
        };
        let (point, alpha) = stage.blend([flat, sphere, wire], visible);
        (point, alpha, map_lon)
    }

    fn loop_point(start: V3, t: f32) -> V3 {
        let angle = t * TAU;
        start.add(V3(13. * angle.sin(), -13. * (1. - angle.cos()), 0.))
    }

    fn wire(&self, t: f32) -> V3 {
        let [w_a, w_b] = self.ends.map(|anchor| anchor.points[2]);
        if w_a.distance(w_b) < 1. {
            return Self::loop_point(w_a, t);
        }
        let route = if (w_a.0 - w_b.0).abs() < (w_a.1 - w_b.1).abs() {
            let offset = if self.returning {
                (w_b.0 - w_a.0).signum() * 10.
            } else {
                0.
            };
            let y = (w_a.1 + w_b.1) / 2. + offset;
            [w_a, V3(w_a.0, y, 0.), V3(w_b.0, y, 0.), w_b]
        } else {
            let offset = if self.returning {
                (w_b.1 - w_a.1).signum() * 10.
            } else {
                0.
            };
            let x = (w_a.0 + w_b.0) / 2. + offset;
            [w_a, V3(x, w_a.1, 0.), V3(x, w_b.1, 0.), w_b]
        };
        let first = route[0].distance(route[1]);
        let mid = route[1].distance(route[2]);
        let last = route[2].distance(route[3]);
        let distance = (first + mid + last) * t;
        if distance < first {
            route[0].lerp(route[1], distance / first)
        } else if distance < first + mid {
            route[1].lerp(route[2], (distance - first) / mid)
        } else {
            route[2].lerp(route[3], (distance - first - mid) / last.max(f32::EPSILON))
        }
    }
}

const SAMPLES: usize = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hit {
    Node(usize),
    Edge(usize),
}

struct NodeHit {
    index: usize,
    at: V3,
    opacity: f32,
    label: Option<Bounds<Pixels>>,
}

struct EdgeHit {
    index: usize,
    segments: [(Option<V3>, Option<V3>); SAMPLES - 1],
}

impl EdgeHit {
    fn marker(&self, progress: f32) -> Option<(V3, V3)> {
        // Follow the drawn segments, including their gaps at the dateline and horizon.
        let pos = progress * self.segments.len() as f32;
        let i = (pos as usize).min(self.segments.len() - 1);
        let (a, b) = self.segments[i];
        let (a, b) = (a?, b?);
        Some((a.lerp(b, pos - i as f32), b.add(a.scale(-1.)).unit()))
    }
}

struct Routes {
    stage: Stage,
    mesh: std::rc::Weak<Mesh>,
    selected: Option<usize>,
    atlas: bool,
    paths: Vec<(usize, Path)>,
}

#[derive(Default)]
struct Hits {
    routes: Option<Routes>,
    bounds: Option<Bounds<Pixels>>,
    nodes: Vec<NodeHit>,
    edges: Vec<EdgeHit>,
}

impl Hits {
    fn clear(&mut self) {
        self.bounds = None;
        self.nodes.clear();
        self.edges.clear();
        self.routes = None;
    }

    fn at(&self, p: Point<Pixels>) -> Option<Hit> {
        let here = V3(p.x.into(), p.y.into(), 0.);
        if let Some(index) = self
            .nodes
            .iter()
            .rev()
            .find(|node| node.label.is_some_and(|b| b.contains(&p)) || node.at.distance(here) <= 9.)
            .map(|n| n.index)
        {
            return Some(Hit::Node(index));
        }
        let mut closest = (7., None);
        for edge in self.edges.iter().rev() {
            for (a, b) in &edge.segments {
                let (Some(a), Some(b)) = (*a, *b) else {
                    continue;
                };
                let d = b.add(a.scale(-1.));
                let along =
                    (here.add(a.scale(-1.)).dot(d) / d.dot(d).max(f32::EPSILON)).clamp(0., 1.);
                let distance = a.lerp(b, along).distance(here);
                if distance < closest.0 {
                    closest = (distance, Some(Hit::Edge(edge.index)));
                }
            }
        }
        closest.1
    }
}

#[derive(Clone, Copy)]
enum LabelAt {
    Heading(V3),
    Below(V3),
    Beside(V3),
    Callout(V3, bool),
}

impl LabelAt {
    fn place(
        self,
        extent: Size<Pixels>,
        area: Bounds<Pixels>,
        occupied: &[Bounds<Pixels>],
    ) -> Option<Bounds<Pixels>> {
        let fits = |b: &Bounds<Pixels>| {
            b.left() >= area.left()
                && b.right() <= area.right()
                && b.top() >= area.top()
                && b.bottom() <= area.bottom()
                && !occupied.iter().any(|other| other.intersects(b))
        };
        let p = match self {
            Self::Heading(at) => {
                let p = at.point();
                return [p.x, area.right() - extent.width - px(6.)]
                    .into_iter()
                    .map(|x| Bounds::new(point(x, p.y), extent))
                    .find(fits);
            }
            Self::Callout(at, _) => {
                let side = if at.point().x < area.center().x {
                    -1.
                } else {
                    1.
                };
                let up = if at.point().y < area.center().y {
                    -1.
                } else {
                    1.
                };
                for offset in [0., 1.4, -1.4, 2.6, -2.6] {
                    for sign in [side, -side] {
                        let gap = (area.size.width * 0.056).clamp(px(20.), px(74.));
                        let x = at.point().x + gap * sign
                            - if sign < 0. { extent.width } else { px(0.) };
                        let y = at.point().y + extent.height * (offset * up - 0.5);
                        let b = Bounds::new(point(x, y), extent);
                        if fits(&b) {
                            return Some(b);
                        }
                    }
                }
                at.point()
            }
            Self::Below(at) | Self::Beside(at) => at.point(),
        };
        let x = (p.x - extent.width * 0.5)
            .min(area.right() - extent.width)
            .max(area.left());
        let y = p.y - extent.height * 0.5;
        let below = point(x, p.y + px(11.));
        let above = point(x, p.y - px(11.) - extent.height);
        let gap = if matches!(self, Self::Below(_)) {
            px(16.)
        } else {
            px(10.)
        };
        let right = point(p.x + gap, y);
        let left = point(p.x - gap - extent.width, y);
        let candidates = match self {
            Self::Below(_) => [below, above, right, left],
            _ => [right, left, above, below],
        };
        candidates
            .into_iter()
            .map(|at| Bounds::new(at, extent))
            .find(fits)
    }
}

fn label(
    window: &mut Window,
    cx: &mut App,
    at: LabelAt,
    text: SharedString,
    color: Hsla,
    area: Bounds<Pixels>,
    occupied: &mut Vec<Bounds<Pixels>>,
) -> Option<Bounds<Pixels>> {
    let text = if text.contains(['\n', '\r']) {
        text.replace(['\n', '\r'], " ").into()
    } else {
        text
    };
    let run = TextRun {
        len: text.len(),
        font: window.text_style().font(),
        color,
        ..Default::default()
    };
    let callout = matches!(at, LabelAt::Callout(..));
    let font_size = ui_px(if callout { 13. } else { 12. }).to_pixels(window.rem_size());
    let height = ui_px(if callout { 28. } else { 18. }).to_pixels(window.rem_size());
    let padding = if callout { px(10.) } else { px(4.) };
    let line = window
        .text_system()
        .shape_line(text, font_size, &[run], None);
    let bounds = at.place(size(line.width() + padding * 2., height), area, occupied)?;
    occupied.push(bounds.dilate(px(2.)));
    if let LabelAt::Callout(at, selected) = at {
        let (bg, ink) = if selected {
            (ORANGE, ORANGE)
        } else {
            (0x071626, CYAN)
        };
        let x = at.point().x.clamp(bounds.left(), bounds.right());
        let y = at.point().y.clamp(bounds.top(), bounds.bottom());
        let mut leader = PathBuilder::stroke(px(0.9));
        leader.move_to(at.point());
        leader.line_to(point((x + at.point().x) * 0.5, y));
        leader.line_to(point(x, y));
        built(window, leader, ink, 0.66);
        window.paint_quad(quad(
            bounds,
            px(6.),
            tint(bg, 0.96),
            px(1.),
            tint(ink, 0.56),
            BorderStyle::Solid,
        ));
    } else if matches!(at, LabelAt::Heading(_)) {
        window.paint_quad(fill(bounds, tint(RAIL, color.a)));
    } else {
        window.paint_quad(quad(
            bounds,
            px(3.),
            tint(RAIL, 0.95),
            px(1.),
            rgb(BORDER),
            BorderStyle::Solid,
        ));
    }
    let origin = bounds.origin + point(padding, px(0.));
    let _ = line.paint(origin, height, TextAlign::Left, None, window, cx);
    Some(bounds)
}

fn paint_wire(stage: Stage, mesh: &Mesh, window: &mut Window) {
    let alpha = stage.weights[2];
    if alpha <= 0. {
        return;
    }
    let b = stage.bounds;
    for lane in &mesh.lanes {
        let top = stage.wire(V3(0.01, lane.top, 0.));
        let end = stage.wire(V3(0.99, lane.bottom, 0.));
        let lane_bounds = rect(top.0, top.1, end.0, end.1);
        if !lane_bounds.intersects(&b) {
            continue;
        }
        window.paint_quad(quad(
            lane_bounds,
            px(3.),
            tint(PANEL, alpha * 0.82),
            px(1.),
            tint(BORDER, alpha),
            BorderStyle::Solid,
        ));
    }
}

fn ordered(
    order: &[usize],
    selected: Option<usize>,
    max: usize,
) -> impl Iterator<Item = usize> + '_ {
    order
        .iter()
        .copied()
        .filter(move |&i| Some(i) != selected)
        .take(max - usize::from(selected.is_some()))
        .chain(selected)
}

struct Scene<'a> {
    stage: Stage,
    mesh: &'a Rc<Mesh>,
    style: GlobeStyle,
    node_selected: Option<usize>,
    edge_selected: Option<usize>,
    motion_time: Option<Instant>,
}

impl Scene<'_> {
    fn paint(&self, hits: &mut Hits, window: &mut Window, cx: &mut App) {
        let Self {
            stage,
            mesh,
            style,
            node_selected,
            edge_selected,
            motion_time,
        } = *self;
        let globe = stage.weights[1] >= 0.5;
        let atlas = globe && style == GlobeStyle::Atlas;
        let (observed, chosen) = match (globe, style) {
            (true, GlobeStyle::Classic) => (0x52e3b6, 0xf5bf51),
            (true, GlobeStyle::Atlas | GlobeStyle::Wireframe) => (CYAN, ORANGE),
            _ => (GREEN, ACCENT),
        };
        hits.nodes.clear();
        hits.bounds = Some(if stage.weights[2] >= 0.5 {
            stage.bounds
        } else {
            stage.area
        });
        paint_wire(stage, mesh, window);
        let b = stage.bounds;
        let shelf = Bounds::new(b.origin, size(stage.area.left() - b.left(), b.size.height));
        if mesh.shelf && stage.weights[2] < 1. {
            let alpha = 1. - stage.weights[2];
            window.paint_quad(quad(
                shelf,
                px(0.),
                tint(RAIL, alpha * 0.92),
                px(1.),
                tint(BORDER, alpha),
                BorderStyle::Solid,
            ));
        }

        let anchor = |i: usize| {
            let node = &mesh.nodes[i];
            let geo = mesh.geo[node.geo].location.unwrap();
            Anchor {
                geo,
                points: stage.projections(geo, mesh.wire[node.wire].wire),
            }
        };
        if hits.routes.as_ref().is_none_or(|cached| {
            cached.stage != stage
                || cached.selected != edge_selected
                || cached.atlas != atlas
                || cached.mesh.as_ptr() != Rc::as_ptr(mesh)
        }) {
            hits.edges.clear();
            let widths = if atlas {
                [0.8, 1., 1.25, 1.5, 2.4, 4., 8.]
            } else {
                [0.85, 1.35, 2., 2.7, 2.8, 0., 0.]
            };
            let mut paths = widths.map(|w| PathBuilder::stroke(px(w)));
            let rotation = stage.rotation();
            for index in ordered(&mesh.edge_order, edge_selected, MAX_EDGES) {
                let edge = &mesh.edges[index];
                let selected = edge_selected == Some(index);
                let route = Route {
                    ends: [anchor(edge.a), anchor(edge.b)],
                    returning: edge.returning,
                };
                let bucket = if selected {
                    4
                } else {
                    match edge.traffic.bytes {
                        0..=999 => 0,
                        1000..=19_999 => 1,
                        20_000..=199_999 => 2,
                        _ => 3,
                    }
                };
                let mut hit = EdgeHit {
                    index,
                    segments: [(None, None); SAMPLES - 1],
                };
                let mut prev: Option<V3> = None;
                let mut longitude: Option<f32> = None;
                for j in 0..SAMPLES {
                    let (point, alpha, lon) =
                        route.sample(stage, rotation, j as f32 / (SAMPLES - 1) as f32);
                    let seam = stage.weights[0] > 0.
                        && longitude
                            .zip(lon)
                            .is_some_and(|(a, b)| (a - b).abs() > 180.);
                    longitude = lon;
                    let current = (alpha > 0.28).then_some(V3(point.0, point.1, 0.));
                    if let Some(p) = current {
                        if let Some(q) = prev.filter(|_| !seam) {
                            paths[bucket].line_to(p.point());
                            if atlas {
                                paths[5 + usize::from(selected)].line_to(p.point());
                            }
                            let bounds = rect(
                                p.0.min(q.0) - 1.,
                                p.1.min(q.1) - 1.,
                                p.0.max(q.0) + 1.,
                                p.1.max(q.1) + 1.,
                            );
                            if stage.bounds.intersects(&bounds) {
                                hit.segments[j - 1] = (Some(q), Some(p));
                            }
                        } else {
                            paths[bucket].move_to(p.point());
                            if atlas {
                                paths[5 + usize::from(selected)].move_to(p.point());
                            }
                        }
                    }
                    prev = current;
                }

                if !hit.segments.iter().any(|segment| segment.0.is_some()) {
                    continue;
                }
                hits.edges.push(hit);
            }
            let mut paths: Vec<_> = paths
                .into_iter()
                .enumerate()
                .take(if atlas { 7 } else { 5 })
                .filter_map(|(i, builder)| builder.build().ok().map(|path| (i, path)))
                .collect();
            // Paint the two wide glow strokes behind all routes, and the chosen route last.
            paths.sort_unstable_by_key(|(i, _)| (*i < 5, *i));
            hits.routes = Some(Routes {
                stage,
                selected: edge_selected,
                atlas,
                mesh: Rc::downgrade(mesh),
                paths,
            });
        }
        for (i, path) in &hits.routes.as_ref().unwrap().paths {
            let ink = if *i == 4 || *i == 6 { chosen } else { observed };
            window.paint_path(
                path.clone(),
                tint(ink, [0.6, 0.7, 0.79, 0.9, 1., 0.07, 0.16][*i]),
            );
        }

        let mut arrows = [PathBuilder::fill(), PathBuilder::fill()];
        let mut pulses = Vec::new();
        let mut animating = false;
        for hit in &hits.edges {
            let edge = &mesh.edges[hit.index];
            let selected = edge_selected == Some(hit.index);
            let mut marker = |progress, opacity| {
                let Some((p, d)) = hit.marker(progress) else {
                    return;
                };
                if progress < 1. {
                    let side = V3(-d.1, d.0, 0.);
                    append_ring(
                        &mut arrows[usize::from(selected)],
                        [
                            p.add(d.scale(4.)),
                            p.add(d.scale(-4.)).add(side.scale(2.8)),
                            p.add(d.scale(-4.)).add(side.scale(-2.8)),
                        ],
                    );
                }
                if motion_time.is_some() || atlas {
                    // Bloom on approach so the destination node never hides the entire glow.
                    let approach = ((progress - 0.9) * 10.).max(0.);
                    let radius = 5. + 8. * approach + 7. * (1. - opacity);
                    pulses.push((p, selected, radius, opacity));
                }
            };
            if let Some(now) = motion_time {
                for (progress, opacity) in edge.flights.sample(now) {
                    animating = true;
                    marker(progress, opacity);
                }
            } else {
                marker(0.66, 1.);
            }
        }
        if animating {
            window.request_animation_frame();
        }
        for (p, selected, radius, opacity) in pulses {
            let ink = if selected { chosen } else { observed };
            if atlas {
                disc(window, p, radius * 1.8, tint(ink, opacity * 0.09));
                disc(window, p, radius * 0.6, tint(ink, opacity * 0.35));
            }
            disc(window, p, radius, tint(ink, opacity * 0.24));
        }
        for (i, path) in arrows.into_iter().enumerate() {
            built(
                window,
                path,
                if atlas {
                    0xf2fcff
                } else if i == 1 {
                    chosen
                } else {
                    observed
                },
                0.98,
            );
        }

        let highlighted = |i| {
            node_selected == Some(i)
                || edge_selected.is_some_and(|j| mesh.edges[j].a == i || mesh.edges[j].b == i)
        };
        let endpoints = edge_selected.map(|e| (mesh.edges[e].a, mesh.edges[e].b));
        let highlighted_nodes = node_selected
            .into_iter()
            .chain(endpoints.map(|(a, _)| a))
            .chain(endpoints.and_then(|(a, b)| (a != b).then_some(b)));
        let selected_count = highlighted_nodes.clone().count();
        for i in mesh
            .node_order
            .iter()
            .copied()
            .filter(|&i| !highlighted(i))
            .take(MAX_NODES - selected_count)
            .chain(highlighted_nodes)
        {
            let node = &mesh.nodes[i];
            let a = anchor(i);
            let (p, opacity) = stage.blend(a.points, a.points[1].2 >= 0.);
            let on_map = stage.weights[2] == 0. && matches!(a.geo, Place::Located(..));
            let bounds = if on_map { stage.area } else { stage.bounds };
            if opacity <= 0.18 || !bounds.contains(&p.point()) {
                continue;
            }
            let selected = highlighted(i);
            let accent = if selected { chosen } else { observed };
            let radius = if selected {
                7.
            } else if node.count > 1 {
                5.
            } else {
                3.5
            };
            if stage.weights[2] > 0.7 {
                let shape = rect(p.0 - 13., p.1 - 8., p.0 + 13., p.1 + 8.);
                window.paint_quad(quad(
                    shape,
                    px(2.),
                    tint(RAIL, opacity),
                    px(1.),
                    tint(accent, opacity),
                    BorderStyle::Solid,
                ));
                for x in [-6., 0., 6.] {
                    disc(window, p.add(V3(x, 0., 0.)), 1.5, tint(accent, opacity));
                }
            } else if atlas {
                let ring = if selected { 16. } else { radius + 3. };
                for (r, alpha) in [(ring + 7., 0.07), (ring + 2., 0.13), (radius + 2., 0.24)] {
                    disc(window, p, r, tint(accent, opacity * alpha));
                }
                window.paint_quad(quad(
                    rect(p.0 - ring, p.1 - ring, p.0 + ring, p.1 + ring),
                    px(ring),
                    transparent_black(),
                    px(1.),
                    tint(accent, opacity * 0.7),
                    BorderStyle::Solid,
                ));
                disc(window, p, radius, tint(accent, opacity));
                if node.pinned {
                    disc(window, p, 1.8, tint(BG, opacity));
                }
            } else {
                if !globe || style != GlobeStyle::Minimal {
                    disc(window, p, radius + 3., tint(accent, opacity * 0.19));
                }
                disc(window, p, radius, tint(accent, opacity));
                if node.count > 1 || node.pinned {
                    disc(window, p, radius - 2., tint(RAIL, opacity));
                }
            }
            hits.nodes.push(NodeHit {
                index: i,
                at: p,
                opacity,
                label: None,
            });
        }

        // Lane headings and endpoint labels must both avoid the rendered devices.
        let mut labels = Vec::with_capacity(hits.nodes.len() + 32);
        labels.extend(hits.nodes.iter().map(|hit| {
            let V3(x, y, _) = hit.at;
            if stage.weights[2] > 0.7 {
                return rect(x - 14., y - 9., x + 14., y + 9.);
            }
            let r = if highlighted(hit.index) { 9. } else { 6. };
            rect(x - r, y - r, x + r, y + r)
        }));
        if stage.weights[2] > 0. {
            for lane in &mesh.lanes {
                let top = stage.wire(V3(0.01, lane.top, 0.));
                let bottom = stage.wire(V3(0.99, lane.bottom, 0.));
                let area = rect(top.0, top.1, bottom.0, bottom.1).intersect(&stage.bounds);
                label(
                    window,
                    cx,
                    LabelAt::Heading(top.add(V3(6., 4., 0.))),
                    lane.label.clone(),
                    tint(DIM, stage.weights[2]),
                    area,
                    &mut labels,
                );
            }
        }
        if mesh.shelf && stage.weights[2] < 1. {
            label(
                window,
                cx,
                LabelAt::Heading(V3(f32::from(b.left()) + 6., f32::from(b.top()) + 7., 0.)),
                "OFF MAP".into(),
                tint(DIM, 1. - stage.weights[2]),
                shelf,
                &mut labels,
            );
        }
        let limit = labels.len() + if atlas { 12 } else { 32 };
        for selected in [true, false] {
            for hit in &mut hits.nodes {
                if highlighted(hit.index) != selected {
                    continue;
                }
                let node = &mesh.nodes[hit.index];
                if !selected && !node.pinned && labels.len() >= limit {
                    break;
                }
                let wire = stage.weights[2] >= 0.5;
                let place = if wire {
                    &mesh.wire[node.wire]
                } else {
                    &mesh.geo[node.geo]
                };
                let at = if wire || matches!(place.location, Some(Place::Shelf(_))) {
                    LabelAt::Below(hit.at)
                } else if atlas {
                    LabelAt::Callout(hit.at, selected)
                } else {
                    LabelAt::Beside(hit.at)
                };
                let callout = matches!(at, LabelAt::Callout(..));
                let text = if callout {
                    place
                        .label
                        .split_once(" · ")
                        .map_or_else(|| place.label.clone(), |(name, _)| SharedString::from(name))
                } else {
                    place.label.clone()
                };
                hit.label = label(
                    window,
                    cx,
                    at,
                    text,
                    tint(
                        if !selected {
                            TEXT
                        } else if callout {
                            BG
                        } else {
                            chosen
                        },
                        hit.opacity,
                    ),
                    if callout { stage.area } else { stage.bounds },
                    &mut labels,
                );
            }
        }
    }
}

impl Geo {
    fn group(&self, host: &HostKey, mode: Mode) -> Group {
        match mode {
            Mode::Wire => Group::Wire(host.domain.clone(), subnet(host.ip)),
            _ => Group::Geographic(Region::of(
                host,
                &self.locations[&host.ip],
                self.by_asn,
                self.by_city(mode),
            )),
        }
    }

    fn highlighted(&self, mesh: &Mesh) -> (Option<usize>, Option<usize>) {
        match &self.selected {
            Some(Selection::Node(host)) => (mesh.members.get(host).copied(), None),
            Some(Selection::Edge { hosts: (a, b), .. }) => (None, mesh.edge_index(a, b)),
            None => (None, None),
        }
    }

    fn selected_group(&self, mode: Mode, grouped: bool) -> Option<(Group, bool)> {
        let Some(Selection::Node(host)) = &self.selected else {
            return None;
        };
        if !grouped || self.pins.contains(host) || !self.mesh.members.contains_key(host) {
            return None;
        }
        let group = self.group(host, mode);
        let expanded = self.expanded.contains(&group);
        Some((group, expanded))
    }

    fn session(&self, edge: usize, packet: Option<&Packet>) -> (u64, bool) {
        let from_packet = matches!(
            self.selected,
            Some(Selection::Edge {
                from_packet: true,
                ..
            })
        );
        if let Some(packet) = packet
            && let Some((a, b)) = hosts(packet)
            && self.mesh.edge_index(&a, &b) == Some(edge)
        {
            return (packet.frame.id, !from_packet);
        }
        (self.mesh.edges[edge].frame, true)
    }

    fn toggle_group(&mut self, group: Group) {
        if !self.expanded.remove(&group) {
            self.expanded.insert(group);
        }
        self.mesh_key = None;
    }

    fn fit(&mut self, mode: Mode) {
        let mut fit = Camera::default();
        if mode == Mode::Globe && self.graph.has_location {
            let mesh = &self.mesh;
            let (node_selected, edge_selected) = self.highlighted(mesh);
            let location = |i: usize| match mesh.geo[mesh.nodes[i].geo].location {
                Some(Place::Located(c, _)) => Some(c),
                _ => None,
            };
            let center = edge_selected
                .and_then(|i| {
                    let edge = &mesh.edges[i];
                    match (location(edge.a), location(edge.b)) {
                        (Some(a), Some(b)) => Some(Coord::from_sphere(great_circle(
                            a.sphere(),
                            b.sphere(),
                            0.5,
                        ))),
                        (a, b) => a.or(b),
                    }
                })
                .or_else(|| node_selected.and_then(location))
                .or_else(|| mesh.node_order.iter().copied().find_map(location));
            if let Some(c) = center {
                fit.yaw = c.lon.to_radians();
                fit.pitch = c.lat.to_radians().clamp(-1.55, 1.55);
                self.framed = true;
            }
        }
        self.inertia = None;
        self.camera[mode as usize] = fit;
    }

    fn zoom(&mut self, mode: Mode, factor: f32, at: Option<Point<Pixels>>) {
        let camera = &mut self.camera[mode as usize];
        let previous = camera.zoom;
        camera.zoom = (previous * factor).clamp(0.65, 12.);
        if let Some(anchor) = at
            && let Some(bounds) = self.hits.borrow().bounds
        {
            let center = bounds.center();
            let pivot = V3(
                (anchor.x - center.x).into(),
                (anchor.y - center.y).into(),
                0.,
            );
            camera.pan = pivot.lerp(camera.pan, camera.zoom / previous);
        }
    }

    fn pan_or_rotate(&mut self, mode: Mode, dx: f32, dy: f32, shift: bool) {
        let camera = &mut self.camera[mode as usize];
        let zoom = camera.zoom.max(1.);
        let sensitivity = 1. / zoom.sqrt();
        if mode == Mode::Globe && !shift {
            // The same angle covers more screen pixels as the globe grows.
            let radians = 0.009 * sensitivity / zoom;
            camera.yaw = (camera.yaw - dx * radians).rem_euclid(TAU);
            camera.pitch = (camera.pitch + dy * radians).clamp(-1.55, 1.55);
        } else {
            camera.pan = camera.pan.add(V3(dx, dy, 0.).scale(sensitivity));
        }
    }

    fn choose(&mut self, hit: Hit) -> u64 {
        self.session_page = None;
        let frame = match hit {
            Hit::Node(i) => {
                let node = &self.mesh.nodes[i];
                self.selected = Some(Selection::Node(node.host.clone()));
                node.traffic.frame
            }
            Hit::Edge(i) => {
                let edge = &self.mesh.edges[i];
                self.selected = Some(Selection::Edge {
                    hosts: edge.representative.clone(),
                    from_packet: false,
                });
                edge.frame
            }
        };
        self.picked_frame = Some(frame);
        frame
    }

    fn cycle(&self, previous: bool, edges: bool) -> Option<Hit> {
        let hits = self.hits.borrow();
        let (node, edge) = self.highlighted(&self.mesh);
        let selected = if edges { edge } else { node };
        // Paint puts the selection last; use mesh indices to cycle the same visible hits.
        let key = |&i: &usize| {
            (
                selected.is_some_and(|s| if previous { i >= s } else { i <= s }),
                if previous { usize::MAX - i } else { i },
            )
        };
        if edges {
            hits.edges
                .iter()
                .map(|h| h.index)
                .min_by_key(key)
                .map(Hit::Edge)
        } else {
            hits.nodes
                .iter()
                .map(|h| h.index)
                .min_by_key(key)
                .map(Hit::Node)
        }
    }
}

impl AppView {
    fn geo_visible_packet(&self) -> Option<&Packet> {
        self.current().filter(|p| {
            self.visible
                .binary_search_by_key(&p.frame.id, |&i| self.packets[i].frame.id)
                .is_ok()
        })
    }

    fn geo_open_selection(&mut self, mode: Mode, grouped: bool, cx: &mut Context<Self>) {
        if let Some((group, _)) = self.geo.selected_group(mode, grouped) {
            self.geo.toggle_group(group);
            cx.notify();
        } else if let (_, Some(edge)) = self.geo.highlighted(&self.geo.mesh) {
            let (frame, _) = self.geo.session(edge, self.geo_visible_packet());
            self.focus_in(Scope::Session(frame), View::Packets, cx);
        }
    }

    fn geo_regions(&self, window: &Window, cx: &Context<Self>) -> Stateful<Div> {
        let row = ui_px(22.).to_pixels(window.rem_size());
        let count = self.geo.regions.len();
        let rows = (f32::from(window.viewport_size().height) * 0.11 / f32::from(row))
            .floor()
            .clamp(1., count.min(5) as f32);
        let list = &self.geo.regions_scroll;
        let scroll = list.0.borrow().base_handle.clone();
        let wide = window.viewport_size().width >= ui_px(760.).to_pixels(window.rem_size());
        div()
            .id("geo-region-list")
            .role(Role::List)
            .tab_index(0)
            .aria_label("Top regions by endpoint bytes")
            .aria_description("Use the arrow keys, Page Up, Page Down, Home or End to scroll.")
            .focus_visible(|s| s.border_color(rgb(ACCENT)))
            .flex()
            .flex_shrink_0()
            .h(row * rows + px(1.))
            .px_3()
            .border_b_1()
            .border_color(rgb(BORDER))
            .text_xs()
            .on_key_down(cx.listener(move |_, event: &KeyDownEvent, _, cx| {
                let y = scroll.offset().y;
                let page = scroll.bounds().size.height;
                let end = -scroll.max_offset().y;
                let offset = match event.keystroke.key.as_str() {
                    "up" => y + row,
                    "down" => y - row,
                    "pageup" => y + page,
                    "pagedown" => y - page,
                    "home" => px(0.),
                    "end" => end,
                    _ => return,
                };
                scroll.set_offset(point(px(0.), offset.clamp(end, px(0.))));
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                uniform_list(
                    "geo-region-rows",
                    count,
                    cx.processor(move |this, range: std::ops::Range<usize>, _, _| {
                        range
                            .map(|i| {
                                let (name, bytes) = &this.geo.regions[i];
                                let share = *bytes as f32 / this.geo.region_total;
                                div()
                                    .id(("geo-region", i))
                                    .role(Role::ListItem)
                                    .aria_position_in_set(i + 1)
                                    .aria_size_of_set(this.geo.regions.len())
                                    .flex()
                                    .w_full()
                                    .items_center()
                                    .h(row)
                                    .gap_2()
                                    .child(div().flex_1().min_w_0().truncate().child(name.clone()))
                                    .when(wide, |item| {
                                        item.child(
                                            div()
                                                .flex_none()
                                                .w(ui_px(64.))
                                                .h(px(4.))
                                                .bg(rgb(CONTROL))
                                                .child(
                                                    div()
                                                        .h_full()
                                                        .w(relative(share))
                                                        .bg(rgb(ACCENT)),
                                                ),
                                        )
                                    })
                                    .child(
                                        div()
                                            .flex_none()
                                            .w(ui_px(46.))
                                            .text_right()
                                            .child(format!("{:.1}%", share * 100.)),
                                    )
                            })
                            .collect()
                    }),
                )
                .track_scroll(list)
                .flex_1()
                .min_h_0()
                .min_w_0(),
            )
    }

    pub fn geography(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let requested = match self.view {
            View::Globe => Mode::Globe,
            View::Wiremap => Mode::Wire,
            _ => Mode::Map,
        };
        let now = Instant::now();
        let motion = self.motion && !cx.reduce_motion() && window.is_visible();
        if self.geo.picked_frame != self.selected {
            self.geo.session_page = None;
            self.geo.selected = self.current().and_then(hosts).map(|hosts| Selection::Edge {
                hosts,
                from_packet: true,
            });
            self.geo.picked_frame = self.selected;
        }
        let geo = &mut self.geo;
        geo.rebuild(self.revision, &self.packets, &self.visible, now);
        let (mode, grouped) = geo.layout(requested);
        let title = match mode {
            Mode::Map => "Map",
            Mode::Globe => "Globe",
            Mode::Wire => "Wiremap",
        };
        if mode != Mode::Globe || !motion {
            geo.inertia = None;
        } else if geo.drag.is_none()
            && let Some((last, velocity)) = geo.inertia
        {
            let dt = now.duration_since(last).as_secs_f32();
            let decay = (-6.5 * dt).exp();
            let d = velocity.scale((1. - decay) / 6.5);
            geo.pan_or_rotate(mode, d.0, d.1, false);
            geo.inertia =
                (velocity.distance(V3::ZERO) * decay > 5.).then_some((now, velocity.scale(decay)));
            window.request_animation_frame();
        }
        let weights = geo.weights(mode, motion, now);
        let mesh = geo.mesh(weights, mode, grouped);
        let (node_selected, edge_selected) = geo.highlighted(&mesh);
        // Frame the observed pair on first entry; later snapshots never turn the globe.
        if mode == Mode::Globe && !geo.framed && geo.graph.has_location {
            if geo.camera[1] == Camera::default() {
                geo.fit(mode);
            }
            geo.framed = true;
        }
        let motion_time = motion.then_some(now);
        if geo.transition.is_some() {
            window.request_animation_frame();
        }
        let camera = geo.camera;
        let hits = geo.hits.clone();
        let style = if weights[1] > 0. {
            self.layout.globe_style
        } else {
            GlobeStyle::Minimal
        };
        let projection = Projection {
            camera,
            weights,
            style,
            shelf: mesh.shelf,
        };
        if geo
            .ground
            .as_ref()
            .is_none_or(|ground| ground.read(cx).projection != projection)
        {
            geo.ground = Some(cx.new(|_| Ground {
                projection,
                terrain: geo.terrain.clone(),
            }));
        }
        let ground = geo
            .ground
            .as_ref()
            .unwrap()
            .clone()
            .cached(StyleRefinement::default().size_full());
        let scene = mesh.clone();
        let handle = geo
            .focus
            .get_or_insert_with(|| cx.focus_handle().tab_stop(true))
            .clone();
        let focus_on_down = handle.clone();
        let surface = div()
            .id("geo-surface")
            .track_focus(&handle)
            .aria_label(format!("{title} traffic visualization"))
            .aria_description("Arrow keys pan or rotate. Plus and minus zoom. N cycles devices, E cycles links. Shift reverses direction. Enter expands a group or opens the selected session.")
            .relative().flex().flex_1().min_h_0().min_w_0().overflow_hidden()
            .child(ground)
            .child(canvas(|_, _, _| (), move |bounds, (), window, cx| {
                let mut hits = hits.borrow_mut();
                if bounds.size.width <= px(0.) || bounds.size.height <= px(0.) {
                    hits.clear();
                    return;
                }
                let stage = Stage::new(bounds, camera, weights, scene.shelf);
                Scene { stage, mesh: &scene, style, node_selected, edge_selected, motion_time }
                    .paint(&mut hits, window, cx);
            }).absolute().top_0().left_0().size_full())
            .on_mouse_down(MouseButton::Left, cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                focus_on_down.focus(window, cx);
                 let geo=&mut this.geo;
                 geo.inertia=None;
                 let node=match geo.hits.borrow().at(event.position) {
                     Some(Hit::Node(i)) if mode==Mode::Wire && geo.mesh.nodes[i].count==1 => Some(geo.mesh.nodes[i].host.clone()),
                     _=>None,
                 };
                 geo.drag = Some(Drag { start: event.position, previous: event.position, moved: false, node, last:Instant::now() });
            }))
            .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, cx| {
                if !event.dragging() { return; }
                let Some(drag) = &mut this.geo.drag else { return; };
                let distance = event.position - drag.start;
                if !drag.moved && f32::from(distance.x).hypot(distance.y.into()) < 4. { return; }
                drag.moved = true;
                let delta = event.position - drag.previous;
                drag.previous = event.position;
                 let now=Instant::now();
                 let elapsed=now.duration_since(drag.last).as_secs_f32().max(0.008);
                 drag.last=now;
                 if let Some(key)=&drag.node && let Some(bounds)=this.geo.hits.borrow().bounds {
                     let cam=this.geo.camera[2];
                     let center=bounds.center();
                     let position=V3(
                         0.5+(f32::from(event.position.x-center.x)-cam.pan.0)/(f32::from(bounds.size.width)*0.91*cam.zoom),
                         0.5+(f32::from(event.position.y-center.y)-cam.pan.1)/(f32::from(bounds.size.height)*0.87*cam.zoom),0.);
                     this.geo.pins.insert(key.clone());
                     this.geo.positions.insert(key.clone(),position);
                     this.geo.mesh_key=None;
                 } else {
                     this.geo.inertia = (mode == Mode::Globe && !event.modifiers.shift)
                         .then(|| (now, V3(delta.x.into(), delta.y.into(), 0.).scale(1. / elapsed)));
                     this.geo.pan_or_rotate(mode, delta.x.into(), delta.y.into(), event.modifiers.shift);
                 }
                cx.notify();
            }))
            .on_mouse_up_out(MouseButton::Left, cx.listener(|this, _: &MouseUpEvent, _, _| {
                this.geo.drag = None;
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(move |this, event: &MouseUpEvent, _, cx| {
                 if let Some(drag)=this.geo.drag.take() {
                     if drag.moved {
                         if drag.last.elapsed().as_millis()>80 {this.geo.inertia=None;}
                         cx.notify();
                         return;
                     }
                 } else {return;}
                let hit = this.geo.hits.borrow().at(event.position);
                if let Some(hit) = hit {
                    let frame = this.geo.choose(hit);
                    this.pick(frame, cx);
                    if event.click_count == 2 {
                        this.geo_open_selection(mode, grouped, cx);
                    }
                } else {
                    this.geo.selected = None;
                    this.geo.picked_frame = None;
                    this.selected = None;
                }
                cx.notify();
            }))
            .on_scroll(cx.listener(move |this, event: &ScrollEvent, _, cx| {
                let delta = match event.delta {
                    ScrollDelta::Pixels(p) => f32::from(p.y) * 0.008,
                    ScrollDelta::Lines(p) => p.y * 0.12,
                };
                if delta.abs() > f32::EPSILON {
                    this.geo.zoom(mode, delta.clamp(-1., 1.).exp(), Some(event.position));
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .on_pinch(cx.listener(move |this, event: &PinchEvent, _, cx| {
                this.geo.zoom(mode, 1. + event.delta.clamp(-0.6, 0.6), Some(event.position));
                cx.stop_propagation();
                cx.notify();
            }))
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, _, cx| {
                match event.keystroke.key.as_str() {
                    "up" => this.geo.pan_or_rotate(mode, 0., 30., event.keystroke.modifiers.shift),
                    "down" => this.geo.pan_or_rotate(mode, 0., -30., event.keystroke.modifiers.shift),
                    "left" => this.geo.pan_or_rotate(mode, 30., 0., event.keystroke.modifiers.shift),
                    "right" => this.geo.pan_or_rotate(mode, -30., 0., event.keystroke.modifiers.shift),
                    "+" | "=" => this.geo.zoom(mode, 1.22, None),
                    "-" => this.geo.zoom(mode, 1. / 1.22, None),
                    "0" => this.geo.fit(mode),
                    "escape" => {
                        this.geo.selected = None;
                        this.geo.picked_frame = None;
                        this.selected = None;
                    }
                    "enter" => this.geo_open_selection(mode, grouped, cx),
                    key @ ("n" | "N" | "e" | "E") => {
                        if let Some(hit) = this.geo.cycle(
                            event.keystroke.modifiers.shift,
                            key.eq_ignore_ascii_case("e"),
                        ) {
                            let frame = this.geo.choose(hit);
                            this.pick(frame, cx);
                        }
                    }
                    _ => return,
                }
                cx.stop_propagation();
                cx.notify();
            }));

        let has_regions = mode == Mode::Globe && !self.geo.regions.is_empty();
        let show_regions = has_regions && self.geo.show_regions;
        let compact = window.viewport_size().width < ui_px(960.).to_pixels(window.rem_size())
            || window.viewport_size().height < ui_px(580.).to_pixels(window.rem_size());
        let toolbar = div()
            .id("geo-tools")
            .overflow_x_scroll()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .px_3()
            .py_1()
            .border_b_1()
            .border_color(rgb(BORDER))
            .when(!compact, |bar| {
                bar.child(
                    crate::theme::heading(if mode == Mode::Globe {
                        "Traffic atlas"
                    } else {
                        title
                    })
                    .flex_none(),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_xs()
                        .text_color(rgb(DIM))
                        .child(format!(
                            "{} endpoints · {} links",
                            self.geo.graph.hosts.len(),
                            mesh.edges.len()
                        )),
                )
            })
            .when(self.geo.readers.1.is_some() && mode != Mode::Wire, |bar| {
                bar.child(
                    button(
                        "geo-asn",
                        if self.geo.by_asn { "ASN" } else { "Regions" },
                        self.geo.by_asn,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.geo.by_asn = !this.geo.by_asn;
                        this.geo.mesh_key = None;
                        cx.notify();
                    })),
                )
            })
            .child(
                button(
                    "geo-group",
                    match self.geo.grouped {
                        None if !grouped => "Auto: IP",
                        None if mode == Mode::Wire => "Auto: subnet",
                        None if self.geo.by_asn => "Auto: ASN",
                        None if self.geo.by_city(mode) => "Auto: city",
                        None => "Auto: region",
                        Some(true) => "Group: on",
                        Some(false) => "Group: off",
                    },
                    grouped,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.geo.grouped = match this.geo.grouped {
                        None => Some(true),
                        Some(true) => Some(false),
                        Some(false) => None,
                    };
                    cx.notify();
                })),
            )
            .when(has_regions, |bar| {
                let text = if show_regions {
                    if compact { "Hide top" } else { "Hide regions" }
                } else {
                    if compact { "Top" } else { "Top regions" }
                };
                bar.child(
                    button("geo-regions", text, show_regions)
                        .aria_label("Top regions by endpoint bytes")
                        .aria_expanded(show_regions)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.geo.show_regions = !this.geo.show_regions;
                            cx.notify();
                        })),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .flex_shrink_0()
                    .child(button("geo-fit", "Fit", false).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.geo.fit(mode);
                            cx.notify();
                        },
                    )))
                    .child(button("geo-minus", "−", false).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.geo.zoom(mode, 1. / 1.22, None);
                            cx.notify();
                        },
                    )))
                    .child(
                        div()
                            .text_color(rgb(DIM))
                            .child(format!("{:.0}%", camera[mode as usize].zoom * 100.)),
                    )
                    .child(button("geo-plus", "+", false).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.geo.zoom(mode, 1.22, None);
                            cx.notify();
                        },
                    ))),
            );

        let selection = div()
            .id("geo-selection")
            .overflow_x_scroll()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .min_w_0()
            .px_3()
            .py_1()
            .border_t_1()
            .border_color(rgb(BORDER));
        let selection = if let Some(i) = node_selected
            && let Some(Selection::Node(host)) = &self.geo.selected
        {
            let node = &mesh.nodes[i];
            let host = host.clone();
            let pinned = self.geo.pins.contains(&host);
            let name = if mode == Mode::Wire {
                &mesh.wire[node.wire].label
            } else {
                &mesh.geo[node.geo].label
            };
            let details = if node.count == 1 {
                let asn = self.geo.locations[&host.ip]
                    .asn
                    .map_or_else(String::new, |number| format!(" · AS{number}"));
                format!("{} · {}{asn}", host.domain.label(), node.traffic.label())
            } else {
                node.traffic.label()
            };
            let mut row = selection
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .text_color(rgb(ACCENT))
                        .child(name.clone()),
                )
                .child(div().flex_1());
            if let Some((_, expanded)) = self.geo.selected_group(mode, grouped) {
                row = row.child(
                    button(
                        "geo-expand",
                        if expanded {
                            if compact {
                                "Collapse"
                            } else {
                                "Collapse group"
                            }
                        } else {
                            if compact { "Expand" } else { "Expand group" }
                        },
                        expanded,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.geo_open_selection(mode, grouped, cx);
                    })),
                );
            }
            if node.count == 1 {
                let pin = host.clone();
                row = row.child(
                    button(
                        "geo-pin",
                        if pinned { "Unpin host" } else { "Pin host" },
                        pinned,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !this.geo.pins.remove(&pin) {
                            this.geo.pins.insert(pin.clone());
                        } else {
                            this.geo.positions.remove(&pin);
                        }
                        this.geo.mesh_key = None;
                        cx.notify();
                    })),
                );
                row = row.child(
                    button(
                        "geo-host",
                        if compact {
                            "Packets"
                        } else {
                            "Show host packets"
                        },
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.focus_in(Scope::Host(host.ip), View::Packets, cx);
                    })),
                );
            }
            row.child(
                div()
                    .flex_none()
                    .whitespace_nowrap()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(details),
            )
        } else if let Some(i) = edge_selected {
            let edge = &mesh.edges[i];
            let caption = |index: usize| {
                let node = &mesh.nodes[index];
                if mode == Mode::Wire {
                    &mesh.wire[node.wire].label
                } else {
                    &mesh.geo[node.geo].label
                }
            };
            let (_, example) = self.geo.session(i, self.geo_visible_packet());
            selection
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .text_color(rgb(ACCENT))
                        .child(format!("{} → {}", caption(edge.a), caption(edge.b))),
                )
                .child(div().flex_1())
                .child(
                    button(
                        "geo-session",
                        if example {
                            if compact {
                                "Example session"
                            } else {
                                "Open example session"
                            }
                        } else {
                            "Open session"
                        },
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.geo_open_selection(mode, grouped, cx);
                    })),
                )
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(rgb(DIM))
                        .child(edge.traffic.label()),
                )
        } else {
            selection.child(div().flex_none().whitespace_nowrap().text_xs().text_color(rgb(DIM)).child(if mode == Mode::Globe {
                "Drag to rotate · Shift-drag to pan · Scroll to zoom · Select a node or traffic link"
            } else {
                "Drag to pan · Scroll to zoom · Select a node or traffic link"
            }))
        };

        let mut graph_area = div()
            .relative()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .bg(rgb(BG))
            .child(surface);
        if mesh.nodes.is_empty() {
            graph_area = graph_area.child(
                div()
                    .absolute()
                    .left_3()
                    .top_3()
                    .p_2()
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(PANEL))
                    .child("No IP endpoints in the current packet window"),
            );
        }
        let hidden_nodes = mesh.nodes.len().saturating_sub(MAX_NODES);
        let hidden_edges = mesh.edges.len().saturating_sub(MAX_EDGES);
        let skipped = self.geo.graph.skipped;
        let note = if requested != mode {
            "No geographic locations in this view · Showing logical connections by interface"
        } else if mode == Mode::Wire {
            "Logical links only · arrows show direction"
        } else if self.geo.readers.0.is_none() {
            "Natural Earth · Country estimates by DB-IP.com · Arcs are not routes"
        } else {
            "Natural Earth · Local MMDB + DB-IP.com estimates · Arcs are not routes"
        };
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .bg(rgb(PANEL))
            .text_color(rgb(TEXT))
            .text_sm()
            .child(toolbar)
            .when(show_regions, |area| {
                area.child(self.geo_regions(window, cx))
            })
            .child(graph_area)
            .child(selection)
            .child(
                div()
                    .id("geo-attribution")
                    .overflow_x_scroll()
                    .flex()
                    .flex_none()
                    .whitespace_nowrap()
                    .gap_x_3()
                    .px_3()
                    .pb_1()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(div().flex_none().child(note))
                    .when(hidden_nodes > 0 || hidden_edges > 0, |row| {
                        row.child(format!(
                            "{hidden_nodes} nodes / {hidden_edges} links omitted from drawing"
                        ))
                    })
                    .when(skipped > 0, |row| {
                        row.child(format!("{skipped} frames without IP endpoints"))
                    }),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;

    #[test]
    fn opening_a_link_uses_the_picked_session_or_a_matching_example() {
        let packets = [
            (1, 49001, 2, 1),
            (20, 49002, 2, 1),
            (21, 49003, 3, 1),
            (22, 49004, 2, 2),
        ]
        .map(|(id, port, dst, host)| {
            let mut p = Packet::default();
            p.frame.id = id;
            p.frame.original_len = 100;
            p.parsed.src = Some(IpAddr::from([10, 0, 1, host]));
            p.parsed.dst = Some(IpAddr::from([10, 0, dst, host]));
            p.parsed.protocol = pktbite::model::Protocol::Udp;
            p.parsed.src_port = Some(port);
            p.parsed.dst_port = Some(5300);
            p.analysis.session = id;
            Arc::new(p)
        });
        let mut geo = Geo::default();
        let mode = Mode::Wire;
        geo.rebuild(1, &packets, &[0, 1, 2, 3], Instant::now());
        for grouped in [false, true] {
            let mesh = geo.mesh(mode.weight(), mode, grouped);
            geo.selected = Some(Selection::Edge {
                hosts: hosts(&packets[0]).unwrap(),
                from_packet: true,
            });
            let edge = geo.highlighted(&mesh).1.unwrap();
            assert_eq!(geo.session(edge, Some(&packets[0])), (1, false));
            assert_eq!(geo.session(edge, None), (20, true));
            assert_eq!(geo.session(edge, Some(&packets[2])), (20, true));
            let same_group = if grouped { (22, false) } else { (20, true) };
            assert_eq!(geo.session(edge, Some(&packets[3])), same_group);

            assert_eq!(geo.choose(Hit::Edge(edge)), 20);
            assert_eq!(geo.session(edge, Some(&packets[1])), (20, true));
        }
    }

    #[test]
    fn cycling_wraps_all_visible_nodes_and_edges_despite_selected_last() {
        let packets = (2..=6)
            .map(|dst| {
                let mut p = Packet::default();
                p.frame.id = u64::from(dst);
                p.parsed.src = Some(IpAddr::from([10, 0, 0, 1]));
                p.parsed.dst = Some(IpAddr::from([10, 0, 0, dst]));
                Arc::new(p)
            })
            .collect::<Vec<_>>();
        let mut geo = Geo::default();
        let mode = Mode::Wire;
        geo.rebuild(1, &packets, &[0, 1, 2, 3, 4], Instant::now());
        let mesh = geo.mesh(mode.weight(), mode, false);
        for edges in [false, true] {
            for (reverse, expected) in [(false, [0, 2, 3, 0]), (true, [3, 2, 0, 3])] {
                geo.selected = None;
                for index in expected {
                    let (node, edge) = geo.highlighted(&mesh);
                    // Emulate the paint cap and one hit hidden by the horizon or viewport.
                    let mut hits = geo.hits.borrow_mut();
                    hits.clear();
                    if edges {
                        hits.edges.extend(
                            ordered(&mesh.edge_order, edge, 4)
                                .filter(|&i| i != 1)
                                .map(|index| EdgeHit {
                                    index,
                                    segments: [(None, None); SAMPLES - 1],
                                }),
                        );
                    } else {
                        hits.nodes.extend(
                            ordered(&mesh.node_order, node, 4)
                                .filter(|&i| i != 1)
                                .map(|index| NodeHit {
                                    index,
                                    at: V3::ZERO,
                                    opacity: 1.,
                                    label: None,
                                }),
                        );
                    }
                    drop(hits);
                    let hit = geo.cycle(reverse, edges);
                    assert_eq!(
                        hit,
                        Some(if edges {
                            Hit::Edge(index)
                        } else {
                            Hit::Node(index)
                        })
                    );
                    geo.choose(hit.unwrap());
                }
            }
        }
    }

    #[test]
    fn nearby_labels_use_measured_space_without_overlapping_or_clipping() {
        let area = rect(0., 0., 240., 68.);
        let at = LabelAt::Beside(V3(220., 34., 0.));
        let size = size(px(136.), px(22.));
        let first = at.place(size, area, &[]).unwrap();
        assert!(first.right() < px(220.));
        let second = at.place(size, area, &[first]).unwrap();
        assert!(!first.intersects(&second));
        assert!(second.left() >= area.left() && second.right() <= area.right());
        assert!(at.place(size, area, &[area]).is_none());
        let title = LabelAt::Heading(V3(6., 4., 0.));
        let device = rect(55., 6., 83., 24.);
        let moved = title.place(size, area, &[device]).unwrap();
        assert!(moved.left() > device.right());
        assert!(
            title
                .place(size, rect(0., 0., 166., 68.), &[device])
                .is_none()
        );
        assert!(
            LabelAt::Below(V3(10., 62., 0.))
                .place(size, area, &[])
                .unwrap()
                .bottom()
                < px(62.)
        );
    }

    #[test]
    fn fitted_globe_keeps_polar_routes_inside_the_canvas() {
        let camera = Camera {
            yaw: 0.,
            pitch: 0.,
            ..Default::default()
        };
        let stage = Stage::new(
            rect(0., 0., 800., 400.),
            [camera; 3],
            Mode::Globe.weight(),
            false,
        );
        let ends = [0., 180.].map(|lon| {
            let geo = Place::Located(Coord { lon, lat: 35. }, V3::ZERO);
            Anchor {
                geo,
                points: stage.projections(geo, V3::ZERO),
            }
        });
        for returning in [false, true] {
            let arc = Route { ends, returning };
            for i in 0..=40 {
                let (point, _, _) = arc.sample(stage, stage.rotation(), i as f32 / 40.);
                assert!(stage.area.contains(&point.point()), "{i}: {point:?}");
            }
        }
    }

    #[test]
    fn dateline_arc_takes_short_path_and_antipodes_stay_on_sphere() {
        assert_eq!(angle_delta(179., -179., 360.), 2.);
        let a = Coord { lon: 0., lat: 0. }.sphere();
        let b = Coord { lon: 180., lat: 0. }.sphere();
        let mid = great_circle(a, b, 0.5);
        assert!(a.dot(mid).abs() < 1e-5);
        assert!((mid.dot(mid) - 1.).abs() < 1e-5);
    }

    #[test]
    fn interrupted_morph_starts_at_displayed_weights() {
        use std::time::Duration;
        let start = Instant::now();
        let now = start + Duration::from_millis(200);
        let mut geo = Geo::default();
        assert_eq!(geo.weights(Mode::Map, true, start), [1., 0., 0.]);
        geo.weights(Mode::Globe, true, start);
        let shown = geo.weights(Mode::Globe, true, now);
        assert!(shown[0] > 0. && shown[1] > 0.);
        assert_eq!(geo.weights(Mode::Wire, true, now), shown);
        assert_eq!(geo.weights(Mode::Wire, false, now), [0., 0., 1.]);
    }

    #[test]
    fn offline_map_locates_public_ips_and_keeps_private_addresses_off_map() {
        // Anycast address families can map to different countries in the DB-IP snapshot.
        for (ip, country) in [
            ("8.8.8.8", "US"),
            ("::ffff:8.8.8.8", "US"),
            ("2001:4860:4860::8888", "CA"),
            ("2001:220::1", "KR"),
            ("202.156.1.8", "SG"),
        ] {
            let location = locate(ip.parse().unwrap(), None, None);
            assert_eq!(location.coord, Some(world().centers[country]), "{ip}");
        }
        for ip in ["10.0.0.1", "::ffff:192.168.1.2", "203.0.113.1", "fd00::1"] {
            assert!(locate(ip.parse().unwrap(), None, None).coord.is_none());
        }
    }

    #[test]
    fn busy_links_finish_each_flight_and_quiet_links_fade_independently() {
        use std::time::Duration;
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let packets = [2, 3, 2, 1, 2, 2]
            .into_iter()
            .enumerate()
            .map(|(i, dst)| {
                let mut p = Packet::default();
                p.frame.id = i as u64 + 1;
                p.parsed.src = Some(IpAddr::from([10, 0, 0, 9]));
                p.parsed.dst = Some(IpAddr::from([10, 0, 0, dst]));
                Arc::new(p)
            })
            .collect::<Vec<_>>();
        let mut geo = Geo::default();
        let mut update = |count: usize, ms| {
            geo.rebuild(
                count as u64,
                &packets,
                &(0..count).collect::<Vec<_>>(),
                at(ms),
            );
            geo.mesh(Mode::Wire.weight(), Mode::Wire, false)
        };
        let flights = |mesh: &Mesh, packet: usize, ms| {
            let (a, b) = hosts(&packets[packet]).unwrap();
            mesh.edges[mesh.edge_index(&a, &b).unwrap()]
                .flights
                .sample(at(ms))
                .collect::<Vec<_>>()
        };
        update(2, 0);
        let mesh = update(3, 800);
        assert_eq!(flights(&mesh, 0, 800), [(0.5, 1.)]);
        // A new, earlier-sorting peer must not move existing markers back to the source.
        let mesh = update(4, 1050);
        assert_eq!(flights(&mesh, 0, 1200), [(0.75, 1.)]);
        let mesh = update(5, 1200);
        let busy = flights(&mesh, 0, 1600);
        assert_eq!(busy.len(), 2);
        assert_eq!(busy[0], (0.25, 1.));
        assert_eq!(busy[1].0, 1.);
        let quiet = flights(&mesh, 1, 1800);
        assert_eq!(quiet[0].0, 1.);
        assert!((quiet[0].1 - 0.5).abs() < 0.001);
        let mesh = update(6, 2400);
        assert!(flights(&mesh, 1, 2400).is_empty());
        assert_eq!(flights(&mesh, 0, 2400), [(0., 1.), (0.75, 1.)]);
        assert!(flights(&mesh, 0, 4400).is_empty());
    }

    #[test]
    fn marker_reaches_the_end_without_crossing_a_projection_gap() {
        let mut hit = EdgeHit {
            index: 0,
            segments: [(None, None); SAMPLES - 1],
        };
        let direction = V3(1., 0., 0.);
        let end = V3(320., 12., 0.);
        hit.segments[SAMPLES - 2] = (Some(V3(310., 12., 0.)), Some(end));
        assert_eq!(hit.marker(0.5), None);
        assert_eq!(hit.marker(1.), Some((end, direction)));
    }

    #[test]
    fn local_peers_remain_distinct_and_public_traffic_restores_the_map() {
        let packets = ["192.168.1.2", "168.126.63.1"].map(|dst| {
            let mut p = Packet::default();
            p.parsed.src = Some("192.168.1.1".parse().unwrap());
            p.parsed.dst = Some(dst.parse().unwrap());
            Arc::new(p)
        });
        let mut geo = Geo::default();
        geo.rebuild(1, &packets, &[0], Instant::now());
        let (mode, grouped) = geo.layout(Mode::Map);
        assert_eq!(mode, Mode::Wire);
        assert_eq!(geo.layout(Mode::Globe), (mode, grouped));
        let mesh = geo.mesh(mode.weight(), mode, grouped);
        assert_ne!(mesh.edges[0].a, mesh.edges[0].b);

        geo.rebuild(2, &packets, &[1], Instant::now());
        let (mode, grouped) = geo.layout(Mode::Map);
        assert_eq!(mode, Mode::Map);
        let mesh = geo.mesh(mode.weight(), mode, grouped);
        let stage = Stage::new(
            rect(0., 0., 800., 400.),
            geo.camera,
            mode.weight(),
            mesh.shelf,
        );
        let [local, remote] = [mesh.edges[0].a, mesh.edges[0].b].map(|i| {
            let place = mesh.geo[mesh.nodes[i].geo].location.unwrap();
            stage.projections(place, V3::ZERO)[0]
        });
        assert!(local.0 < f32::from(stage.area.left()));
        assert_eq!(local.1, 200.);
        assert!(remote.distance(stage.map(world().centers["KR"])) < 0.01);
        geo.rebuild(3, &packets, &[0], Instant::now());
        assert_eq!(geo.layout(Mode::Map).0, Mode::Wire);
    }

    #[test]
    fn fit_centers_a_dateline_pair_and_back_restores_camera_and_selection() {
        let mut packet = Packet::default();
        let mut geo = Geo::default();
        let [a, b] = [IpAddr::from([8, 8, 8, 8]), IpAddr::from([1, 1, 1, 1])];
        packet.parsed.src = Some(a);
        packet.parsed.dst = Some(b);
        for (ip, lon) in [(a, 170.), (b, -175.)] {
            geo.locations.insert(
                ip,
                Location {
                    coord: Some(Coord { lat: 0., lon }),
                    ..Default::default()
                },
            );
        }
        geo.rebuild(1, &[Arc::new(packet)], &[0], Instant::now());
        let mode = Mode::Globe;
        let mesh = geo.mesh(mode.weight(), mode, false);
        geo.choose(Hit::Edge(0));
        geo.fit(mode);
        assert!((geo.camera[1].yaw.to_degrees() - 177.5).abs() < 0.01);
        geo.zoom(mode, 1.34, None);
        let state = geo.bookmark();
        geo.pan_or_rotate(mode, 125., 100., false);
        geo.selected = None;
        geo.restore(state);
        assert_eq!(geo.highlighted(&mesh), (None, Some(0)));
        assert_eq!(geo.camera[1].zoom, 1.34);
        assert!((geo.camera[1].yaw.to_degrees() - 177.5).abs() < 0.01);
    }

    #[test]
    fn zoom_progressively_reduces_screen_motion_for_the_same_drag() {
        for (mode, shift) in [
            (Mode::Map, false),
            (Mode::Wire, false),
            (Mode::Globe, true),
            (Mode::Globe, false),
        ] {
            let mut geo = Geo::default();
            let position = |geo: &Geo| {
                let stage = Stage::new(rect(0., 0., 800., 400.), geo.camera, mode.weight(), false);
                let origin = Place::Located(Coord { lon: 0., lat: 0. }, V3::ZERO);
                stage.projections(origin, V3(0.5, 0.5, 0.))[mode as usize]
            };
            let mut previous = f32::INFINITY;
            for zoom in [1., 1.22, 2., 4., 8., 12.] {
                geo.fit(mode);
                geo.zoom(mode, zoom, None);
                let start = position(&geo);
                geo.pan_or_rotate(mode, 12., -9., shift);
                let end = position(&geo);
                let distance = start.distance(end);
                assert!(end.0 > start.0 && end.1 < start.1);
                assert!(distance < previous, "{mode:?} shift={shift} zoom={zoom}");
                previous = distance;
            }
            geo.fit(mode);
            geo.pan_or_rotate(mode, 12., -9., true);
            assert_eq!(geo.camera[mode as usize].pan, V3(12., -9., 0.));
        }
    }

    #[test]
    fn zoom_separates_cities_then_individual_hosts() {
        let mut geo = Geo::default();
        let ips = [
            IpAddr::from([8, 8, 8, 1]),
            IpAddr::from([8, 8, 8, 2]),
            IpAddr::from([8, 8, 8, 3]),
        ];
        for (i, ip) in ips.iter().enumerate() {
            let (city, lon) = if i == 0 { ("West", 10.) } else { ("East", 12.) };
            geo.locations.insert(
                *ip,
                Location {
                    region: Some("Country".into()),
                    city: Some(city.into()),
                    coord: Some(Coord { lat: 50., lon }),
                    asn: None,
                },
            );
        }
        let packets = [1, 2].map(|i| {
            let mut p = Packet::default();
            p.parsed.src = Some(ips[0]);
            p.parsed.dst = Some(ips[i]);
            Arc::new(p)
        });
        geo.rebuild(1, &packets, &[0, 1], Instant::now());
        for (zoom, expected) in [(1., 1), (2., 2), (4., 3), (1., 1)] {
            geo.camera[Mode::Map as usize].zoom = zoom;
            let (mode, grouped) = geo.layout(Mode::Map);
            let mesh = geo.mesh(mode.weight(), mode, grouped);
            assert_eq!(mesh.nodes.len(), expected);
            assert_eq!(mesh.edges.iter().map(|e| e.traffic.packets).sum::<u64>(), 2);
            if expected == 1 {
                assert_eq!(mesh.nodes[0].traffic.packets, 2);
            }
        }
    }

    #[test]
    fn stacked_vlans_separate_identical_endpoint_addresses() {
        let mut a = Packet::default();
        a.parsed.src = Some("192.168.2.7".parse().unwrap());
        a.parsed.dst = Some("192.168.2.42".parse().unwrap());
        a.parsed.vlans = VlanStack::Pair([10, 7]);
        let mut b = a.clone();
        b.parsed.vlans = VlanStack::Pair([20, 7]);
        let mut geo = Geo::default();
        geo.rebuild(9, &[Arc::new(a), Arc::new(b)], &[0, 1], Instant::now());
        let (mode, grouped) = geo.layout(Mode::Wire);
        let mesh = geo.mesh(mode.weight(), mode, grouped);
        assert_eq!(mesh.nodes.len(), 2);
        assert_eq!(mesh.lanes.len(), 2);
        assert!(
            mesh.edges
                .iter()
                .all(|edge| edge.a == edge.b && edge.traffic.packets == 1)
        );
    }
}
