use clap::Parser;
use dialoguer::{Input, MultiSelect, Select};
use pktbite::{
    buffer::{DEFAULT_BUFFER_CAPACITY, MAX_BUFFER_CAPACITY},
    filter::{DisplayFilter, CAPTURE_PRESETS},
    function::{CaptureConfig, Device},
    live::Options,
    model::AnalysisLevel,
    profile::{Profile, TimeMode},
};
use std::{io, net::IpAddr, path::PathBuf};

#[derive(Parser)]
#[command(
    version,
    group(clap::ArgGroup::new("input").args(["read", "recover"])),
    group(clap::ArgGroup::new("live_options").multiple(true).args([
        "iface", "multi", "filter", "no_filter_prompt", "promisc", "snaplen", "kernel_buffer",
        "buffer_size", "write", "rotate_bytes", "rotate_seconds", "spill_dir", "no_spill",
        "spill_unsynced_only"
    ]).conflicts_with_all(["read", "recover", "recover_prefix", "export"])),
    group(clap::ArgGroup::new("display_options").multiple(true).args([
        "analysis", "local_ip", "display_filter", "profile", "time", "columns", "color_rule"
    ]).conflicts_with_all(["recover", "recover_prefix"])),
    about = "Lightweight packet capture and inspection in your terminal"
)]
pub struct Cli {
    /// Background analysis level; opening a packet's details still decodes its wire fields.
    #[arg(long, value_enum, default_value = "standard")]
    pub analysis: AnalysisLevel,
    /// Open an offline pcap or pcapng file, independent of the filename suffix.
    #[arg(short = 'r', long, value_name = "FILE")]
    pub read: Option<PathBuf>,
    /// Find retained capture directories under PARENT (default: system temp).
    #[arg(long, value_name = "PARENT", exclusive = true)]
    pub list_recovery: Option<Option<PathBuf>>,
    /// Recover retained spill files into a new --export FILE.pcapng, without deleting originals.
    #[arg(long, value_name = "DIR", requires = "export")]
    pub recover: Option<PathBuf>,
    /// With --recover, stop at the first damaged record and save the valid prefix.
    #[arg(long, requires = "recover", conflicts_with = "read")]
    pub recover_prefix: bool,
    /// Export matching packets without opening the TUI (.json, .csv, .pcap, .pcapng).
    #[arg(long, value_name = "FILE", requires = "input")]
    pub export: Option<PathBuf>,
    /// List live capture interfaces and exit.
    #[arg(long, short = 'D', exclusive = true)]
    pub list_devices: bool,
    /// Run the local format and dissection self-check without capturing traffic.
    #[arg(long, exclusive = true)]
    pub testall: bool,
    /// Capture on this interface. Repeat to monitor several.
    #[arg(short = 'i', long, value_name = "NAME", conflicts_with = "multi")]
    iface: Vec<String>,
    /// Select several interfaces interactively.
    #[arg(long)]
    multi: bool,
    /// Live capture filter compiled by libpcap (BPF), not a display filter.
    #[arg(long, value_name = "BPF")]
    filter: Option<String>,
    /// Skip interactive BPF selection.
    #[arg(long)]
    no_filter_prompt: bool,
    /// Opt into promiscuous capture.
    #[arg(long)]
    promisc: bool,
    /// Bytes captured from each packet.
    #[arg(long,value_parser=clap::value_parser!(i32).range(1..=16_777_216),default_value_t=262_144)]
    snaplen: i32,
    /// Requested capture buffer in bytes per interface.
    #[arg(long,value_parser=clap::value_parser!(i32).range(1..),default_value_t=4_194_304)]
    kernel_buffer: i32,
    /// Maximum number of packets in the live window (also capped by total bytes).
    #[arg(long,default_value_t=DEFAULT_BUFFER_CAPACITY,value_parser=capacity)]
    buffer_size: usize,
    /// Write all captured traffic to a new file (.pcapng for multiple interfaces).
    #[arg(short = 'w', long, value_name = "FILE")]
    write: Option<PathBuf>,
    /// Rotate the recording before exceeding this many bytes (whole frames only).
    #[arg(long,requires="write",value_parser=clap::value_parser!(u64).range(1..))]
    rotate_bytes: Option<u64>,
    /// Rotate by elapsed capture time in seconds.
    #[arg(long,requires="write",value_parser=clap::value_parser!(u64).range(1..))]
    rotate_seconds: Option<u64>,
    /// Parent directory for private live overflow segments (default: system temp).
    #[arg(long, value_name = "DIR", conflicts_with = "no_spill")]
    spill_dir: Option<PathBuf>,
    /// Do not spill evicted packets to disk. Does not disable --write.
    #[arg(long)]
    no_spill: bool,
    /// Skip overflow copies only for packets already synced to --write.
    #[arg(long, requires = "write", conflicts_with = "no_spill")]
    spill_unsynced_only: bool,
    /// Treat this IP as local when inferring direction. Repeat as needed.
    #[arg(long, value_name = "ADDRESS")]
    pub local_ip: Vec<IpAddr>,
    /// Apply a display filter to the view or export, never to live recording.
    #[arg(short = 'Y', long, value_name = "EXPR")]
    display_filter: Option<String>,
    /// Load a saved JSON profile (filter, history, columns, preview and colors).
    #[arg(long, value_name = "FILE")]
    profile: Option<PathBuf>,
    /// Display clock; relative uses the first timestamped frame in capture order.
    #[arg(long, value_enum)]
    time: Option<TimeMode>,
    /// Override profile columns with names and optional widths: no:10,time,src:48,info.
    #[arg(long, value_name = "LIST")]
    columns: Option<String>,
    /// Append a packet color rule, e.g. red:tcp.analysis.retransmission. Repeatable.
    #[arg(long, value_name = "COLOR:EXPR")]
    color_rule: Vec<String>,
}

fn capacity(s: &str) -> Result<usize, String> {
    s.parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_BUFFER_CAPACITY).contains(n))
        .ok_or_else(|| format!("buffer size must be between 1 and {MAX_BUFFER_CAPACITY}"))
}

impl Cli {
    pub fn display(&self) -> io::Result<(Profile, DisplayFilter)> {
        let mut profile = match &self.profile {
            Some(path) => Profile::load(path)?,
            None => Profile::default(),
        };
        if let Some(mode) = self.time {
            profile.set_time_mode(mode);
        }
        if let Some(cols) = &self.columns {
            profile.set_columns(cols).map_err(io::Error::other)?;
        }
        for rule in &self.color_rule {
            profile
                .add_rule(rule, self.analysis)
                .map_err(io::Error::other)?;
        }
        let input = self
            .display_filter
            .as_deref()
            .unwrap_or(profile.initial_filter());
        if self.export.is_none() {
            pktbite::profile::validate_input(input, 0).map_err(io::Error::other)?;
        }
        let filter = DisplayFilter::parse(input).map_err(io::Error::other)?;
        profile
            .validate_level(self.analysis)
            .map_err(io::Error::other)?;
        filter
            .validate_level(self.analysis)
            .map_err(io::Error::other)?;
        if self.export.is_none() {
            profile.remember(&filter).map_err(io::Error::other)?;
        }
        Ok((profile, filter))
    }

    fn devices(&self, available: Vec<Device>) -> io::Result<Option<Vec<Device>>> {
        if available.is_empty() {
            return Err(io::Error::other("no capture interfaces available"));
        }
        if !self.iface.is_empty() {
            let mut devices = Vec::new();
            for name in &self.iface {
                if devices.iter().any(|d: &Device| d.name == *name) {
                    continue;
                }
                let device = available.iter().find(|d| d.name == *name).ok_or_else(|| {
                    io::Error::other(format!("interface '{name}' not found; use --list-devices"))
                })?;
                devices.push(device.clone());
            }
            return Ok(Some(devices));
        }
        let labels = available.iter().map(Device::label);
        if self.multi {
            let indices = MultiSelect::new()
                .with_prompt("Interfaces (Space to select, Enter to start)")
                .items(labels)
                .interact_opt()
                .map_err(io::Error::other)?;
            Ok(indices
                .filter(|v| !v.is_empty())
                .map(|v| v.into_iter().map(|i| available[i].clone()).collect()))
        } else {
            let index = Select::new()
                .with_prompt("Capture interface")
                .items(labels)
                .default(0)
                .interact_opt()
                .map_err(io::Error::other)?;
            Ok(index.map(|i| vec![available[i].clone()]))
        }
    }

    fn bpf(&self) -> io::Result<Option<String>> {
        if let Some(s) = &self.filter {
            return Ok(Some(s.trim().into()));
        }
        if self.no_filter_prompt {
            return Ok(Some(String::new()));
        }
        let choice = Select::new()
            .with_prompt("Capture filter (BPF)")
            .items(CAPTURE_PRESETS.iter().map(|p| p.0))
            .default(0)
            .interact_opt()
            .map_err(io::Error::other)?;
        let Some(choice) = choice else {
            return Ok(None);
        };
        let bpf = CAPTURE_PRESETS[choice].1;
        Ok(Some(if bpf == "__custom__" {
            Input::<String>::new()
                .with_prompt("BPF")
                .allow_empty(true)
                .interact_text()
                .map_err(io::Error::other)?
        } else {
            bpf.to_owned()
        }))
    }

    pub fn capture(&self, available: Vec<Device>) -> io::Result<Option<Options>> {
        let Some(devices) = self.devices(available)? else {
            return Ok(None);
        };
        let Some(filter) = self.bpf()? else {
            return Ok(None);
        };
        let spill_dir =
            (!self.no_spill).then(|| self.spill_dir.clone().unwrap_or_else(std::env::temp_dir));
        if let Some(dir) = &spill_dir {
            if !dir.is_dir() {
                return Err(io::Error::other(format!(
                    "invalid spill directory: {}",
                    dir.display()
                )));
            }
        }
        Ok(Some(Options {
            analysis: self.analysis,
            capture: CaptureConfig {
                devices,
                filter,
                snaplen: self.snaplen,
                kernel_buffer: self.kernel_buffer,
                promisc: self.promisc,
            },
            path: self.write.clone(),
            capacity: self.buffer_size,
            rotate_bytes: self.rotate_bytes.unwrap_or(0),
            rotate_seconds: self.rotate_seconds.unwrap_or(0),
            spill_dir,
            spill_unsynced_only: self.spill_unsynced_only,
            local: self.local_ip.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filters_never_silently_match_uncomputed_fields() {
        for (level, filter, allowed) in [
            ("capture", "frame.len > 64", true),
            ("capture", "tcp", false),
            ("lightweight", "tcp.syn and ip", true),
            ("lightweight", "not (tcp or dns)", false),
            ("standard", "dns or tcp.rtt", true),
            ("standard", "checksum.suspect", false),
            ("deep", "checksum.suspect", true),
        ] {
            let args = Cli::try_parse_from(["pktbite", "--analysis", level, "-Y", filter]).unwrap();
            assert_eq!(args.display().is_ok(), allowed, "{filter} at {level}");
        }
    }

    #[test]
    fn split_settings_never_silently_change_modes() {
        for flags in [
            "-r in -w out",
            "-r in --filter tcp",
            "--rotate-seconds 2",
            "--spill-unsynced-only",
            "--spill-unsynced-only -w saved.pcapng --no-spill",
            "--rotate-bytes 0 -w f",
            "--buffer-size 0",
            "--export x",
            "--recover tmp",
            "--recover tmp -r src --export out.pcapng",
            "--recover tmp --export out.pcapng -Y tcp",
            "--recover tmp --export out.pcapng -i eth0",
            "--recover-prefix -r src --export out.pcapng",
            "--recover-prefix -Y udp",
            "--recover-prefix -i local",
            "--recover-prefix",
            "--export x -i local",
            "--list-recovery tmp -r src",
            "--multi -i eth0",
            "-r x --snaplen 12",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("pktbite").chain(flags.split_whitespace()))
                    .is_err(),
                "{flags}"
            );
        }
        let cli = Cli::try_parse_from([
            "pktbite",
            "-r",
            "offline",
            "--export",
            "out.csv",
            "-Y",
            "tcp.port == 443",
        ])
        .unwrap();
        assert_eq!(cli.display().unwrap().1.raw(), "tcp.port == 443");
    }
    #[test]
    fn recovery_is_a_standalone_offline_mode() {
        let cli = Cli::try_parse_from(["pktbite", "--list-recovery"]).unwrap();
        assert_eq!(cli.list_recovery, Some(None));
        let cli = Cli::try_parse_from(["pktbite", "--list-recovery", "tmp"]).unwrap();
        assert_eq!(cli.list_recovery, Some(Some("tmp".into())));
        let cli = Cli::try_parse_from([
            "pktbite",
            "--recover",
            "dir",
            "--recover-prefix",
            "--export",
            "new.pcapng",
        ])
        .unwrap();
        assert!(cli.recover_prefix);
        assert_eq!(cli.recover.as_deref(), Some(std::path::Path::new("dir")));
    }

    #[test]
    fn duplicate_interfaces_open_once_and_bpf_is_separate_from_display_filter() {
        let args = Cli::try_parse_from([
            "pktbite",
            "-i",
            "en0",
            "-i",
            "en0",
            "--filter",
            "tcp port 80",
            "-Y",
            "tcp",
            "--no-spill",
        ])
        .unwrap();
        let opts = args
            .capture(vec![Device {
                name: "en0".into(),
                description: None,
                addresses: vec![],
            }])
            .unwrap()
            .unwrap();
        assert_eq!(opts.capture.devices.len(), 1);
        assert_eq!(opts.capture.filter, "tcp port 80");
        assert_eq!(args.display().unwrap().1.raw(), "tcp");
        assert!(opts.spill_dir.is_none());
    }
}
