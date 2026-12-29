use super::*;
use pktbite::{flow, profile::Column};
use ratatui::{
    layout::{Constraint, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table},
    Frame,
};
use std::borrow::Cow;

const HELP: &[&str] = &[
    "PACKETS",
    "Arrows / j k    Move selection by stable packet number; PgUp/PgDn page",
    "Home / End      First / last packet; f toggle follow; g go to number",
    "Enter           Protocol tree and linked hex/ASCII; Esc to return",
    "a in detail     Apply the selected field or protocol as a display filter",
    "v               Toggle list preview on wide or tall screens",
    "m or Space      Toggle mark; M show only marks; Esc leave focused view",
    "F or Ctrl+F     Find text, hex:de ad be ef, or filter:tcp.port == 80",
    "n / N           Next / previous match; y copy summary and captured bytes",
    "FILTERS",
    "/               Display expression, Up/Down history, Ctrl+U clear input",
    "                tcp and (port 80 or port 443)  |  dns and not dns.response",
    "x               Clear display filter (does not change BPF or recording)",
    "Esc             Cancel a filter pass and restore the previous view",
    "ANALYSIS",
    "a or Tab        Dashboard: rates, conversations, endpoints, latency, expert",
    "t               Conversations; Enter focus a flow; Esc unfocus",
    "K               Capture source, recording, kernel loss and overflow",
    "s               Follow selected TCP/UDP session (ignores display filter)",
    "                Tab direction, x text/hex, / find, n/N repeat, w save raw",
    "CAPTURE AND EXPORT",
    "p               Freeze/resume view only; live recording continues",
    "r               Stop and drain live capture / restart same interfaces",
    "c               Clear live window after confirmation, never the capture file",
    "e               Export displayed packets: .pcapng .pcap .csv .json",
    "                After a read error, e exports matches from the intact prefix",
    "C / R / P       Edit columns / add color rule / save new JSON profile",
    "Left / Right    Scroll columns; C sets widths, e.g. no:10,time,src:48,info",
    "T               Toggle UTC, epoch seconds and capture-relative time",
    "Esc             Cancel editing or a running operation / navigate back",
    "q / Ctrl+C      Quit from list / quit anywhere and drain capture",
];

impl App {
    pub(super) fn render(&mut self, f: &mut Frame) -> io::Result<()> {
        self.painted = None;
        let area = f.area();
        if area.width < 18 || area.height < 5 {
            f.render_widget(
                Paragraph::new("Resize terminal\nCtrl+C quit").fg(Color::Yellow),
                area,
            );
            return Ok(());
        }
        let lines = match (self.live_status.is_some(), area.height) {
            (true, 15..) => 5,
            (true, 12..) => 4,
            (true, 8..) => 2,
            (false, 12..) => 3,
            _ => 1,
        };
        let own_hint = matches!(self.mode, Mode::Stream | Mode::Detail);
        let notice = self.job.is_some() || self.message.is_some();
        let alert = self
            .live_status
            .as_ref()
            .and_then(|s| s.fatal.as_deref().or(s.warning.as_deref()))
            .or_else(|| match &self.store {
                Store::Offline(file) => file.warning(),
                Store::Live(_) => None,
            });
        let alarm_lines = u16::from(alert.is_some());
        let footer = if self.editor.is_some() {
            2
        } else if own_hint {
            u16::from(notice)
        } else if area.height >= 10 && (self.mode == Mode::List || notice) {
            2
        } else {
            1
        };
        let header = Rect::new(area.x, area.y, area.width, lines);
        let content = Rect::new(
            area.x,
            area.y + lines,
            area.width,
            area.height - lines - footer - alarm_lines,
        );
        if let Some(warning) = alert {
            let alarm = Rect::new(area.x, content.bottom(), area.width, 1);
            f.render_widget(Paragraph::new(warning).fg(Color::LightRed), alarm);
        }
        let bottom = Rect::new(area.x, content.bottom() + alarm_lines, area.width, footer);
        self.header(f, header);
        match self.mode {
            Mode::List => self.list(f, content)?,
            Mode::Detail => {
                let packet = self.current()?;
                self.detail.render(f, content, &packet);
            }
            Mode::Stream => self.stream.as_mut().unwrap().render(f, content),
            Mode::Stats => self.dashboard.render(f, content, &self.stats),
            Mode::Kernel => self.kernel_info(f, content),
            Mode::Help => self.text_page(
                f,
                content,
                " Shortcuts  •  j/k scroll  •  Esc back ",
                HELP.iter().map(|s| s.to_string()).collect(),
            ),
        }
        if let Some(edit) = &self.editor {
            edit.render(f, bottom);
        } else if footer > 0 {
            self.footer(f, bottom);
        }
        Ok(())
    }
    fn header(&self, f: &mut Frame, area: Rect) {
        let source = match (&self.live_status, &self.store) {
            (Some(s), _) if s.fatal.is_some() => "ERROR".to_owned(),
            (Some(s), _) if s.stopping && s.syncing => "SYNCING".into(),
            (Some(s), _) if s.draining => "DRAINING".into(),
            (Some(s), _) if s.stopping => "STOPPING".into(),
            (Some(s), _) if s.running => "LIVE".into(),
            (Some(_), _) => "STOPPED".into(),
            (_, Store::Offline(file)) if file.loading() => format!("INDEX {}%", file.percent()),
            (_, Store::Offline(file)) if file.warning().is_some() => "PARTIAL".into(),
            _ => "FILE".into(),
        };
        let hold = if self.frozen {
            " FROZEN"
        } else if self.held() {
            " HOLD"
        } else if self.view.follow {
            " FOLLOW"
        } else {
            ""
        };
        let tone = match &self.live_status {
            Some(s) if s.fatal.is_some() => Color::LightRed,
            _ if matches!(&self.store, Store::Offline(file) if file.warning().is_some()) => {
                Color::LightRed
            }
            Some(s) if s.stopping || !s.running => Color::Yellow,
            _ if self.held() => Color::Yellow,
            _ => Color::LightGreen,
        };
        let total = self.store.ids();
        let mut spans = vec![
            Span::styled(
                " pktbite ",
                Style::default().bg(Color::Cyan).fg(Color::Black).bold(),
            ),
            Span::styled(
                format!(" {source}{hold} "),
                Style::default().fg(tone).bold(),
            ),
            Span::raw(format!(
                "{}/{} shown  ",
                self.view.len(),
                total.end - total.start
            )),
        ];
        if self.live_status.is_some() {
            let (kernel, interface, unknown) = self.drops();
            spans.push(Span::raw("drop "));
            for (label, count) in [("kernel", kernel), ("iface", interface)] {
                let text = match (count, unknown) {
                    (0, true) => format!("{label} ?  "),
                    (_, true) => format!("{label} {count}+?  "),
                    (_, false) => format!("{label} {count}  "),
                };
                spans.push(Span::styled(
                    text,
                    Style::default().fg(if count > 0 {
                        Color::LightRed
                    } else if unknown {
                        Color::Yellow
                    } else {
                        Color::Gray
                    }),
                ));
            }
        } else {
            let snap = &self.stats;
            spans.push(Span::styled(
                format!(
                    "{} pps  {} bps  {} flows",
                    snap.pps, snap.bps, snap.flow_count
                ),
                Color::LightCyan,
            ));
        }
        let mut rows = vec![Line::from(spans)];
        if let Some(s) = self.live_status.as_ref().filter(|_| area.height > 1) {
            let lag = s.received.saturating_sub(s.analyzed);
            let lag_text = format!(
                "lag {} / {}",
                dashboard::compact(lag),
                dashboard::duration(s.lag_ns)
            );
            let lag_color = if lag == 0 { Color::Gray } else { Color::Yellow };
            let rate = s.capture_rate;
            let mut input = vec![Span::styled(
                format!(
                    " Capture {}  {} pps  {} bps  ",
                    s.received,
                    dashboard::compact(rate.packets),
                    dashboard::compact(rate.bytes.saturating_mul(8))
                ),
                Color::LightCyan,
            )];
            if area.height == 2 {
                input.push(Span::styled(lag_text, lag_color));
                rows.push(Line::from(input));
            } else {
                if self.recording.is_some() {
                    let rec = if s.recording_error.is_some() {
                        "REC ERROR"
                    } else if s.syncing {
                        "SYNCING"
                    } else {
                        "REC"
                    };
                    input.push(Span::styled(
                        format!("{rec} {} flushed  {} synced", s.written, s.synced),
                        if s.recording_error.is_some() {
                            Color::LightRed
                        } else {
                            Color::Yellow
                        },
                    ));
                }
                rows.push(Line::from(input));
                rows.push(Line::from(vec![
                    Span::styled(
                        format!(
                            " Analysis {}  {} pps  ",
                            s.analyzed,
                            dashboard::compact(s.analysis_rate.packets)
                        ),
                        Color::Cyan,
                    ),
                    Span::styled(lag_text, lag_color),
                    Span::raw(format!("  {} flows  K details", s.stats.flow_count)),
                ]));
            }
        }
        if area.height as usize > rows.len() {
            let display = if self.view.filter().is_empty() {
                "all"
            } else {
                self.view.filter().raw()
            };
            let tag = if self.view.marked_only() {
                "MARKED ONLY"
            } else {
                "marks"
            };
            let mut tags = vec![
                Span::styled(" Display  ", Style::default().fg(Color::Cyan)),
                Span::raw(display),
                Span::styled(
                    format!("    {tag} {}", self.view.mark_count()),
                    Style::default().fg(Color::Yellow),
                ),
            ];
            if let Some(key) = self.view.focus() {
                tags.push(Span::styled(
                    format!("    Focus {key}  [Esc clear]"),
                    Style::default().fg(Color::Magenta),
                ));
            }
            if self.view.pending(&self.store) {
                tags.push(Span::raw(format!(
                    "    Filtering {}/{}",
                    self.view.scanned(),
                    total.end - total.start
                )));
            }
            match self.mode {
                Mode::Stats=>rows.push(Line::styled(" All analyzed packets • capture clock • display filter ignored",Style::default().fg(Color::Cyan))),
                Mode::Stream=>rows.push(Line::styled(" Session • all retained packets in both directions, independent of display filter",Style::default().fg(Color::Cyan))),
                _=>rows.push(Line::from(tags)),
            }
        }
        if area.height as usize > rows.len() {
            let mut origin = vec![Span::styled(" Source   ", Style::default().fg(Color::Cyan))];
            if self.session.is_some() {
                let bpf = if self.bpf.is_empty() {
                    "all"
                } else {
                    &self.bpf
                };
                origin.push(Span::raw(format!("BPF: {bpf}    ")));
            }
            origin.push(Span::raw(format!("[{}] ", self.level().name())));
            origin.push(Span::raw(&self.source));
            rows.push(Line::from(origin));
        }
        f.render_widget(Paragraph::new(rows), area);
    }
    fn drops(&self) -> (u64, u64, bool) {
        let mut kernel = 0u64;
        let mut interface = 0u64;
        let mut unknown = self.kernel.is_empty();
        for (_, s) in &self.kernel {
            unknown |= !s.available || s.error.is_some();
            kernel = kernel.saturating_add(s.dropped);
            interface = interface.saturating_add(s.interface_dropped);
        }
        (kernel, interface, unknown)
    }
    fn footer(&self, f: &mut Frame, area: Rect) {
        let hint=match self.mode {
            Mode::List=>"↑↓ move   Enter detail   / filter   F find   s stream   a stats   e export   ? help   q quit",
            Mode::Kernel|Mode::Help=>"↑↓ scroll   PgUp/PgDn page   Esc back   Ctrl+C quit",
            Mode::Stats=>"Tab sections   ↑↓ select   Enter focus / jump   Esc back",
            Mode::Detail|Mode::Stream=>"",
        };
        let status = self.live_status.as_ref();
        let (status, color): (Cow<'_, str>, Color) = if let Some(job) = &self.job {
            let name = match job {
                Job::Search(search) => {
                    let mut msg = format!(
                        "Searching {} / {}",
                        self.view.len() - search.remaining(),
                        self.view.len()
                    );
                    if let Some((offset, len)) = search.partial_bytes() {
                        use std::fmt::Write;
                        let _ = write!(msg, "    frame {offset}/{len} B");
                    }
                    msg
                }
                Job::StreamWork(work) => work.progress(),
                Job::Stream { start, next, .. } => format!(
                    "Reassembling {} / {}",
                    next - start,
                    self.store.ids().end - start
                ),
                Job::Export(w) => format!("Exporting {} / {}", w.count(), self.view.len()),
                Job::SyncExport(_) => "Syncing export".into(),
            };
            (format!("{name}  •  Esc cancel").into(), Color::Yellow)
        } else if let Some((text, error)) = &self.message {
            (
                Cow::Borrowed(text.as_str()),
                if *error {
                    Color::LightRed
                } else {
                    Color::LightGreen
                },
            )
        } else if self.mode == Mode::List && self.view.rebuilding() {
            let range = self.store.ids();
            (
                format!(
                    "Filtering {} / {}  •  Esc restore previous view",
                    self.view.scanned(),
                    range.end - range.start
                )
                .into(),
                Color::Yellow,
            )
        } else if let Some(s) = status {
            (format!("Spill {}   pruned {}   discarded {}   p freeze   r stop/restart   K capture details",s.spill.retained,s.spill.pruned,s.discarded).into(),if s.discarded+s.spill.pruned>0{Color::Yellow}else{Color::Gray})
        } else {
            (Cow::Borrowed("m mark   M marked only   t conversations   v preview   C columns   R colors   P profile"),Color::Gray)
        };
        let mut lines = vec![];
        if area.height > 1
            || self.job.is_some()
            || self.message.is_some()
            || (self.mode == Mode::List && self.view.rebuilding())
        {
            lines.push(Line::styled(
                format!(" {status}"),
                Style::default().fg(color),
            ));
        }
        if !hint.is_empty() {
            lines.push(Line::styled(
                format!(" {hint}"),
                Style::default().fg(Color::Cyan),
            ));
        }
        f.render_widget(Paragraph::new(lines), area);
    }

    fn list(&mut self, f: &mut Frame, area: Rect) -> io::Result<()> {
        if let Store::Offline(file) = &mut self.store {
            file.pin_selection(self.view.selected())?;
        }
        let mut table_area = area;
        let mut preview = None;
        if self.profile.preview() && !self.view.is_empty() {
            if area.width >= 140 && area.height >= 18 {
                table_area.width = area.width - area.width / 3;
                preview = Some(Rect::new(
                    table_area.right(),
                    area.y,
                    area.width - table_area.width,
                    area.height,
                ));
            } else if area.height >= 24 && area.width >= 60 {
                table_area.height = area.height - area.height / 3;
                preview = Some(Rect::new(
                    area.x,
                    table_area.bottom(),
                    area.width,
                    area.height - table_area.height,
                ));
            }
        }
        if self.view.is_empty() {
            let empty = if self.view.pending(&self.store) || self.store.loading() {
                " Indexing / filtering…"
            } else if self.view.marked_only() {
                " No marked packets here. Press M to leave marks-only mode."
            } else if self.view.focus().is_some() {
                " No packets in this flow in the current window. Esc clears focus."
            } else if !self.view.filter().is_empty() {
                " No packets match. Press / to edit or x to clear the display filter."
            } else if self.session.is_some() {
                " Waiting for packets…  K capture details   ? help   q quit"
            } else {
                " Empty capture. Press ? for help or q to quit."
            };
            f.render_widget(Paragraph::new(empty).fg(Color::Yellow), area);
            return Ok(());
        }
        let max_id = self.store.ids().end.saturating_sub(1);
        let layout = columns(&self.profile, self.first_column, table_area.width, max_id);
        let time_mode = self.profile.time_mode();
        let origin = self.stats.first_timestamp;
        let header = Row::new(std::iter::once(Cell::from(" ")).chain(layout.iter().map(
            |(c, _)| {
                Cell::from(
                    if *c == Column::Time {
                        time_mode.name()
                    } else {
                        c.name()
                    }
                    .to_ascii_uppercase(),
                )
            },
        )))
        .style(Style::default().fg(Color::Black).bg(Color::Cyan).bold());
        let range = self
            .view
            .viewport(table_area.height.saturating_sub(1) as usize);
        let mut rows = Vec::with_capacity(range.len());
        for index in range {
            let id = self.view.id(index)?.unwrap();
            let p = self.store.packet(id)?;
            let selected = self.view.selected() == Some(id);
            if selected {
                self.painted = Some(id);
            }
            let mark = match (selected, self.view.marked(id)) {
                (true, true) => ">*",
                (true, false) => "> ",
                (false, true) => " *",
                _ => "  ",
            };
            let cells =
                std::iter::once(Cell::from(mark)).chain(layout.iter().map(|(c, width)| {
                    Cell::from(fit_cell(cell(*c, &p, time_mode, origin), *width))
                }));
            let color = self.profile.color(&p);
            let style = if selected {
                Style::default()
                    .bg(Color::DarkGray)
                    .fg(match color {
                        Color::Reset | Color::DarkGray | Color::Indexed(8) => Color::White,
                        _ => color,
                    })
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(color)
            };
            rows.push(Row::new(cells).style(style));
        }
        let widths = std::iter::once(Constraint::Length(2))
            .chain(layout.iter().map(|(_, width)| Constraint::Length(*width)));
        f.render_widget(
            Table::new(rows, widths).header(header).column_spacing(1),
            table_area,
        );
        if let Some(rect) = preview {
            let p = self.current()?;
            detail::preview(f, rect, &p);
        }
        Ok(())
    }
    fn kernel_info(&mut self, f: &mut Frame, area: Rect) {
        let mut lines = vec![format!("Source: {}", self.source)];
        lines.push(format!(
            "Analysis: {} • {}",
            self.level().name(),
            match self.level() {
                AnalysisLevel::Capture => "frame metadata only; open Detail to dissect one frame",
                AnalysisLevel::Lightweight => "link through transport headers; no session tracking",
                AnalysisLevel::Standard => "applications, sessions, timing and findings",
                AnalysisLevel::Deep =>
                    "IP/TCP reassembly and checksum verification; offload is possible",
            }
        ));
        if let Some(s) = &self.live_status {
            lines.push(format!(
                "BPF: {}",
                if self.bpf.is_empty() {
                    "all"
                } else {
                    &self.bpf
                }
            ));
            lines.push(format!(
                "Ingested {}    recorder accepted {}    flushed {}    synced {}",
                s.received, s.accepted, s.written, s.synced
            ));
            lines.push(format!(
                "Analyzed {}    lag {} frames / {}    deferred to recording {}",
                s.analyzed,
                s.received.saturating_sub(s.analyzed),
                dashboard::duration(s.lag_ns),
                s.analysis_queue.deferred
            ));
            lines.push(format!(
                "Last second: capture {} pkt / {} B    analysis {} pkt / {} B",
                s.capture_rate.packets,
                s.capture_rate.bytes,
                s.analysis_rate.packets,
                s.analysis_rate.bytes
            ));
            for (name, error) in [
                ("Recording", &s.recording_error),
                ("Analysis", &s.analysis_error),
                ("Storage", &s.warning),
            ] {
                if let Some(error) = error {
                    lines.push(format!("{name}: {error}"));
                }
            }
            for (name, queue) in [("Capture", s.capture_queue), ("Analysis", s.analysis_queue)] {
                if name == "Analysis" && self.recording.is_none() {
                    continue;
                }
                lines.push(format!(
                    "{name} queue: {} frames, {} B / 32 MiB; peak {} B; {} waits",
                    queue.packets, queue.bytes, queue.high_water, queue.waits,
                ));
            }
            if let Some(recording) = &self.recording {
                lines.push(format!(
                    "Recording: {} ({} files, {} flushed bytes)",
                    recording.display(),
                    s.files,
                    s.bytes
                ));
                lines.push(format!(
                    "Awaiting flush: {}   awaiting sync: {}",
                    s.accepted - s.written,
                    s.written - s.synced
                ));
            }
            lines.push(format!(
                "Spill: {} flushed, {} synced, {} pending; {} pruned",
                s.spill.retained, s.spill.synced, s.spill.pending, s.spill.pruned
            ));
            lines.push(format!(
                "Recording only {}    discarded {}    cleared {}",
                s.recording_only, s.discarded, s.cleared
            ));
            for (name, k) in &self.kernel {
                lines.push(String::new());
                lines.push(name.clone());
                if k.has_totals() {
                    let label = if k.available { "" } else { "last known " };
                    lines.push(format!(
                        "  {label}driver received {}    kernel dropped {}    interface dropped {}",
                        k.received, k.dropped, k.interface_dropped
                    ));
                } else {
                    lines.push("  Driver counters unavailable".into());
                }
                if let Some(error) = &k.error {
                    lines.push(format!("  {error}"));
                }
            }
            lines.push(
                "Driver counters are platform-specific; a missing counter is not zero.".into(),
            );
        } else {
            lines.push("Offline analysis: driver drop counts are not available.".into());
        }
        self.text_page(f, area, " Capture details  •  Esc back ", lines);
    }
    fn text_page(&mut self, f: &mut Frame, area: Rect, title: &str, lines: Vec<String>) {
        let block = Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().fg(Color::Cyan));
        let height = block.inner(area).height as usize;
        self.scroll = self.scroll.min(lines.len().saturating_sub(height));
        let lines = lines
            .into_iter()
            .skip(self.scroll)
            .take(height)
            .map(|s| {
                let section = s.len() > 1 && s.chars().all(|c| c.is_uppercase() || c == ' ');
                if section {
                    Line::styled(s, Style::default().fg(Color::Cyan).bold())
                } else {
                    Line::from(s)
                }
            })
            .collect::<Vec<_>>();
        f.render_widget(Paragraph::new(lines).block(block), area);
    }
}

// A clipped number or address must not look like a different valid value.
fn fit_cell(mut text: String, width: u16) -> String {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    let width = usize::from(width);
    if text.len() <= width {
        return text;
    }
    if text.is_ascii() {
        text.truncate(width - 1);
    } else if text.width() > width {
        let mut used = 0;
        let cut = text.char_indices().find(|(_, c)| {
            used += c.width().unwrap_or(0);
            used >= width
        });
        if let Some((at, _)) = cut {
            text.truncate(at);
        }
    } else {
        return text;
    }
    text.push('…');
    text
}

fn cell(
    c: Column,
    p: &Packet,
    time_mode: pktbite::profile::TimeMode,
    origin: Option<u64>,
) -> String {
    use Column::*;
    let d = &p.parsed;
    let f = &p.frame;
    let timing = |t: Option<u64>| t.map_or_else(String::new, |n| dashboard::duration(Some(n)));
    match c {
        No => f.id.to_string(),
        Time => time_mode.format(f.timestamp(), origin),
        Iface => match d.if_index {
            Some(i) => format!("{}#{i}", f.iface),
            None => f.iface.to_string(),
        },
        Proto => d.label().to_string(),
        Len => f.original_len.to_string(),
        Caplen => f.data.len().to_string(),
        Direction => f.direction.to_string(),
        Src => d.src_display(),
        Dst => d.dst_display(),
        Info => d.info.clone(),
        Sport => d.src_port.map(|p| p.to_string()).unwrap_or_default(),
        Dport => d.dst_port.map(|p| p.to_string()).unwrap_or_default(),
        Vlan => d.vlans.to_string(),
        Stream => {
            if p.analysis.session == 0 {
                String::new()
            } else {
                p.analysis.session.to_string()
            }
        }
        Flags => d
            .tcp_flags()
            .map(|flags| format!("0x{flags:03x}"))
            .unwrap_or_default(),
        Seq => d.tcp_seq().map(|n| n.to_string()).unwrap_or_default(),
        Ack => d.tcp_ack().map(|n| n.to_string()).unwrap_or_default(),
        Rtt => timing(p.analysis.rtt_ns),
        DnsTime => timing(p.analysis.dns_ns),
        Expert => flow::expert(p).unwrap_or_default(),
        Linktype => f.linktype.to_string(),
    }
}

fn columns(profile: &Profile, offset: usize, width: u16, max_id: u64) -> Vec<(Column, u16)> {
    use Column::*;
    let requested = &profile.columns()[offset..];
    let defaults =
        requested == Column::DEFAULT && requested.iter().all(|&c| profile.width(c).is_none());
    let mut available = width.saturating_sub(2);
    let mut columns = Vec::with_capacity(requested.len());
    for &col in requested {
        if defaults
            && (width < 108 && col == Iface
                || width < 89 && col == Time
                || width < 70 && col == Len
                || width < 56 && matches!(col, Src | Dst))
        {
            continue;
        }
        let target = profile.width(col).unwrap_or_else(|| match col {
            No => (max_id.max(1).ilog10() as u16 + 1).max(7),
            Time => {
                if profile.time_mode() == pktbite::profile::TimeMode::Utc {
                    15
                } else {
                    21
                }
            }
            Iface => 12,
            Proto => 8,
            Len => 10,
            Caplen => 8,
            Sport | Dport | Vlan | Flags => 6,
            Src | Dst => {
                if width >= 174 {
                    47
                } else if width >= 118 {
                    21
                } else {
                    15
                }
            }
            Info | Expert => 16,
            Rtt | DnsTime => 12,
            Stream => (max_id.max(1).ilog10() as u16 + 1).max(9),
            Direction | Linktype => 9,
            Seq | Ack => 10,
        });
        let keep = if defaults && col != Info { 9 } else { 0 };
        let n = available.saturating_sub(1 + keep).min(target);
        if n < 3 {
            continue;
        }
        available -= n + 1;
        columns.push((col, n));
    }
    if let Some((_, n)) = columns
        .iter_mut()
        .find(|(c, _)| matches!(c, Info | Expert) && profile.width(*c).is_none())
    {
        *n += available;
    }
    columns
}
