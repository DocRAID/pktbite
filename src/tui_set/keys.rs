use super::*;
use crossterm::event::KeyEvent;

impl App {
    pub(super) fn key(&mut self, key: KeyEvent) -> io::Result<()> {
        use KeyCode::*;
        let code = key.code;
        if code == Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.exit = true;
            return Ok(());
        }
        self.message = None;
        if self.job.is_some() {
            match code {
                Esc => {
                    self.cancel_job();
                    self.note("Cancelled");
                    return Ok(());
                }
                // Drop pending work, then let the pane handle its normal back key.
                Char('q') => self.cancel_job(),
                _ => return Ok(()),
            }
        }
        if let Some(mut edit) = self.editor.take() {
            match code {
                Esc => return Ok(()),
                Enter if edit.can_submit() => match self.apply(edit.kind, &edit.text) {
                    Ok(()) => return Ok(()),
                    Err(err) => edit.error = Some(err.to_string()),
                },
                _ => edit.key(key, self.profile.history()),
            }
            self.editor = Some(edit);
            return Ok(());
        }
        match self.mode {
            Mode::List => self.list_key(key)?,
            Mode::Help | Mode::Kernel => match code {
                Esc | Char('q' | '?' | 'K') => self.mode = Mode::List,
                Down | Char('j') => self.scroll = self.scroll.saturating_add(1),
                Up | Char('k') => self.scroll = self.scroll.saturating_sub(1),
                PageDown => self.scroll = self.scroll.saturating_add(10),
                PageUp => self.scroll = self.scroll.saturating_sub(10),
                Home => self.scroll = 0,
                End => self.scroll = usize::MAX,
                _ => {}
            },
            Mode::Stats => match self.dashboard.key(code, &self.stats) {
                dashboard::Action::Back => self.mode = Mode::List,
                dashboard::Action::Focus(key) => {
                    self.view.focus_on(Some(key));
                    self.mode = Mode::List;
                }
                dashboard::Action::Goto(id) => {
                    self.mode = Mode::List;
                    self.goto(id)?;
                }
                dashboard::Action::None => {}
            },
            Mode::Detail => {
                let p = self.current()?;
                match self.detail.key(code, &p) {
                    detail::Action::Back => {
                        self.detail = Detail::default();
                        self.mode = Mode::List;
                    }
                    detail::Action::Filter(expression) => {
                        self.apply(Input::Filter, &expression)?;
                        self.detail = Detail::default();
                        self.mode = Mode::List;
                        self.note(format!("Display filter: {expression}"));
                    }
                    detail::Action::Next => self.view.move_by(1)?,
                    detail::Action::Previous => self.view.move_by(-1)?,
                    detail::Action::Stream => self.start_stream()?,
                    detail::Action::Copy(value) => self.copy(&value)?,
                    detail::Action::Error(error) => self.error(error),
                    detail::Action::None => {}
                }
            }
            Mode::Stream => match self.stream.as_mut().unwrap().key(code) {
                stream::Action::Back => {
                    self.stream = None;
                    self.mode = if self.from_detail {
                        Mode::Detail
                    } else {
                        Mode::List
                    };
                }
                stream::Action::Find => self.prompt(Input::StreamFind),
                stream::Action::Save => self.prompt(Input::StreamSave),
                stream::Action::Job(job) => self.job = Some(Job::StreamWork(job)),
                stream::Action::None => {}
            },
        }
        Ok(())
    }

    fn list_key(&mut self, key: KeyEvent) -> io::Result<()> {
        use KeyCode::*;
        // Filtering can advance the tail or restore a previous selection several
        // times between paints. Only resolve the old rank on a relative action.
        if self.painted != self.view.selected()
            && matches!(
                key.code,
                Char('j' | 'k' | 'm' | ' ' | 'M' | 's' | 'f' | 'F' | 'n' | 'N')
                    | Down
                    | Up
                    | PageDown
                    | PageUp
            )
        {
            let follow = self.view.follow;
            self.goto(self.painted_id()?)?;
            self.view.follow = follow;
        }
        match key.code {
            Char('q') => self.exit = true,
            Char('?') | F(1) => {
                self.mode = Mode::Help;
                self.scroll = 0;
            }
            Char('K') => {
                self.mode = Mode::Kernel;
                self.scroll = 0;
            }
            Char('p') => {
                self.frozen = !self.frozen;
                self.note(if !self.frozen {
                    "View resumed"
                } else if self.session.is_some() {
                    "View frozen; live recording is independent"
                } else {
                    "View frozen; indexing paused"
                });
            }
            Char('r') => {
                let session = self
                    .session
                    .as_mut()
                    .ok_or_else(|| io::Error::other("restart applies to live capture only"))?;
                if session.refresh(None).running {
                    session.request_stop();
                    self.note("Stopping capture; draining pending frames");
                } else {
                    session.restart()?;
                    self.note("Capture restarted");
                }
                self.refresh_live()?;
            }
            Char('f') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.require_complete()?;
                self.prompt(Input::Find);
            }
            Char('f') if self.view.follow => self.view.follow = false,
            Char('f') => self.view.end(true)?,
            Char('j') | Down => self.view.move_by(1)?,
            Char('k') | Up => self.view.move_by(-1)?,
            Home => self.view.move_by(isize::MIN)?,
            End => self.view.end(self.session.is_some())?,
            PageDown => self.view.move_by(self.view.rows as isize)?,
            PageUp => self.view.move_by(-(self.view.rows as isize))?,
            Enter => {
                // Commit the painted row even if it was still provisional.
                self.goto(self.painted_id()?)?;
                self.mode = Mode::Detail;
                self.detail = Detail::default();
            }
            Char('/') => self.prompt(Input::Filter),
            Char('x') => self
                .view
                .set_filter("", self.level())
                .map_err(io::Error::other)?,
            Esc if self.view.cancel_rebuild() => self.note("Cancelled; previous view restored"),
            Esc if self.view.focus().is_some() => self.view.focus_on(None),
            Esc if self.view.marked_only() => self.view.toggle_marked_only(),
            Char('t') => {
                self.dashboard.open_flows();
                self.mode = Mode::Stats;
            }
            Tab | Char('a') => {
                self.dashboard.open_overview();
                self.mode = Mode::Stats;
            }
            Char('s') => self.start_stream()?,
            Char('g') => self.prompt(Input::Goto),
            Char('F' | 'n' | 'N') => {
                self.require_complete()?;
                let repeat = if key.code == Char('F') {
                    None
                } else {
                    self.last_find.take()
                };
                if let Some(search) = repeat {
                    self.job = Some(Job::Search(Find::new(
                        search,
                        &self.view,
                        key.code == Char('N'),
                    )));
                } else {
                    self.prompt(Input::Find);
                }
            }
            Char('m' | ' ') => {
                if self.view.toggle_mark()?.is_none() {
                    self.note("No packet selected");
                }
            }
            Char('M') => self.view.toggle_marked_only(),
            Char('e') => {
                self.require_complete()?;
                self.prompt(Input::Export);
            }
            Char('v') => self.profile.toggle_preview(),
            Char('T') => {
                self.profile.cycle_time();
                self.note(format!("Time: {}", self.profile.time_mode().name()));
            }
            Left => self.first_column = self.first_column.saturating_sub(1),
            Right => {
                self.first_column = (self.first_column + 1).min(self.profile.columns().len() - 1)
            }
            Char('C') => self.prompt(Input::Columns),
            Char('P') => self.prompt(Input::Profile),
            Char('R') => self.prompt(Input::Color),
            Char('c') if self.session.is_some() => self.prompt(Input::Clear),
            Char('c') => self.note("Offline files are read-only"),
            Char('y') => {
                let packet = self.store.packet(self.painted_id()?)?;
                if packet.frame.data.len() > detail::MAX_COPY_BYTES {
                    return Err(io::Error::other(
                        "packet exceeds 1 MiB clipboard limit; export instead",
                    ));
                }
                #[cfg(unix)]
                if packet.frame.data.len() > detail::MAX_OSC52_BYTES / 3 {
                    return Err(io::Error::other("Packet too large for OSC 52; use export"));
                }
                self.copy(&export::packet_text(&packet)?)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn prompt(&mut self, kind: Input) {
        let initial = match kind {
            Input::Filter => self.view.filter().raw().into(),
            Input::Columns => self.profile.column_spec(),
            _ => String::new(),
        };
        let mut edit = Editor::new(kind, initial);
        if kind == Input::StreamSave {
            edit.hint = Some(self.stream.as_ref().unwrap().save_description());
        }
        if kind == Input::Export {
            edit.hint = Some(format!(
                "{} displayed packets to a NEW .pcapng / .pcap / .csv / .json | Esc cancel",
                self.view.len()
            ));
        }
        self.editor = Some(edit);
    }

    fn painted_id(&self) -> io::Result<u64> {
        let id = self
            .painted
            .ok_or_else(|| io::Error::other("No packet selected on screen"))?;
        if !self.store.ids().contains(&id) {
            return Err(io::Error::other(format!(
                "Packet #{id} expired from the live window"
            )));
        }
        Ok(id)
    }

    fn goto(&mut self, id: u64) -> io::Result<()> {
        if self.view.select_id(id)? {
            return Ok(());
        }
        let reason = if self.store.ids().contains(&id) {
            "hidden by this view"
        } else {
            "expired or not indexed"
        };
        Err(io::Error::other(format!("Packet #{id} is {reason}")))
    }
    fn require_complete(&self) -> io::Result<()> {
        if self.store.loading() || self.view.pending(&self.store) {
            return Err(io::Error::other(
                "Indexing/filtering: resume and wait for completion before this operation",
            ));
        }
        self.store.check_source()
    }
    fn start_stream(&mut self) -> io::Result<()> {
        if self.level() < AnalysisLevel::Standard {
            return Err(io::Error::other(
                "Streams require --analysis standard or deep",
            ));
        }
        self.require_complete()?;
        let p = self.current()?;
        let builder = StreamBuilder::new(&p).map_err(io::Error::other)?;
        // Session IDs are the first frame numbers, possibly already evicted.
        let session = p.analysis.session;
        let start = self.store.ids().start.max(session);
        self.job = Some(Job::Stream {
            builder: Box::new(builder),
            session,
            start,
            next: start,
        });
        Ok(())
    }
    fn apply(&mut self, kind: Input, text: &str) -> io::Result<()> {
        let path = Path::new(text.trim());
        if matches!(kind, Input::Export | Input::StreamSave) {
            self.reap_cleanup();
            if self.cleanup.is_some() {
                return Err(io::Error::other(
                    "Previous save is still closing; retry after cleanup",
                ));
            }
        }
        match kind {
            Input::Filter => {
                self.view
                    .set_filter(text, self.level())
                    .map_err(io::Error::other)?;
                if !self.view.rebuilding() {
                    self.profile
                        .remember(self.view.filter())
                        .map_err(io::Error::other)?;
                }
            }
            Input::Find => {
                let expr = Search::parse(text).map_err(io::Error::other)?;
                expr.validate_level(self.level())
                    .map_err(io::Error::other)?;
                self.job = Some(Job::Search(Find::new(expr, &self.view, false)));
            }
            Input::Goto => self.goto(
                text.trim()
                    .parse()
                    .map_err(|_| io::Error::other("Enter a packet number"))?,
            )?,
            Input::Export => {
                self.require_complete()?;
                if self.view.is_empty() {
                    return Err(io::Error::other("No packets to export"));
                }
                self.job = Some(Job::Export(Box::new(Exporter::create(path)?)));
            }
            Input::Columns => {
                self.profile.set_columns(text).map_err(io::Error::other)?;
                self.first_column = 0;
            }
            Input::Color => {
                self.profile
                    .add_rule(text, self.level())
                    .map_err(io::Error::other)?;
                self.note(format!("{} custom color rules", self.profile.rule_count()));
            }
            Input::Profile => {
                self.profile.save(path, self.view.filter())?;
                self.note(format!("Saved profile to {}", path.display()));
            }
            Input::StreamFind => {
                let search = self
                    .stream
                    .as_mut()
                    .unwrap()
                    .start_search(text)
                    .map_err(io::Error::other)?;
                self.job = Some(Job::StreamWork(Box::new(search)));
            }
            Input::StreamSave => {
                let save = self.stream.as_ref().unwrap().start_save(path)?;
                self.job = Some(Job::StreamWork(Box::new(save)));
            }
            Input::Clear => {
                if !text.trim().eq_ignore_ascii_case("yes") {
                    return Err(io::Error::other(
                        "Type yes to clear, or Esc to keep packets",
                    ));
                }
                self.session.as_mut().unwrap().clear();
                // Invalidate even a frozen, partially filtered snapshot before
                // refreshing. Otherwise the old pending pass can keep it pinned.
                if let Store::Live(window) = &mut self.store {
                    *window = Window::default();
                }
                self.view.clear();
                self.detail = Detail::default();
                self.frozen = false;
                self.refresh_live()?;
                self.note("Live view cleared; recording files unchanged");
            }
        }
        Ok(())
    }

    fn copy(&mut self, text: &str) -> io::Result<()> {
        #[cfg(windows)]
        {
            clipboard_win::set_clipboard_string(text)
                .map_err(|e| io::Error::other(format!("Clipboard: {e}")))?;
            self.note(format!("Copied {} bytes", text.len()));
        }
        #[cfg(unix)]
        {
            use base64::{engine::general_purpose::STANDARD, Engine};
            use std::io::Write;
            if text.len() > detail::MAX_OSC52_BYTES {
                return Err(io::Error::other("Text too large for OSC 52; use export"));
            }
            let mut out = stdout().lock();
            write!(out, "\x1b]52;c;{}\x07", STANDARD.encode(text))?;
            out.flush()?;
            self.note("Clipboard request sent via OSC 52 (terminal support required)");
        }
        Ok(())
    }
}
