use super::*;

#[derive(Default)]
pub struct Telemetry {
    cached: Option<Arc<Report>>,
    query: crate::Query,
    replay: Arc<Ledger>,
    last: Option<u64>,
}

impl Telemetry {
    pub fn stop_replay(&mut self) {
        if self.last.is_some() {
            self.last = None;
            self.replay = Arc::default();
            self.cached = None;
        }
    }

    fn feed(&mut self, packets: &[Arc<Packet>], at: u64) -> bool {
        if let (Some(last), Some(p)) = (self.last, packets.last())
            && p.frame.id < last
        {
            self.stop_replay();
        }
        let from = packets.partition_point(|p| self.last.is_some_and(|id| p.frame.id <= id));
        let clock = at / SECOND;
        if from == packets.len() && clock <= self.replay.end() {
            return false;
        }
        self.cached = None;
        let current = Arc::make_mut(&mut self.replay);
        for p in &packets[from..] {
            current.add(p);
            self.last = Some(p.frame.id);
        }
        current.advance(clock);
        true
    }
}

impl AppView {
    // Feed replay even when the inspector is active: advancing to the next
    // page discards the preceding page before a hidden view renders again.
    pub fn sync_replay(&mut self) -> bool {
        if let Some(at) = self.timeline.cursor_ns() {
            self.telemetry.feed(&self.packets[..self.visible.len()], at)
        } else {
            self.telemetry.stop_replay();
            false
        }
    }

    pub fn report(&mut self, seconds: u64) -> Arc<Report> {
        // Drilling into Packets and going Back should keep the chart selection.
        // Clear it only if a different query actually reaches the charts.
        if !self.telemetry.query.same(&self.meta.query) {
            self.telemetry.query = self.meta.query.clone();
            self.pulse = Default::default();
            self.orbit = Default::default();
        }
        let ledger = if self.timeline.replaying() {
            &self.telemetry.replay
        } else {
            &self.meta.ledger
        };
        let ranked = self.view == View::Dashboard;
        if let Some(report) = &self.telemetry.cached
            && report.seconds == seconds
            && (!ranked || report.ranked)
            && Arc::ptr_eq(&report.ledger, ledger)
        {
            return Arc::clone(report);
        }
        let report = Arc::new(if ranked {
            Report::build(ledger, seconds)
        } else {
            Report::summarize(ledger, seconds, false)
        });
        self.telemetry.cached = Some(Arc::clone(&report));
        report
    }

    pub fn investigate(&mut self, spans: Vec<Span>, extra: Option<Scope>, cx: &mut Context<Self>) {
        if spans.is_empty() || !self.query.same(&self.meta.query) {
            return;
        }
        if matches!(self.meta.source, Source::Live(_)) {
            let mut available = false;
            let mut missing = false;
            for &range in &spans {
                let state = self.meta.ledger.availability(range);
                available |= state != Availability::Expired;
                missing |= state != Availability::Full;
            }
            if !available {
                self.status = "Original packets have expired from the live buffer".into();
                cx.notify();
                return;
            }
            if missing {
                self.status =
                    "Some original packets have expired · showing retained matches".into();
            }
        }
        let time = if let &[(a, b)] = spans.as_slice() {
            Scope::Time(a, b)
        } else {
            Scope::Intervals(spans)
        };
        // A one-second bin can straddle the playhead, including other frames
        // with the same timestamp. Never inspect future frames from that bin.
        let through = self.telemetry.last.map(Scope::ThroughFrame);
        self.focus_scopes(
            std::iter::once(time).chain(extra).chain(through),
            View::Packets,
            None,
            cx,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_counts_only_visible_frames_and_keeps_previous_pages() {
        let packets: Vec<_> = [(1, 124), (2, 124), (3, 125), (4, 130)]
            .into_iter()
            .map(|(id, sec)| {
                let mut p = Packet::default();
                p.frame.id = id;
                p.frame.original_len = 100;
                p.frame.ts_ns = sec * SECOND + id;
                Arc::new(p)
            })
            .collect();
        let mut t = Telemetry::default();
        t.feed(&packets[..1], packets[0].frame.ts_ns);
        let frozen = Report::build(&t.replay, 60);
        assert!(!t.feed(&packets[..1], packets[0].frame.ts_ns));
        t.feed(&packets[..2], packets[1].frame.ts_ns);
        t.feed(&packets[2..3], 129 * SECOND);
        assert_eq!(frozen.totals.bytes, 100);
        assert_eq!(t.replay.end(), 129);
        assert_eq!(Report::build(&t.replay, 60).totals.bytes, 300);
        t.feed(&packets[..1], 124 * SECOND);
        assert_eq!(Report::build(&t.replay, 60).totals.bytes, 100);
        t.stop_replay();
        assert!(Report::build(&t.replay, 60).bins.is_empty());
    }
}
