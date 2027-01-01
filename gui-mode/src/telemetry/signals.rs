use super::*;

// A baseline must precede the event. Zeros do not turn a first observation
// into a spike, and the newest incomplete bin is normalized by its duration.
fn strongest(bins: &[Bin], value: impl Fn(&Totals) -> f64) -> Option<(usize, f64)> {
    let mut best = None;
    for (i, bin) in bins.iter().enumerate() {
        let n = value(&bin.totals);
        if n <= 0. {
            continue;
        }
        let mut prior = [0.; 12];
        let mut count = 0;
        for b in &bins[i.saturating_sub(12)..i] {
            let v = value(&b.totals);
            if v > 0. {
                prior[count] = v;
                count += 1;
            }
        }
        if count < 3 {
            continue;
        }
        prior[..count].sort_unstable_by(f64::total_cmp);
        let ratio = n / prior[count / 2];
        if ratio >= 3. && best.is_none_or(|(_, v)| ratio >= v) {
            best = Some((i, ratio));
        }
    }
    best
}

fn contributor(report: &Report, i: usize) -> Option<(&Key, Volume)> {
    let range = report.bins[i].range;
    let mut volumes = HashMap::<&Key, (Volume, u64)>::new();
    for (_, tick) in report.ledger.seconds(range) {
        for (key, v) in &tick.connections {
            volumes.entry(key).or_default().0.include(v);
        }
    }
    // Attribute by increase, not just total size: a large steady flow can
    // otherwise hide a newly arrived small sender behind every warning.
    let start = report.bins[i.saturating_sub(12)].range.0;
    for (_, tick) in report.ledger.seconds((start, range.0 - 1)) {
        for (key, v) in &tick.connections {
            if let Some((_, before)) = volumes.get_mut(key) {
                *before += v.bytes;
            }
        }
    }
    let elapsed = (range.0 - start) as f64 / SECOND as f64;
    volumes
        .into_iter()
        .map(|(key, (v, before))| {
            (
                key,
                v,
                v.bytes as f64 / report.bins[i].totals.seconds - before as f64 / elapsed,
            )
        })
        .filter(|(_, _, delta)| *delta > 0.)
        .max_by(|a, b| a.2.total_cmp(&b.2).then_with(|| a.0.cmp(b.0)))
        .map(|(key, v, _)| (key, v))
}

// Compare the same session across bins. A steady high-latency connection is
// not the offender just because it has the largest absolute RTT in a bin.
fn latency_increase(report: &Report) -> Option<Signal> {
    let mut history = HashMap::<&Key, Vec<(usize, u64)>>::new();
    let mut best: Option<(f64, usize, &Key, Volume)> = None;
    for (i, bin) in report.bins.iter().enumerate() {
        if bin.totals.p95_ms.is_none() {
            continue;
        }
        let mut active = HashMap::<&Key, Volume>::new();
        for (_, tick) in report.ledger.seconds(bin.range) {
            for (key, v) in &tick.connections {
                if v.highest_rtt.is_some() {
                    active.entry(key).or_default().include(v);
                }
            }
        }
        for (key, v) in active {
            let ns = v.highest_rtt.unwrap();
            let prior = history.entry(key).or_default();
            prior.retain(|&(index, _)| index + 12 >= i);
            if prior.len() >= 3 {
                let mut sample = [0; 12];
                for (dst, &(_, n)) in sample.iter_mut().zip(prior.iter()) {
                    *dst = n;
                }
                let median = *sample[..prior.len()].select_nth_unstable(prior.len() / 2).1;
                if median > 0 {
                    let ratio = ns as f64 / median as f64;
                    if ratio >= 3. && best.is_none_or(|(score, ..)| ratio >= score) {
                        best = Some((ratio, i, key, v));
                    }
                }
            }
            if ns != 0 {
                prior.push((i, ns));
            }
        }
    }
    let (ratio, i, key, v) = best?;
    let (k, id) = key;
    let range = report.bins[i].range;
    let packets = report
        .ledger
        .seconds(range)
        .filter_map(|(_, t)| t.connections.get(key))
        .map(|v| v.packets)
        .sum();
    let peer = if v.a_first { k.b } else { k.a };
    Some(Signal {
        title: "RTT increase",
        range,
        packets,
        scope: Some(Scope::Connection(k.clone(), *id)),
        detail: format!(
            "{:.2} ms peak · {ratio:.1}× baseline\n{} · {peer}",
            v.highest_rtt.unwrap() as f64 / 1e6,
            v.label
        ),
    })
}

fn first_peer(report: &Report) -> Option<Signal> {
    let mut seen = HashSet::new();
    let mut latest = None;
    let mut active = false;
    for (sec, tick) in report.ledger.seconds(report.range) {
        let mut candidate = None;
        // Compare to preceding seconds, not to hash-table iteration order.
        for ((key, _), v) in &tick.connections {
            let (src, dst) = if v.a_first {
                (key.a, key.b)
            } else {
                (key.b, key.a)
            };
            if active
                && let Some(peer) = [dst.ip(), src.ip()]
                    .into_iter()
                    .find(|ip| !seen.contains(ip))
            {
                candidate = candidate.max(Some((v.bytes, peer, v.label)));
            }
        }
        for (key, _) in tick.connections.keys() {
            seen.insert(key.a.ip());
            seen.insert(key.b.ip());
        }
        if let Some((_, ip, label)) = candidate {
            latest = Some((sec, ip, label, tick));
        }
        active |= !tick.connections.is_empty();
    }
    let (sec, ip, label, tick) = latest?;
    let packets = tick
        .connections
        .iter()
        .filter(|((k, _), _)| k.a.ip() == ip || k.b.ip() == ip)
        .map(|(_, v)| v.packets)
        .sum();
    Some(Signal {
        title: "New endpoint",
        detail: format!("{ip} · {label} · first seen in this window"),
        range: span(sec, sec),
        scope: Some(Scope::Host(ip)),
        packets,
    })
}

pub(super) fn signals(report: &Report) -> Vec<Signal> {
    let mut out = Vec::new();
    if let Some((i, ratio)) = strongest(&report.bins, |t| t.bytes as f64 / t.seconds) {
        let b = report.bins[i];
        let mut signal = Signal {
            title: "Traffic spike",
            detail: format!(
                "{} · {ratio:.1}× baseline",
                rate(b.totals.bytes as f64 / b.totals.seconds)
            ),
            range: b.range,
            scope: None,
            packets: b.totals.packets,
        };
        if let Some(((k, id), v)) = contributor(report, i) {
            let peer = if v.a_first { k.b } else { k.a };
            signal
                .detail
                .push_str(&format!("\nLargest increase: {} · {peer}", v.label));
            signal.scope = Some(Scope::Connection(k.clone(), *id));
            signal.packets = v.packets;
        }
        out.push(signal);
    }
    if let Some(signal) = latency_increase(report) {
        out.push(signal);
    }
    if let Some(b) = report
        .bins
        .iter()
        .filter(|b| b.totals.retries >= 3)
        .max_by_key(|b| b.totals.retries)
    {
        out.push(Signal {
            title: "Retry burst",
            detail: format!(
                "{} suspected TCP retransmissions in {:.0} s",
                b.totals.retries, b.totals.seconds
            ),
            range: b.range,
            scope: Some(Scope::Retries),
            packets: b.totals.retries,
        });
    }
    if let Some(peer) = first_peer(report) {
        out.push(peer);
    }
    out
}
