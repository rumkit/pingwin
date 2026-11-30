//! The ping RTT chart: downsampling and the server-side SVG.
//!
//! # Downsampling
//!
//! A year of 5-minute checks is about 105 000 points, far too many for a small SVG
//! (and for the eye). [`downsample`] reduces the series to at most `max_buckets`
//! points by cutting the time axis into equal-width buckets and keeping, per bucket,
//! the **minimum, average and maximum** RTT and the **number of lost pings**. The
//! chart draws the average as a line and min..max as a thin vertical band, so a
//! short spike is still visible after averaging. A series that already fits is
//! passed through unchanged (each point its own bucket).
//!
//! A bucket's width is `ceil((last - first + 1) / max_buckets)` milliseconds and a
//! point belongs to bucket `(t - first) / width`. Empty buckets are simply absent,
//! so gaps in the data stay gaps.

use std::fmt::Write;

use super::timefmt::TimeFmt;

/// One drawn point: the summary of all pings that fell into one time bucket.
#[derive(Debug, Clone, PartialEq)]
pub struct Bucket {
    /// Time of the bucket (mean of its samples), Unix ms.
    pub at_ms: i64,
    pub min: Option<u16>,
    pub avg: Option<f64>,
    pub max: Option<u16>,
    /// Pings in this bucket without a reply.
    pub lost: u32,
}

/// Reduce `points` (`(time_ms, rtt)`, ascending by time, `None` = lost) to at most
/// `max_buckets` buckets. See the module docs.
pub fn downsample(points: &[(i64, Option<u16>)], max_buckets: usize) -> Vec<Bucket> {
    let (Some(first), Some(last)) = (points.first(), points.last()) else {
        return Vec::new();
    };
    let max_buckets = max_buckets.max(1);
    if points.len() <= max_buckets {
        return points
            .iter()
            .map(|&(t, rtt)| Bucket {
                at_ms: t,
                min: rtt,
                avg: rtt.map(f64::from),
                max: rtt,
                lost: u32::from(rtt.is_none()),
            })
            .collect();
    }
    let span = last.0 - first.0 + 1;
    let width = (span + max_buckets as i64 - 1) / max_buckets as i64;
    let mut out = Vec::new();
    let mut i = 0;
    while i < points.len() {
        let index = (points[i].0 - first.0) / width;
        let mut j = i;
        let (mut t_sum, mut rtt_sum, mut replies, mut lost) = (0i128, 0u64, 0u32, 0u32);
        let (mut min, mut max) = (None::<u16>, None::<u16>);
        while j < points.len() && (points[j].0 - first.0) / width == index {
            t_sum += i128::from(points[j].0);
            match points[j].1 {
                Some(rtt) => {
                    rtt_sum += u64::from(rtt);
                    replies += 1;
                    min = Some(min.map_or(rtt, |m| m.min(rtt)));
                    max = Some(max.map_or(rtt, |m| m.max(rtt)));
                }
                None => lost += 1,
            }
            j += 1;
        }
        let n = (j - i) as i128;
        out.push(Bucket {
            at_ms: i64::try_from(t_sum / n).unwrap_or(points[i].0),
            min,
            avg: (replies > 0).then(|| rtt_sum as f64 / f64::from(replies)),
            max,
            lost,
        });
        i = j;
    }
    out
}

// ------------------------------------------------------------------ drawing

const WIDTH: f64 = 720.0;
const HEIGHT: f64 = 220.0;
const PLOT_L: f64 = 50.0;
const PLOT_R: f64 = WIDTH - 10.0;
const PLOT_T: f64 = 8.0;
const PLOT_B: f64 = 170.0;
const LOST_Y: f64 = 182.0;
const X_TICKS: i64 = 4;

/// Round `max` up to a "nice" axis top and pick a tick step: returns `(step, top)`.
fn nice_scale(max: f64) -> (f64, f64) {
    let max = max.max(1.0);
    let mut magnitude = 1.0;
    loop {
        for mult in [1.0, 2.0, 5.0] {
            let step = magnitude * mult;
            if (max / step).ceil() <= 4.0 {
                return (step, (max / step).ceil() * step);
            }
        }
        magnitude *= 10.0;
    }
}

/// The 99th percentile of the buckets' maximum RTT (the top of each drawn band, which
/// is at least its average): the y-axis is scaled to this, not to the overall maximum, so a single spike cannot flatten the rest of the chart. Values
/// above the axis top are clipped and marked (see [`render_rtt_svg`]). With fewer
/// than 100 buckets this is the largest value, so nothing is clipped.
fn scale_value(buckets: &[Bucket]) -> f64 {
    let mut maxes: Vec<f64> = buckets
        .iter()
        .filter_map(|b| b.max)
        .map(f64::from)
        .collect();
    if maxes.is_empty() {
        return 0.0;
    }
    maxes.sort_by(f64::total_cmp);
    let index = (maxes.len() * 99).div_ceil(100).max(1) - 1;
    maxes[index]
}

/// The median gap between neighbouring buckets; the line is broken where a gap is
/// more than three times that (missing data), not drawn straight across it.
fn break_gap(buckets: &[Bucket]) -> i64 {
    let mut gaps: Vec<i64> = buckets
        .windows(2)
        .map(|w| w[1].at_ms - w[0].at_ms)
        .collect();
    if gaps.is_empty() {
        return i64::MAX;
    }
    gaps.sort_unstable();
    gaps[gaps.len() / 2].saturating_mul(3).max(1)
}

/// The largest RTT among the clipped buckets (for the note).
fn clipped_max(clipped: &[&Bucket]) -> u16 {
    clipped.iter().filter_map(|b| b.max).max().unwrap_or(0)
}

/// Draw the RTT chart for `[start, end]`: the average as a line, min..max as a
/// band, lost pings as ticks under the plot. Returns a note-free SVG; an empty
/// series is the caller's business ("no data" text instead of a chart).
///
/// The y-axis ends at a round number above the p99 of the bucket maxima
/// ([`scale_value`]). Anything above it is clipped to the top edge and marked with a
/// small triangle at its x position, and the chart says "values above N ms are
/// clipped", so one outlier neither flattens the chart nor goes unnoticed.
pub fn render_rtt_svg(buckets: &[Bucket], start: i64, end: i64, fmt: &TimeFmt) -> String {
    let span = (end - start).max(1);
    let x_of = |ms: i64| PLOT_L + (PLOT_R - PLOT_L) * (ms - start) as f64 / span as f64;
    let (step, top) = nice_scale(scale_value(buckets));
    let y_of = |rtt: f64| PLOT_B - (PLOT_B - PLOT_T) * rtt.min(top) / top;
    let clipped: Vec<&Bucket> = buckets
        .iter()
        .filter(|b| b.max.is_some_and(|m| f64::from(m) > top))
        .collect();

    let mut svg = String::new();
    let _ = write!(
        svg,
        "<svg class=\"rtt-chart\" viewBox=\"0 0 {WIDTH} {HEIGHT}\" role=\"img\" \
         aria-label=\"Ping round-trip time from {} to {}, up to {top} ms{}\">",
        fmt.minute(start),
        fmt.minute(end),
        if clipped.is_empty() {
            String::new()
        } else {
            format!(
                " (higher values are clipped, maximum {} ms)",
                clipped_max(&clipped)
            )
        }
    );
    // Horizontal grid lines with their labels.
    let mut tick = 0.0;
    while tick <= top + 1e-9 {
        let y = y_of(tick);
        let _ = write!(
            svg,
            "<line class=\"grid\" x1=\"{PLOT_L}\" y1=\"{y:.1}\" x2=\"{PLOT_R}\" y2=\"{y:.1}\"/>\
             <text class=\"chart-tick\" text-anchor=\"end\" x=\"{:.1}\" y=\"{:.1}\">{tick} ms</text>",
            PLOT_L - 4.0,
            y + 4.0
        );
        tick += step;
    }
    // Min..max band: one vertical segment per bucket that has a spread.
    let mut band = String::new();
    for b in buckets {
        if let (Some(lo), Some(hi)) = (b.min, b.max)
            && lo != hi
        {
            let _ = write!(
                band,
                "M{:.1} {:.1}V{:.1}",
                x_of(b.at_ms),
                y_of(f64::from(lo)),
                y_of(f64::from(hi))
            );
        }
    }
    if !band.is_empty() {
        let _ = write!(svg, "<path class=\"rtt-band\" d=\"{band}\"/>");
    }
    // Average line, broken at gaps and at buckets without any reply.
    let gap = break_gap(buckets);
    let mut line = String::new();
    let mut prev: Option<i64> = None;
    for b in buckets {
        let Some(avg) = b.avg else {
            prev = None;
            continue;
        };
        let cmd = match prev {
            Some(p) if b.at_ms - p <= gap => 'L',
            _ => 'M',
        };
        let _ = write!(line, "{cmd}{:.1} {:.1}", x_of(b.at_ms), y_of(avg));
        prev = Some(b.at_ms);
    }
    if !line.is_empty() {
        let _ = write!(svg, "<path class=\"rtt-line\" d=\"{line}\"/>");
    }
    // Dots for sparse series (a line alone hides isolated points).
    if buckets.len() <= 150 {
        for b in buckets {
            if let Some(avg) = b.avg {
                let _ = write!(
                    svg,
                    "<circle class=\"rtt-dot\" cx=\"{:.1}\" cy=\"{:.1}\" r=\"2\"/>",
                    x_of(b.at_ms),
                    y_of(avg)
                );
            }
        }
    }
    // Lost pings: a red tick under the plot at the bucket's time.
    let mut lost = String::new();
    for b in buckets.iter().filter(|b| b.lost > 0) {
        let _ = write!(lost, "M{:.1} {LOST_Y}v10", x_of(b.at_ms));
    }
    if !lost.is_empty() {
        let _ = write!(svg, "<path class=\"lost-mark\" d=\"{lost}\"/>");
    }
    // Clipped values: a triangle at the top edge per bucket, plus a note.
    if !clipped.is_empty() {
        let mut marks = String::new();
        for b in &clipped {
            let x = x_of(b.at_ms);
            let _ = write!(marks, "M{:.1} {:.1}l-3 -6h6z", x, PLOT_T - 1.0);
        }
        let _ = write!(svg, "<path class=\"clip-mark\" d=\"{marks}\"/>");
        let _ = write!(
            svg,
            "<text class=\"chart-tick\" text-anchor=\"end\" x=\"{PLOT_R}\" y=\"{LOST_Y}\">             above {top} ms clipped (max {} ms)</text>",
            clipped_max(&clipped)
        );
    }
    // X axis labels.
    for t in 0..=X_TICKS {
        let ms = start + span * t / X_TICKS;
        let anchor = match t {
            0 => "start",
            X_TICKS => "end",
            _ => "middle",
        };
        let _ = write!(
            svg,
            "<text class=\"chart-tick\" text-anchor=\"{anchor}\" x=\"{:.1}\" y=\"{}\">{}</text>",
            x_of(ms),
            HEIGHT - 6.0,
            fmt.axis(ms, span)
        );
    }
    svg.push_str("</svg>");
    svg
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::tz::TimeZone;

    fn series(n: usize) -> Vec<(i64, Option<u16>)> {
        (0..n)
            .map(|i| (i as i64 * 1000, Some(10 + (i % 7) as u16)))
            .collect()
    }

    #[test]
    fn short_series_passes_through() {
        let pts = vec![(0, Some(5)), (1000, None), (2000, Some(7))];
        let b = downsample(&pts, 500);
        assert_eq!(b.len(), 3);
        assert_eq!(b[0].avg, Some(5.0));
        assert_eq!(b[1].lost, 1);
        assert_eq!(b[1].avg, None);
    }

    #[test]
    fn empty_series_gives_no_buckets() {
        assert!(downsample(&[], 500).is_empty());
    }

    #[test]
    fn long_series_is_reduced_to_the_bucket_limit_keeping_min_avg_max() {
        let mut pts = series(10_000);
        pts[5_000].1 = Some(900); // a spike
        pts[5_001].1 = None; // a lost ping
        let b = downsample(&pts, 500);
        assert!(b.len() <= 500, "{}", b.len());
        assert!(b.len() > 400, "{}", b.len());
        // Nothing is lost on the way: total lost pings and the global max survive.
        assert_eq!(b.iter().map(|x| x.lost).sum::<u32>(), 1);
        assert_eq!(b.iter().filter_map(|x| x.max).max(), Some(900));
        // Buckets are ascending in time and min <= avg <= max.
        assert!(b.windows(2).all(|w| w[0].at_ms < w[1].at_ms));
        for x in &b {
            if let (Some(lo), Some(avg), Some(hi)) = (x.min, x.avg, x.max) {
                assert!(f64::from(lo) <= avg && avg <= f64::from(hi));
            }
        }
    }

    #[test]
    fn gaps_in_the_data_stay_gaps() {
        let mut pts = series(600);
        pts.retain(|(t, _)| !(200_000..400_000).contains(t));
        let b = downsample(&pts, 100);
        assert!(!b.iter().any(|x| (210_000..390_000).contains(&x.at_ms)));
    }

    #[test]
    fn nice_scale_picks_round_tops() {
        assert_eq!(nice_scale(0.0), (1.0, 1.0));
        assert_eq!(nice_scale(23.0), (10.0, 30.0));
        assert_eq!(nice_scale(900.0), (500.0, 1000.0));
        assert_eq!(nice_scale(4.0), (1.0, 4.0));
    }

    #[test]
    fn one_spike_does_not_flatten_the_axis_and_is_marked_as_clipped() {
        let fmt = TimeFmt::new(TimeZone::UTC);
        // 1000 points of ~10-16 ms, one 5000 ms spike; 200 buckets of 5 points.
        let mut pts = series(1000);
        pts[500].1 = Some(5000);
        let b = downsample(&pts, 200);
        // The spike's bucket is one of 200 buckets: above p99.
        assert!(scale_value(&b) < 100.0, "{}", scale_value(&b));
        let svg = render_rtt_svg(&b, 0, 1_000_000, &fmt);
        assert!(svg.contains("clip-mark"));
        assert!(svg.contains("clipped (max 5000 ms)"));
        assert!(!svg.contains(">5000 ms<"), "axis must not reach the spike");
        // Without an outlier there is nothing to clip.
        let calm = render_rtt_svg(&downsample(&series(1000), 200), 0, 1_000_000, &fmt);
        assert!(!calm.contains("clip-mark"));
    }

    #[test]
    fn svg_is_small_for_a_long_series_and_marks_losses() {
        let fmt = TimeFmt::new(TimeZone::UTC);
        let mut pts = series(100_000);
        pts[10].1 = None;
        let b = downsample(&pts, 500);
        let svg = render_rtt_svg(&b, 0, 100_000_000, &fmt);
        assert!(svg.len() < 40_000, "{}", svg.len());
        assert!(svg.contains("rtt-line"));
        assert!(svg.contains("lost-mark"));
        assert!(!svg.contains("style="));
        assert!(svg.contains("role=\"img\""));
    }

    #[test]
    fn line_breaks_at_buckets_without_a_reply() {
        let fmt = TimeFmt::new(TimeZone::UTC);
        let pts = vec![(0, Some(5)), (1000, None), (2000, Some(7)), (3000, Some(8))];
        let svg = render_rtt_svg(&downsample(&pts, 500), 0, 3000, &fmt);
        // Two separate sub-paths: M .. then M .. L ..
        let d = svg.split("rtt-line\" d=\"").nth(1).unwrap();
        let d = d.split('"').next().unwrap();
        assert_eq!(d.matches('M').count(), 2, "{d}");
        assert_eq!(d.matches('L').count(), 1, "{d}");
    }
}
