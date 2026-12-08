//! Fair sustained GPU anomaly monitor for detecting local LLM inference without
//! penalizing brief OS/UI GPU spikes.

use std::sync::Mutex;

/// Default sustained high-GPU + high-VRAM duration before terminating an exam (20 minutes).
pub const DEFAULT_GPU_SUSTAINED_LIMIT_SECS: u64 = 1200;

/// Minimum GPU core utilization (%) required to consider a sample anomalous.
pub const GPU_UTIL_THRESHOLD_PERCENT: u8 = 70;

/// Minimum VRAM increase above baseline (MiB) required alongside high GPU utilization.
pub const VRAM_DELTA_THRESHOLD_MIB: u64 = 1500;

/// Minimum absolute VRAM usage (MiB) that satisfies the VRAM condition alongside high GPU utilization.
pub const VRAM_ABSOLUTE_THRESHOLD_MIB: u64 = 2500;

/// Point-in-time GPU telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuSample {
    pub gpu_util_percent: u8,
    pub vram_used_mib: u64,
    pub vram_total_mib: u64,
    pub top_compute_process: Option<String>,
}

/// Action recommended by [`GpuAnomalyTracker`] after evaluating a sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuMonitorAction {
    None,
    Warning(String),
    Terminate(String),
}

/// Abstraction for sampling GPU utilization and VRAM usage.
pub trait GpuProbe: Send + Sync {
    fn sample(&self) -> Option<GpuSample>;
}

/// No-op GPU probe used in unit tests and environments without GPU telemetry.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopGpuProbe;

impl GpuProbe for NoopGpuProbe {
    fn sample(&self) -> Option<GpuSample> {
        None
    }
}

/// Deterministic mock GPU probe for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockGpuProbe {
    next: Mutex<Option<GpuSample>>,
}

impl MockGpuProbe {
    pub fn new(sample: Option<GpuSample>) -> Self {
        Self {
            next: Mutex::new(sample),
        }
    }

    pub fn set_sample(&self, sample: Option<GpuSample>) {
        if let Ok(mut guard) = self.next.lock() {
            *guard = sample;
        }
    }
}

impl GpuProbe for MockGpuProbe {
    fn sample(&self) -> Option<GpuSample> {
        self.next.lock().ok().and_then(|g| g.clone())
    }
}

/// Production NVIDIA GPU probe backed by `nvidia-smi`.
///
/// Gracefully returns `None` when `nvidia-smi` is not installed or no NVIDIA GPU is present.
#[derive(Debug, Default, Clone, Copy)]
pub struct NvidiaSmiGpuProbe;

impl GpuProbe for NvidiaSmiGpuProbe {
    fn sample(&self) -> Option<GpuSample> {
        let output = std::process::Command::new("nvidia-smi")
            .args([
                "--query-gpu=utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        parse_nvidia_smi_output(&text)
    }
}

/// Parses CSV output from `nvidia-smi --query-gpu=utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits`.
///
/// If multiple GPUs are present, selects the GPU with the highest VRAM usage.
pub fn parse_nvidia_smi_output(csv: &str) -> Option<GpuSample> {
    let mut best: Option<GpuSample> = None;

    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let util = parts[0].parse::<u8>().ok()?;
        let vram_used = parts[1].parse::<u64>().ok()?;
        let vram_total = parts[2].parse::<u64>().ok()?;

        let candidate = GpuSample {
            gpu_util_percent: util,
            vram_used_mib: vram_used,
            vram_total_mib: vram_total,
            top_compute_process: None,
        };

        if best
            .as_ref()
            .is_none_or(|b| candidate.vram_used_mib > b.vram_used_mib)
        {
            best = Some(candidate);
        }
    }

    best
}

/// Stateful sustained-anomaly tracker that ignores brief OS/UI GPU spikes and only
/// warns at 50% and terminates at 100% of `sustained_limit_secs`.
#[derive(Debug, Clone)]
pub struct GpuAnomalyTracker {
    sustained_limit_secs: u64,
    baseline_vram_mib: Option<u64>,
    sustained_secs: u64,
    warning_emitted: bool,
    terminated: bool,
}

impl GpuAnomalyTracker {
    pub fn new(sustained_limit_secs: u64) -> Self {
        Self {
            sustained_limit_secs: sustained_limit_secs.max(2),
            baseline_vram_mib: None,
            sustained_secs: 0,
            warning_emitted: false,
            terminated: false,
        }
    }

    pub fn reset(&mut self) {
        self.baseline_vram_mib = None;
        self.sustained_secs = 0;
        self.warning_emitted = false;
        self.terminated = false;
    }

    pub fn sustained_secs(&self) -> u64 {
        self.sustained_secs
    }

    /// Evaluates a GPU sample over `elapsed_secs` and returns whether to ignore, warn (50%),
    /// or terminate (100%).
    pub fn record_sample(&mut self, sample: &GpuSample, elapsed_secs: u64) -> GpuMonitorAction {
        if self.terminated {
            return GpuMonitorAction::None;
        }

        let baseline = *self.baseline_vram_mib.get_or_insert(sample.vram_used_mib);
        let high_util = sample.gpu_util_percent >= GPU_UTIL_THRESHOLD_PERCENT;
        let high_vram = sample.vram_used_mib >= baseline.saturating_add(VRAM_DELTA_THRESHOLD_MIB)
            || sample.vram_used_mib >= VRAM_ABSOLUTE_THRESHOLD_MIB;

        if !(high_util && high_vram) {
            // Brief or non-sustained GPU spikes immediately reset the counter.
            self.sustained_secs = 0;
            return GpuMonitorAction::None;
        }

        self.sustained_secs = self.sustained_secs.saturating_add(elapsed_secs);

        let proc_note = sample
            .top_compute_process
            .as_deref()
            .map(|p| format!(" process={p}"))
            .unwrap_or_default();
        let detail = format!(
            "sustained={}s/{}s gpu_util={}% vram={}/{}MiB baseline={}MiB{}",
            self.sustained_secs,
            self.sustained_limit_secs,
            sample.gpu_util_percent,
            sample.vram_used_mib,
            sample.vram_total_mib,
            baseline,
            proc_note
        );

        if self.sustained_secs >= self.sustained_limit_secs {
            self.terminated = true;
            return GpuMonitorAction::Terminate(detail);
        }

        let warning_threshold = self.sustained_limit_secs / 2;
        if !self.warning_emitted && self.sustained_secs >= warning_threshold {
            self.warning_emitted = true;
            return GpuMonitorAction::Warning(detail);
        }

        GpuMonitorAction::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvidia_smi_csv_output() {
        let csv = "12, 640, 8192\n85, 4200, 12288\n";
        let sample = parse_nvidia_smi_output(csv).expect("valid sample");
        assert_eq!(sample.gpu_util_percent, 85);
        assert_eq!(sample.vram_used_mib, 4200);
        assert_eq!(sample.vram_total_mib, 12288);

        assert!(parse_nvidia_smi_output("").is_none());
    }

    #[test]
    fn brief_gpu_spikes_reset_without_warning_or_termination() {
        let mut tracker = GpuAnomalyTracker::new(1200);
        let normal = GpuSample {
            gpu_util_percent: 15,
            vram_used_mib: 600,
            vram_total_mib: 8192,
            top_compute_process: None,
        };
        let spike = GpuSample {
            gpu_util_percent: 95,
            vram_used_mib: 4000,
            vram_total_mib: 8192,
            top_compute_process: None,
        };

        // Baseline captured at 600 MiB
        assert_eq!(tracker.record_sample(&normal, 10), GpuMonitorAction::None);
        // 500s spike (< 50% of 1200s)
        assert_eq!(tracker.record_sample(&spike, 500), GpuMonitorAction::None);
        assert_eq!(tracker.sustained_secs(), 500);
        // Normal sample resets sustained counter to 0
        assert_eq!(tracker.record_sample(&normal, 5), GpuMonitorAction::None);
        assert_eq!(tracker.sustained_secs(), 0);
        // Another 500s spike still does not trigger warning
        assert_eq!(tracker.record_sample(&spike, 500), GpuMonitorAction::None);
        assert_eq!(tracker.sustained_secs(), 500);
    }

    #[test]
    fn sustained_high_gpu_and_vram_warns_at_50_percent_and_terminates_at_100_percent() {
        let mut tracker = GpuAnomalyTracker::new(1200);
        let baseline = GpuSample {
            gpu_util_percent: 10,
            vram_used_mib: 500,
            vram_total_mib: 8192,
            top_compute_process: None,
        };
        let llm_load = GpuSample {
            gpu_util_percent: 88,
            vram_used_mib: 3500,
            vram_total_mib: 8192,
            top_compute_process: Some("python.exe".into()),
        };

        assert_eq!(tracker.record_sample(&baseline, 1), GpuMonitorAction::None);
        assert_eq!(
            tracker.record_sample(&llm_load, 599),
            GpuMonitorAction::None
        );

        // At 600s (50%) -> Warning (once)
        assert!(matches!(
            tracker.record_sample(&llm_load, 1),
            GpuMonitorAction::Warning(_)
        ));
        // Further samples before 1200s do not re-emit warning
        assert_eq!(
            tracker.record_sample(&llm_load, 599),
            GpuMonitorAction::None
        );

        // At 1200s (100%) -> Terminate
        assert!(matches!(
            tracker.record_sample(&llm_load, 1),
            GpuMonitorAction::Terminate(_)
        ));
    }
}
