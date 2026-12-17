use std::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

pub struct WindowLatency {
    latency_us_window: Vec<AtomicU32>,
    latency_us_window_index: AtomicU32,
    latency_us_window_size: u32,

    sum: AtomicU32,
    count: AtomicU32,
}

impl std::fmt::Debug for WindowLatency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowLatency")
            .field("count", &self.count)
            .field("window_size", &self.latency_us_window_size)
            .field("window_latency", &self.get_latency_us::<u32>())
            .finish()
    }
}

impl WindowLatency {
    pub fn new(window_size: u32) -> Self {
        Self {
            latency_us_window: (0..window_size).map(|_| AtomicU32::new(0)).collect(),
            latency_us_window_index: AtomicU32::new(0),
            latency_us_window_size: window_size,

            sum: AtomicU32::new(0),
            count: AtomicU32::new(0),
        }
    }

    pub fn record_latency(&self, latency_us: u32) {
        let index = self.latency_us_window_index.fetch_add(1, Relaxed);
        if self.count.load(Relaxed) < self.latency_us_window_size {
            self.count.fetch_add(1, Relaxed);
        }

        let index = index % self.latency_us_window_size;
        let old_lat = self.latency_us_window[index as usize].swap(latency_us, Relaxed);

        if old_lat < latency_us {
            self.sum.fetch_add(latency_us - old_lat, Relaxed);
        } else {
            self.sum.fetch_sub(old_lat - latency_us, Relaxed);
        }
    }

    pub fn count(&self) -> u32 {
        self.count.load(Relaxed)
    }

    pub fn sum(&self) -> u32 {
        self.sum.load(Relaxed)
    }

    /// Reads `(count, sum)` for this window. The single recording task reads
    /// its snapshot immediately after recording, so the pair is coherent for
    /// that caller; other readers already tolerate the same relaxed fields.
    pub fn snapshot(&self) -> (u32, u32) {
        (self.count(), self.sum())
    }

    pub fn get_latency_us<T: From<u32> + std::ops::Div<Output = T>>(&self) -> T {
        let count = self.count.load(Relaxed);
        let sum = self.sum.load(Relaxed);
        if count == 0 {
            0.into()
        } else {
            (T::from(sum)) / T::from(count)
        }
    }

    /// Nearest-rank percentile over the recorded window. Returns `None` when
    /// the window has no samples; the single writer may wrap concurrently, so
    /// values are an approximate snapshot like the other relaxed readers.
    pub fn percentile_latency_us(&self, percentile: u8) -> Option<u32> {
        let count = self.count.load(Relaxed) as usize;
        if count == 0 {
            return None;
        }
        let count = count.min(self.latency_us_window_size as usize);
        let next = self.latency_us_window_index.load(Relaxed);
        let start = next.wrapping_sub(count as u32);
        let mut values = Vec::with_capacity(count);
        for offset in 0..count {
            let slot = start.wrapping_add(offset as u32) % self.latency_us_window_size;
            values.push(self.latency_us_window[slot as usize].load(Relaxed));
        }
        values.sort_unstable();
        let percentile = usize::from(percentile.clamp(1, 100));
        let rank = (count * percentile).div_ceil(100).clamp(1, count);
        values.get(rank - 1).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_latency_uses_nearest_rank_and_window_rollover() {
        let window = WindowLatency::new(32);
        assert_eq!(window.percentile_latency_us(95), None);
        for value in 1..=32u32 {
            window.record_latency(value);
        }
        assert_eq!(window.percentile_latency_us(95), Some(31));
        assert_eq!(window.get_latency_us::<u32>(), 16);
        for value in 33..=40u32 {
            window.record_latency(value);
        }
        assert_eq!(window.percentile_latency_us(95), Some(39));
        assert_eq!(window.percentile_latency_us(100), Some(40));
    }

    #[test]
    fn single_sample_is_its_own_p95() {
        let window = WindowLatency::new(32);
        window.record_latency(10_000);
        assert_eq!(window.percentile_latency_us(95), Some(10_000));
    }
}

#[derive(Debug)]
pub struct Throughput {
    tx_bytes: UnsafeCell<u64>,
    rx_bytes: UnsafeCell<u64>,
    tx_packets: UnsafeCell<u64>,
    rx_packets: UnsafeCell<u64>,
}

impl Clone for Throughput {
    fn clone(&self) -> Self {
        Self {
            tx_bytes: UnsafeCell::new(unsafe { *self.tx_bytes.get() }),
            rx_bytes: UnsafeCell::new(unsafe { *self.rx_bytes.get() }),
            tx_packets: UnsafeCell::new(unsafe { *self.tx_packets.get() }),
            rx_packets: UnsafeCell::new(unsafe { *self.rx_packets.get() }),
        }
    }
}

unsafe impl Send for Throughput {}
unsafe impl Sync for Throughput {}

impl Default for Throughput {
    fn default() -> Self {
        Self {
            tx_bytes: UnsafeCell::new(0),
            rx_bytes: UnsafeCell::new(0),
            tx_packets: UnsafeCell::new(0),
            rx_packets: UnsafeCell::new(0),
        }
    }
}

impl Throughput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tx_bytes(&self) -> u64 {
        unsafe { *self.tx_bytes.get() }
    }

    pub fn rx_bytes(&self) -> u64 {
        unsafe { *self.rx_bytes.get() }
    }

    pub fn tx_packets(&self) -> u64 {
        unsafe { *self.tx_packets.get() }
    }

    pub fn rx_packets(&self) -> u64 {
        unsafe { *self.rx_packets.get() }
    }

    pub fn record_tx_bytes(&self, bytes: u64) {
        unsafe {
            *self.tx_bytes.get() += bytes;
            *self.tx_packets.get() += 1;
        }
    }

    pub fn record_rx_bytes(&self, bytes: u64) {
        unsafe {
            *self.rx_bytes.get() += bytes;
            *self.rx_packets.get() += 1;
        }
    }
}
