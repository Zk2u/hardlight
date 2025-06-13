//! BBR v3 congestion control implementation
//!
//! This module implements BBR (Bottleneck Bandwidth and RTT) version 3, a congestion control
//! algorithm that aims to operate at the optimal point of minimal latency and maximal throughput.
//!
//! # Quick Start
//!
//! ```ignore
//! use bbr::v3::{Bbr, BbrConfig, RateSample, Transport};
//!
//! // 1. Implement Transport trait for your network stack
//! impl Transport for MyTransport { /* ... */ }
//!
//! // 2. Create BBR instance
//! let mut bbr = Bbr::new(BbrConfig::default());
//! bbr.init(&mut transport);
//!
//! // 3. On each ACK, update BBR
//! let rs = RateSample {
//!     delivered: 10,
//!     interval_us: 50_000,
//!     rtt_us: 30_000,
//!     ..Default::default()
//! };
//! bbr.update(&mut transport, &rs);
//!
//! // 4. Use cwnd and pacing rate from transport
//! let cwnd = transport.cwnd();
//! let pacing_rate = transport.pacing_rate();
//! ```
//!
//! # Overview
//!
//! BBR differs from traditional loss-based algorithms (like Cubic or Reno) by building an explicit
//! model of the network path:
//! - **Bandwidth (BtlBw)**: The maximum sustained delivery rate observed
//! - **RTT (RTprop)**: The minimum round-trip time observed
//! - **BDP**: Bandwidth-Delay Product (BtlBw × RTprop), the optimal amount of data in flight
//!
//! # Key Features
//!
//! - **Proactive**: Operates based on measured bandwidth and RTT, not packet loss
//! - **Low latency**: Minimizes queue buildup at bottlenecks
//! - **High throughput**: Fully utilizes available bandwidth
//! - **Fairness**: Coexists well with other BBR flows and legacy algorithms
//! - **ECN-aware**: Uses ECN marks as additional congestion signals
//!
//! # Usage Example
//!
//! ```ignore
//! use bbr::v3::{Bbr, BbrConfig, RateSample, Transport, CwndEvent};
//!
//! // Implement the Transport trait for your network stack
//! struct MyTransport {
//!     // ... your transport state
//! }
//!
//! impl Transport for MyTransport {
//!     fn now_us(&self) -> u64 { /* return current time in microseconds */ }
//!     fn delivered(&self) -> u64 { /* return total packets delivered */ }
//!     // ... implement other required methods
//! }
//!
//! // Create and initialize BBR
//! let mut transport = MyTransport::new();
//! let mut bbr = Bbr::new(BbrConfig::default());
//! bbr.init(&mut transport);
//!
//! // On each ACK, create a RateSample and update BBR
//! let rs = RateSample {
//!     delivered: 10,
//!     interval_us: 50_000,
//!     rtt_us: 30_000,
//!     // ... fill other fields
//!     ..Default::default()
//! };
//! bbr.update(&mut transport, &rs);
//!
//! // Handle congestion events
//! bbr.cwnd_event(&mut transport, CwndEvent::TxStart);
//!
//! // Get congestion window for sending
//! let cwnd = transport.cwnd();
//! ```
//!
//! # Algorithm States
//!
//! BBR operates in four main states:
//!
//! 1. **STARTUP**: Exponentially increases sending rate to discover bandwidth
//! 2. **DRAIN**: Drains the queue created during startup
//! 3. **PROBE_BW**: Main steady state - cycles through different pacing gains to probe bandwidth
//! 4. **PROBE_RTT**: Periodically reduces cwnd to measure minimum RTT
//!
//! # Implementation Notes
//!
//! - All time units are in microseconds unless otherwise specified
//! - All bandwidth units are in packets/second scaled by BW_UNIT
//! - This is a userspace implementation - some kernel-specific features (like PLB) are omitted
//!
//! # Integration Guide
//!
//! To integrate BBR with your transport:
//!
//! 1. **Implement Transport trait** - Provide access to your network stack state
//! 2. **Create RateSample on ACK** - Extract measurements from acknowledgments
//! 3. **Call update() regularly** - Process each ACK through BBR
//! 4. **Handle cwnd/pacing** - Enforce BBR's cwnd and pacing rate decisions
//! 5. **Report losses** - Call skb_marked_lost() when detecting losses
//! 6. **Handle state changes** - Call set_state() for recovery transitions
//!
//! ## Key Methods
//!
//! - `new()` - Create BBR instance with config
//! - `init()` - Initialize BBR state for new connection
//! - `update()` - Main update on each ACK (REQUIRED)
//! - `cwnd_event()` - Handle idle restart, ECN marks
//! - `skb_marked_lost()` - Notify BBR of packet loss
//! - `set_state()` - Notify BBR of recovery state changes
//!
//! ## Important Transport Methods
//!
//! Your Transport implementation must provide:
//! - `now_us()`: Must be monotonic and in microseconds
//! - `delivered()`: Must be accurate for bandwidth estimation
//! - `packets_in_flight()`: Critical for cwnd enforcement
//! - `set_cwnd()`: Must enforce the congestion window
//! - `set_pacing_rate()`: Should pace packets at specified rate
//!
//! # Differences from Kernel Implementation
//!
//! This implementation omits:
//! - **PLB (Protective Load Balancing)** - Kernel-specific flow rehashing
//! - **Direct socket access** - Uses Transport trait instead
//! - **Jiffies timestamps** - Uses microseconds throughout
//! - **TSO/GSO optimizations** - Not applicable to general transports
//!
//! These omissions don't affect core BBR behavior and are documented where relevant.
//!
//! # Glossary
//!
//! * **MSS (Maximum Segment Size)** – The wire‐payload size of a single packet as perceived by the
//!   congestion controller.  All window/BDP calculations here are expressed in *packets*, so 1 MSS
//!   ≈ 1 packet.
//! * **BDP (Bandwidth-Delay Product)** – `BtlBw × RTprop`; the optimal number of packets the
//!   bottleneck link can hold in flight without queueing.
//! * **BtlBw (Bottleneck Bandwidth)** – The maximum delivery rate observed so far, expressed in
//!   packets/second and internally scaled by `BW_UNIT` (`1 << 24`).
//! * **RTprop (Propagation RTT)** – The minimum (baseline) round-trip time observed so far.
//! * **Round / Round Trip** – A logical epoch that starts when a packet is transmitted and ends
//!   when its ACK is processed.  Many BBR counters (e.g. `next_rtt_delivered`) advance "per round".
//! * **Gain** – Fixed-point multiplicative factor (scaled by `BBR_UNIT`, 256 = 1.0) used to probe
//!   upwards (`pacing_gain`, `cwnd_gain`) or drain queues.
//! * **BW_UNIT (1 << 24)** – Scaling used to store bandwidth samples in a `u32` without loss of
//!   precision across 6 orders of magnitude.
//! * **BBR_UNIT (1 << 8)** – Scaling used for gain/ratio fixed-point operations.
//! * **ACK aggregation** – Burst of ACKs that can temporarily inflate the measured delivery rate;
//!   BBR tracks this via `extra_acked` and compensates in cwnd calculations.
//!
//! These terms match the nomenclature in the
//! [IETF draft](https://www.ietf.org/archive/id/draft-cardwell-iccrg-bbr-congestion-control-01.html)
//! and the Linux kernel sources, so external material maps directly to this implementation.

#![deny(rustdoc::broken_intra_doc_links)]

use std::cmp::{max, min};

/// Scale factor for bandwidth calculations to avoid precision loss.
///
/// BBR represents bandwidth as packets per microsecond scaled by 2^24.
/// This allows representing rates from ~0.06 pps (715 bps) to 256 Mpps (3 Tbps) in a u32.
const BW_SCALE: u32 = 24;
const BW_UNIT: u64 = 1 << BW_SCALE;

/// Scale factor for BBR fractional values (gains, ratios, etc).
///
/// BBR uses fixed-point arithmetic with 8 bits of precision (256 units = 1.0).
/// For example, a pacing gain of 1.25 is represented as 320 (256 * 1.25).
const BBR_SCALE: u32 = 8;
const BBR_UNIT: u32 = 1 << BBR_SCALE;

/// BBR has the following modes for deciding how fast to send
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrMode {
    /// Ramp up sending rate rapidly to fill pipe
    Startup,
    /// Drain any queue created during startup
    Drain,
    /// Discover, share bw: pace around estimated bw
    ProbeBw,
    /// Cut inflight to min to probe min_rtt
    ProbeRtt,
}

/// ACK processing phases for bandwidth probing.
///
/// BBR uses different phases to coordinate bandwidth probing with ACK processing.
/// This ensures accurate bandwidth measurements during probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrAckPhase {
    /// Not probing; not getting probe feedback
    Init,
    /// Sending at est. bw to fill pipe
    Refilling,
    /// Inflight rising to probe bw
    ProbeStarting,
    /// Getting feedback from bw probing
    ProbeFeedback,
    /// Stopped probing; still getting feedback
    ProbeStopping,
}

/// Pacing gain phases within PROBE_BW mode.
///
/// PROBE_BW cycles through different pacing gains to probe for available
/// bandwidth while maintaining fairness with other flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrPacingGainPhase {
    /// Push up inflight to probe for bw/vol
    Up = 0,
    /// Drain excess inflight from the queue
    Down = 1,
    /// Use pipe, w/ headroom in queue/pipe
    Cruise = 2,
    /// Refill the pipe again to 100%
    Refill = 3,
}

/// Configuration parameters for BBR.
///
/// This struct contains all tunable parameters for the BBR algorithm. The default
/// values match the Linux kernel implementation and are suitable for most use cases.
///
/// # Customization
///
/// While the defaults work well, you may want to adjust parameters for:
/// - **Different RTT scales**: Very low RTT (datacenter) or very high RTT (satellite)
/// - **Specific workloads**: Bulk transfer vs interactive
/// - **Network conditions**: Lossy networks, heavy ECN marking
///
/// # Example
///
/// ```ignore
/// // Use defaults for most cases
/// let config = BbrConfig::default();
///
/// // Or customize specific parameters
/// let config = BbrConfig {
///     probe_rtt_mode_ms: 100,      // More frequent RTT probes
///     ecn_thresh: BBR_UNIT * 3/4,  // More aggressive with ECN
///     ..Default::default()
/// };
///
/// let mut bbr = Bbr::new(config);
/// ```
///
/// # Parameter Groups
///
/// Parameters are grouped by function:
/// - **RTT probing**: `min_rtt_win_sec`, `probe_rtt_*`
/// - **Bandwidth probing**: `bw_probe_*`, `full_bw_*`
/// - **Pacing**: `*_pacing_gain`, `pacing_margin_percent`
/// - **Congestion window**: `*_cwnd_gain`, `cwnd_min_target`
/// - **ECN handling**: `ecn_*`
/// - **Loss handling**: `loss_*`, `beta`
/// - **Performance**: `fast_path`, `fast_ack_mode`
#[derive(Debug, Clone)]
pub struct BbrConfig {
    /// Window length of min_rtt filter (in seconds)
    pub min_rtt_win_sec: u32,
    /// Minimum time (in ms) spent at cwnd_min_target in PROBE_RTT mode
    pub probe_rtt_mode_ms: u32,
    /// Window length of probe_rtt_min_us filter (in ms)
    pub probe_rtt_win_ms: u32,
    /// Proportion of cwnd to estimated BDP in PROBE_RTT
    pub probe_rtt_cwnd_gain: u32,

    /// Pacing margin as a percentage (default: 1).
    ///
    /// BBR paces at (100 - margin)% of measured bandwidth to help reduce queues.
    /// Higher values are more conservative but may underutilize the path.
    pub pacing_margin_percent: u32,
    /// Pacing gain for STARTUP mode as a fraction of BBR_UNIT (default: 2.77).
    ///
    /// Controls how aggressively BBR increases sending rate during startup.
    /// The default achieves exponential growth similar to slow start.
    pub startup_pacing_gain: u32,

    /// Cwnd gain for STARTUP mode as a fraction of BBR_UNIT (default: 2.0).
    ///
    /// Sets cwnd as a multiple of BDP during startup to accommodate burstiness.
    pub startup_cwnd_gain: u32,
    /// Pacing gain for DRAIN mode as a fraction of BBR_UNIT (default: 0.35).
    ///
    /// After startup creates a queue, drain uses this gain < 1.0 to drain it.
    /// Calculated to drain startup queue in approximately one RTT.
    pub drain_gain: u32,
    /// Steady-state cwnd gain as a fraction of BBR_UNIT (default: 2.0).
    ///
    /// In steady state, cwnd = gain * BDP. The 2x headroom accommodates
    /// burstiness and delayed ACKs while preventing excessive queuing.
    pub cwnd_gain: u32,
    /// Minimum cwnd target in packets (default: 4).
    ///
    /// The absolute minimum cwnd BBR will use, regardless of BDP estimate.
    /// Ensures basic connectivity even with very low BDP.
    pub cwnd_min_target: u32,
    /// Bandwidth growth threshold for exiting STARTUP (default: 1.25).
    ///
    /// If bandwidth doesn't grow by this factor, pipe is considered full.
    /// Expressed as a fraction of BBR_UNIT.
    pub full_bw_thresh: u32,

    /// Number of rounds without bandwidth growth to exit STARTUP (default: 3).
    ///
    /// Prevents premature exit due to temporary bandwidth variations.
    pub full_bw_cnt: u32,
    /// Gain for adding extra_acked to target cwnd (default: 1.0).
    ///
    /// Compensates for ACK aggregation by allowing extra in-flight data.
    /// Set to 0 to disable ACK aggregation compensation.
    pub extra_acked_gain: u32,

    /// RTT window for tracking extra_acked (default: 5).
    ///
    /// Controls how many RTTs of history to consider for ACK aggregation.
    pub extra_acked_win_rtts: u32,
    /// EWMA gain for ECN alpha updates (default: 1/16).
    ///
    /// Controls how quickly ECN marking ratio (alpha) adapts to new measurements.
    /// Expressed as a fraction of BBR_UNIT.
    pub ecn_alpha_gain: u32,

    /// Initial ECN alpha value (default: 1.0).
    ///
    /// Starting ECN marking ratio. Higher values make BBR more conservative
    /// initially when ECN is present. Expressed as a fraction of BBR_UNIT.
    pub ecn_alpha_init: u32,
    /// ECN reduction factor (default: 1/3).
    ///
    /// On ECN, reduces inflight to (1 - ecn_factor * alpha).
    /// Expressed as a fraction of BBR_UNIT.
    pub ecn_factor: u32,

    /// ECN ratio threshold for exiting bandwidth probing (default: 0.5).
    ///
    /// If ECN marking ratio exceeds this, bandwidth probe has gone too far.
    /// Expressed as a fraction of BBR_UNIT.
    pub ecn_thresh: u32,

    /// Gain for first bandwidth probe after ECN (default: 0.5).
    ///
    /// After ECN subsides, first probe is gentler to avoid immediately
    /// triggering ECN again. Expressed as a fraction of BBR_UNIT.
    pub ecn_reprobe_gain: u32,
    /// Loss threshold
    pub loss_thresh: u32,
    /// Full loss count for startup exit
    pub full_loss_cnt: u32,
    /// Full ECN count for startup exit
    pub full_ecn_cnt: u32,
    /// Beta for loss response
    pub beta: u32,
    /// Inflight headroom
    pub inflight_headroom: u32,
    /// BW probe cwnd gain increment
    pub bw_probe_cwnd_gain: u32,
    /// Max rounds between BW probes
    pub bw_probe_max_rounds: u32,
    /// Randomness in round counting
    pub bw_probe_rand_rounds: u32,
    /// Base time for BW probing (in microseconds)
    pub bw_probe_base_us: u64,
    /// Random time for BW probing (in microseconds)
    pub bw_probe_rand_us: u64,
    /// Enable fast path optimization (default: true).
    ///
    /// Skip full update logic when network conditions are stable.
    /// Improves CPU efficiency without affecting algorithm behavior.
    pub fast_path: bool,

    /// Request fast ACK mode from receiver (default: true).
    ///
    /// When true, BBR requests more frequent ACKs (ideally every packet)
    /// for better measurements. Receiver may ignore this request.
    pub fast_ack_mode: bool,

    /// Require precise ECN feedback (default: true).
    ///
    /// When true, only process ECN feedback from ACKs that cover only
    /// CE-marked or only non-CE packets for accurate ECN ratio measurement.
    pub precise_ece_ack: bool,

    /// Maximum RTT for using ECN in microseconds (default: 5000).
    ///
    /// Disable ECN-based reactions when RTT is above this threshold.
    /// Set to 0 to use ECN at any RTT.
    pub ecn_max_rtt_us: u32,

    /// Enable recovery for tail loss probe (default: true).
    ///
    /// When TLP detects a loss, reduce sending rate appropriately.
    pub loss_probe_recovery: bool,
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            min_rtt_win_sec: 10,
            probe_rtt_mode_ms: 200,
            probe_rtt_win_ms: 5000,
            probe_rtt_cwnd_gain: BBR_UNIT / 2,
            pacing_margin_percent: 1,
            startup_pacing_gain: BBR_UNIT * 277 / 100 + 1,
            startup_cwnd_gain: BBR_UNIT * 2,
            drain_gain: BBR_UNIT * 1000 / 2885,
            cwnd_gain: BBR_UNIT * 2,
            cwnd_min_target: 4,
            full_bw_thresh: BBR_UNIT * 5 / 4,
            full_bw_cnt: 3,
            extra_acked_gain: BBR_UNIT,
            extra_acked_win_rtts: 5,
            ecn_alpha_gain: BBR_UNIT / 16,
            ecn_alpha_init: BBR_UNIT,
            ecn_factor: BBR_UNIT / 3,
            ecn_thresh: BBR_UNIT / 2,
            ecn_reprobe_gain: BBR_UNIT / 2,
            loss_thresh: BBR_UNIT * 2 / 100,
            full_loss_cnt: 6,
            full_ecn_cnt: 2,
            beta: BBR_UNIT * 30 / 100,
            inflight_headroom: BBR_UNIT * 15 / 100,
            bw_probe_cwnd_gain: 1,
            bw_probe_max_rounds: 63,
            bw_probe_rand_rounds: 2,
            bw_probe_base_us: 2_000_000,
            bw_probe_rand_us: 1_000_000,
            fast_path: true,
            fast_ack_mode: true,
            precise_ece_ack: true,
            ecn_max_rtt_us: 5000,
            loss_probe_recovery: true,
        }
    }
}

/// Pacing gain values for PROBE_BW cycle
/// Pacing gain values for PROBE_BW gain cycling.
///
/// PROBE_BW rotates through these gains to probe for available bandwidth
/// while sharing fairly with competing flows. Each phase has a specific purpose:
/// - UP (1.25): Probe for more bandwidth by sending faster
/// - DOWN (0.91): Drain queue and yield bandwidth to other flows
/// - CRUISE (1.0): Send at estimated bandwidth with some headroom
/// - REFILL (1.0): Refill the pipe after draining
const BBR_PACING_GAIN: [u32; 4] = [
    BBR_UNIT * 5 / 4,    // UP: probe for more available bw
    BBR_UNIT * 91 / 100, // DOWN: drain queue and/or yield bw
    BBR_UNIT,            // CRUISE: try to use pipe w/ some headroom
    BBR_UNIT,            // REFILL: refill pipe to estimated 100%
];

/// Maximum packets ACKed in epoch before resetting ACK aggregation tracking.
///
/// Prevents overflow and ensures fresh measurements. Value of 2^20 allows
/// tracking up to ~1M packets per epoch, which is sufficient for high-speed networks.
const BBR_ACK_EPOCH_ACKED_RESET_THRESH: u32 = 1 << 20;

/// Maximum time window (100ms) for ACK aggregation compensation.
///
/// Limits how much extra cwnd can be added to compensate for ACK aggregation.
/// Prevents excessive cwnd growth from extreme ACK patterns.
const BBR_EXTRA_ACKED_MAX_US: u32 = 100 * 1000;

/// Rate sample information from transport layer.
///
/// This structure contains measurements from a single ACK or SACK that BBR uses
/// to update its model of the network. The transport layer creates this when
/// processing incoming ACKs.
///
/// # Example
/// ```ignore
/// let rs = RateSample {
///     delivered: 10,              // This ACK acknowledged 10 packets
///     interval_us: 50_000,        // Over 50ms interval
///     rtt_us: 30_000,            // With 30ms RTT sample
///     losses: 2,                  // And detected 2 losses
///     is_app_limited: false,      // Not application limited
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct RateSample {
    /// Time when data was delivered (microseconds)
    pub delivered: u64,
    /// Time interval for delivery (microseconds)
    pub interval_us: u64,
    /// RTT sample (microseconds), or -1 if not available
    pub rtt_us: i64,
    /// Number of packets lost
    pub losses: u32,
    /// Packets acked or sacked
    pub acked_sacked: u32,
    /// Prior inflight
    pub prior_in_flight: u32,
    /// Is ACK delayed?
    pub is_ack_delayed: bool,
    /// Is sending app-limited?
    pub is_app_limited: bool,
    /// Packets in flight when transmitted
    pub tx_in_flight: u32,
    /// Lost count from transmit time
    pub lost: i32,
    /// ECN CE marked packets delivered
    pub delivered_ce: u32,
    /// Prior delivered count
    pub prior_delivered: u64,
    /// Is this ACK for a TLP retransmit?
    pub is_acking_tlp_retrans_seq: bool,
}

/// Transport layer interface trait.
///
/// Implement this trait to integrate BBR with your transport protocol.
/// BBR will call these methods to get network state and set congestion
/// control parameters.
///
/// # Implementation Guide
///
/// Essential methods that significantly affect BBR behavior:
/// - `now_us()`: Must be monotonic and in microseconds
/// - `delivered()`: Must be accurate for bandwidth estimation
/// - `packets_in_flight()`: Critical for cwnd enforcement
/// - `set_cwnd()`: Must enforce the congestion window
/// - `set_pacing_rate()`: Should pace packets at specified rate
///
/// # Example Implementation
///
/// ```ignore
/// struct MyTransport {
///     time_base: Instant,
///     delivered: u64,
///     cwnd: u32,
///     pacing_rate: u64,
///     // ... other state
/// }
///
/// impl Transport for MyTransport {
///     fn now_us(&self) -> u64 {
///         self.time_base.elapsed().as_micros() as u64
///     }
///
///     fn delivered(&self) -> u64 {
///         self.delivered
///     }
///
///     fn set_cwnd(&mut self, cwnd: u32) {
///         self.cwnd = cwnd;
///     }
///
///     fn set_pacing_rate(&mut self, rate: u64) {
///         self.pacing_rate = rate;
///         // Configure pacer with new rate
///     }
///
///     // ... implement other methods
/// }
/// ```
pub trait Transport {
    /// Get current time in microseconds.
    ///
    /// Must be monotonically increasing. All BBR timing is based on this clock.
    fn now_us(&self) -> u64;

    /// Get current delivered packet count
    fn delivered(&self) -> u64;

    /// Get current delivered CE marked packet count
    fn delivered_ce(&self) -> u64;

    /// Get packets in flight
    fn packets_in_flight(&self) -> u32;

    /// Get current congestion window
    fn cwnd(&self) -> u32;

    /// Set congestion window
    fn set_cwnd(&mut self, cwnd: u32);

    /// Get maximum segment size
    fn mss(&self) -> u32;

    /// Get current pacing rate (bytes per second)
    fn pacing_rate(&self) -> u64;

    /// Set pacing rate (bytes per second)
    fn set_pacing_rate(&mut self, rate: u64);

    /// Get maximum pacing rate
    fn max_pacing_rate(&self) -> u64;

    /// Check if we can use ECN
    fn ecn_eligible(&self) -> bool;

    /// Check if cwnd is limited
    fn is_cwnd_limited(&self) -> bool;

    /// Get a random u32 below the given value
    fn random_below(&self, max: u32) -> u32;

    /// Get smoothed RTT (microseconds)
    fn srtt_us(&self) -> Option<u32>;

    /// Get received next sequence number
    fn rcv_nxt(&self) -> u32;

    /// Check if in recovery state
    fn in_recovery(&self) -> bool;

    /// Get lost packet count
    fn lost_out(&self) -> u32;

    /// Request fast ACK mode from the receiver.
    ///
    /// When enabled, the receiver should ACK packets more frequently (ideally every packet)
    /// instead of using delayed ACKs. This improves BBR's measurement accuracy.
    ///
    /// This is only a hint - the receiver may ignore this request based on its own policies.
    ///
    /// # Arguments
    /// * `enabled` - true to request fast ACKs, false for normal ACK behavior
    fn set_fast_ack_mode(&mut self, _enabled: bool) {
        // Default implementation: no-op
        // Transport implementations should override if they support ACK frequency control
    }
}

/// BBR congestion control state.
///
/// This is the main BBR state machine that tracks bandwidth, RTT, and congestion signals
/// to determine the optimal sending rate. Create one instance per connection.
///
/// # State Management
///
/// BBR maintains several types of state:
/// - **Bandwidth estimates**: `bw_lo`, `bw_hi`, `max_bw`
/// - **RTT measurements**: `min_rtt_us`, `probe_rtt_min_us`
/// - **Inflight limits**: `inflight_lo`, `inflight_hi`
/// - **Mode and phase**: `mode`, `cycle_idx`, `ack_phase`
///
/// The state is updated through the `update()` method as ACKs arrive.
#[derive(Debug, Clone)]
pub struct Bbr {
    /// Current BBR mode
    mode: BbrMode,
    /// Minimum RTT in microseconds
    min_rtt_us: u32,
    /// Timestamp of min_rtt_us
    min_rtt_stamp: u64,
    /// End time for PROBE_RTT mode
    probe_rtt_done_stamp: u64,
    /// Min RTT in probe window
    probe_rtt_min_us: u32,
    /// Timestamp of probe_rtt_min_us
    probe_rtt_min_stamp: u64,
    /// Delivered at end of round
    next_rtt_delivered: u64,
    /// Time of this cycle phase start
    cycle_mstamp: u64,
    /// Previous CA state
    prev_ca_state: bool,
    /// Start of packet-timed tx->ack round?
    round_start: bool,
    /// If most recent data has CE bit set
    ce_state: bool,
    /// cwnd-limited rounds in PROBE_UP
    bw_probe_up_rounds: u8,
    /// Can we take fast path?
    try_fast_path: bool,
    /// Restarting after idle?
    idle_restart: bool,
    /// A PROBE_RTT round at 4 pkts?
    probe_rtt_round_done: bool,
    /// Initial cwnd
    init_cwnd: u32,
    /// Current gain for setting pacing rate
    pacing_gain: u32,
    /// Current gain for setting cwnd
    cwnd_gain: u32,
    /// Reached full bw in Startup?
    full_bw_reached: bool,
    /// Number of rounds without large bw gains
    full_bw_cnt: u8,
    /// Current index in pacing_gain cycle array
    cycle_idx: BbrPacingGainPhase,
    /// Have we seen an RTT sample yet?
    has_seen_rtt: bool,
    /// Prior cwnd upon entering loss recovery
    prior_cwnd: u32,
    /// Recent bw, to estimate if pipe is full
    full_bw: u32,
    /// Start of ACK sampling epoch
    ack_epoch_mstamp: u64,
    /// Max excess data ACKed in epoch
    extra_acked: [u16; 2],
    /// Packets (S)ACKed in sampling epoch
    ack_epoch_acked: u32,
    /// Age of extra_acked, in round trips
    extra_acked_win_rtts: u8,
    /// Current index in extra_acked array
    extra_acked_win_idx: usize,
    /// Recently reached full bw plateau?
    full_bw_now: bool,
    /// Consecutive hi ECN STARTUP rounds
    startup_ecn_rounds: u8,
    /// Packet loss in this cycle?
    loss_in_cycle: bool,
    /// ECN in this cycle?
    ecn_in_cycle: bool,
    /// Delivered ending loss round
    loss_round_delivered: u64,
    /// bw_lo before latest losses
    undo_bw_lo: u32,
    /// inflight_lo before latest losses
    undo_inflight_lo: u32,
    /// inflight_hi before latest losses
    undo_inflight_hi: u32,
    /// Max delivered bw in last round trip
    bw_latest: u32,
    /// Lower bound on sending bandwidth
    bw_lo: u32,
    /// Max recent measured bw sample
    bw_hi: [u32; 2],
    /// Max delivered data in last round trip
    inflight_latest: u32,
    /// Lower bound of inflight data range
    inflight_lo: u32,
    /// Upper bound of inflight data range
    inflight_hi: u32,
    /// Packets delivered per inflight_hi incr
    bw_probe_up_cnt: u32,
    /// Packets (S)ACKed since inflight_hi incr
    bw_probe_up_acks: u32,
    /// PROBE_DOWN until next clock-driven probe
    probe_wait_us: u64,
    /// rcv_nxt when CE state last changed
    prior_rcv_nxt: u32,
    /// Sender can use ECN?
    ecn_eligible: bool,
    /// EWMA delivered_ce/delivered
    ecn_alpha: u32,
    /// Rate samples reflect bw probing?
    bw_probe_samples: bool,
    /// Did last PROBE_UP go too high?
    prev_probe_too_high: bool,
    /// Last PROBE_UP stopped due to risk?
    stopped_risky_probe: bool,
    /// Packet-timed rounds since probed bw
    rounds_since_probe: u8,
    /// loss_round_delivered round trip?
    loss_round_start: bool,
    /// Loss marked in this round trip?
    loss_in_round: bool,
    /// ECN marked in this round trip?
    ecn_in_round: bool,
    /// BBR ACK phase
    ack_phase: BbrAckPhase,
    /// Losses in STARTUP round
    loss_events_in_round: u8,
    /// Has init() been called?
    initialized: bool,
    /// delivered at alpha update
    alpha_last_delivered: u64,
    /// delivered_ce at alpha update
    alpha_last_delivered_ce: u64,
    /// Configuration
    config: BbrConfig,
}

impl Bbr {
    /// Create a new BBR instance
    pub fn new(config: BbrConfig) -> Self {
        Self {
            mode: BbrMode::Startup,
            min_rtt_us: u32::MAX,
            min_rtt_stamp: 0,
            probe_rtt_done_stamp: 0,
            probe_rtt_min_us: u32::MAX,
            probe_rtt_min_stamp: 0,
            next_rtt_delivered: 0,
            cycle_mstamp: 0,
            prev_ca_state: false,
            round_start: false,
            ce_state: false,
            bw_probe_up_rounds: 0,
            try_fast_path: false,
            idle_restart: false,
            probe_rtt_round_done: false,
            init_cwnd: 10,
            pacing_gain: BBR_UNIT,
            cwnd_gain: BBR_UNIT,
            full_bw_reached: false,
            full_bw_cnt: 0,
            cycle_idx: BbrPacingGainPhase::Cruise,
            has_seen_rtt: false,
            prior_cwnd: 0,
            full_bw: 0,
            ack_epoch_mstamp: 0,
            extra_acked: [0; 2],
            ack_epoch_acked: 0,
            extra_acked_win_rtts: 0,
            extra_acked_win_idx: 0,
            full_bw_now: false,
            startup_ecn_rounds: 0,
            loss_in_cycle: false,
            ecn_in_cycle: false,
            loss_round_delivered: 0,
            undo_bw_lo: 0,
            undo_inflight_lo: 0,
            undo_inflight_hi: 0,
            bw_latest: 0,
            bw_lo: u32::MAX,
            bw_hi: [0; 2],
            inflight_latest: 0,
            inflight_lo: u32::MAX,
            inflight_hi: u32::MAX,
            bw_probe_up_cnt: u32::MAX,
            bw_probe_up_acks: 0,
            probe_wait_us: 0,
            prior_rcv_nxt: 0,
            ecn_eligible: false,
            ecn_alpha: BBR_UNIT,
            bw_probe_samples: false,
            prev_probe_too_high: false,
            stopped_risky_probe: false,
            rounds_since_probe: 0,
            loss_round_start: false,
            loss_in_round: false,
            ecn_in_round: false,
            ack_phase: BbrAckPhase::Init,
            loss_events_in_round: 0,
            initialized: false,
            alpha_last_delivered: 0,
            alpha_last_delivered_ce: 0,
            config,
        }
    }

    /// Initialize BBR state
    /// Initialize BBR state for a new connection.
    ///
    /// This should be called once when a new connection is established.
    /// It sets up initial values and configures the transport layer.
    ///
    /// # Arguments
    /// * `transport` - The transport layer implementation
    ///
    /// # Example
    /// ```ignore
    /// let mut bbr = Bbr::new(BbrConfig::default());
    /// bbr.init(&mut transport);
    /// ```
    pub fn init<T: Transport>(&mut self, transport: &mut T) {
        let cwnd = transport.cwnd();
        self.init_cwnd = min(0x7F, cwnd);
        self.prior_cwnd = cwnd;

        // Request fast ACKs for better measurements
        transport.set_fast_ack_mode(self.config.fast_ack_mode);
        self.next_rtt_delivered = transport.delivered();
        self.prev_ca_state = false;

        self.probe_rtt_done_stamp = 0;
        self.probe_rtt_round_done = false;

        if let Some(srtt) = transport.srtt_us() {
            self.probe_rtt_min_us = srtt;
            self.min_rtt_us = srtt;
        }

        let now = transport.now_us();
        self.probe_rtt_min_stamp = now;
        self.min_rtt_stamp = now;

        self.has_seen_rtt = false;
        self.init_pacing_rate_from_rtt(transport);

        self.round_start = false;
        self.idle_restart = false;
        self.full_bw_reached = false;
        self.full_bw = 0;
        self.full_bw_cnt = 0;
        self.cycle_mstamp = now;
        self.cycle_idx = BbrPacingGainPhase::Cruise;

        self.reset_startup_mode();

        self.ack_epoch_mstamp = now;
        self.ack_epoch_acked = 0;
        self.extra_acked_win_rtts = 0;
        self.extra_acked_win_idx = 0;
        self.extra_acked[0] = 0;
        self.extra_acked[1] = 0;

        self.ce_state = false;
        self.prior_rcv_nxt = transport.rcv_nxt();
        self.try_fast_path = false;

        self.loss_round_delivered = transport.delivered() + 1;
        self.loss_round_start = false;
        self.undo_bw_lo = 0;
        self.undo_inflight_lo = 0;
        self.undo_inflight_hi = 0;
        self.loss_events_in_round = 0;
        self.startup_ecn_rounds = 0;
        self.reset_congestion_signals();
        self.bw_lo = u32::MAX;
        self.bw_hi[0] = 0;
        self.bw_hi[1] = 0;
        self.inflight_lo = u32::MAX;
        self.inflight_hi = u32::MAX;
        self.reset_full_bw();
        self.bw_probe_up_cnt = u32::MAX;
        self.bw_probe_up_acks = 0;
        self.bw_probe_up_rounds = 0;
        self.probe_wait_us = 0;
        self.stopped_risky_probe = false;
        self.ack_phase = BbrAckPhase::Init;
        self.rounds_since_probe = 0;
        self.bw_probe_samples = false;
        self.prev_probe_too_high = false;
        self.ecn_eligible = false;
        self.ecn_alpha = self.config.ecn_alpha_init;
        self.alpha_last_delivered = 0;
        self.alpha_last_delivered_ce = 0;

        self.initialized = true;
    }

    /// Main BBR congestion control update
    /// Update BBR state with new rate sample.
    ///
    /// This is the main entry point for BBR's congestion control logic. Call this
    /// method whenever an ACK or SACK is received with measurements about the
    /// acknowledged data.
    ///
    /// # Arguments
    ///
    /// * `transport` - The transport implementation
    /// * `rs` - Rate sample containing measurements from the ACK
    ///
    /// # Rate Sample Requirements
    ///
    /// The rate sample should contain:
    /// - `delivered`: Number of packets delivered by this ACK
    /// - `interval_us`: Time interval over which delivery occurred
    /// - `rtt_us`: RTT sample (if available, can be -1)
    /// - `losses`: Number of losses detected
    /// - Other fields as available
    ///
    /// # Algorithm Overview
    ///
    /// The update process:
    /// 1. Updates bandwidth and RTT measurements
    /// 2. Checks for state transitions (startup→drain, etc.)
    /// 3. Adjusts pacing rate and congestion window
    /// 4. Updates congestion signals (loss, ECN)
    ///
    /// # Example
    ///
    /// ```ignore
    /// // Process an incoming ACK
    /// let rs = RateSample {
    ///     delivered: ack.packets_delivered,
    ///     interval_us: ack.time_since_sent,
    ///     rtt_us: if ack.has_rtt { ack.rtt as i64 } else { -1 },
    ///     losses: ack.packets_lost,
    ///     is_app_limited: transport.was_app_limited(),
    ///     ..Default::default()
    /// };
    /// bbr.update(&mut transport, &rs);
    /// ```
    pub fn update<T: Transport>(&mut self, transport: &mut T, rs: &RateSample) {
        if !self.initialized {
            return;
        }

        let sample_bw;
        let _round_delivered = self.update_round_start(transport, rs);

        if self.round_start {
            self.rounds_since_probe = self.rounds_since_probe.saturating_add(1).min(0xFF);
            self.update_ecn_alpha(transport);
        }

        self.ecn_in_round |= self.ecn_eligible && rs.delivered_ce > 0;
        sample_bw = self.calculate_bw_sample(rs);
        self.update_latest_delivery_signals(transport, rs, sample_bw);

        let mut update_model = true;
        if self.run_fast_path(transport, rs, sample_bw, &mut update_model) {
            return;
        }

        if update_model {
            self.update_model(transport, rs, sample_bw);
        }

        self.update_gains();
        let bw = self.bw();
        self.set_pacing_rate(transport, bw, self.pacing_gain);
        self.set_cwnd(transport, rs, rs.acked_sacked, bw, self.cwnd_gain);
        self.bound_cwnd_for_inflight_model(transport);

        self.advance_latest_delivery_signals(transport, rs, sample_bw);
        self.prev_ca_state = transport.in_recovery();
        self.loss_in_cycle |= rs.losses > 0;
        self.ecn_in_cycle |= rs.delivered_ce > 0;
    }

    /// Handle congestion window events.
    ///
    /// Notifies BBR of specific congestion window related events that require
    /// special handling outside of normal ACK processing.
    ///
    /// # Arguments
    ///
    /// * `transport` - The transport implementation
    /// * `event` - The type of cwnd event that occurred
    ///
    /// # Events
    ///
    /// - `TxStart`: Application starts sending after idle period
    /// - `EcnIsCe`: ECN CE (Congestion Experienced) mark received
    /// - `EcnNoCe`: ACK without CE mark after receiving CE
    /// - `TlpRecovery`: Tail Loss Probe detected a loss
    ///
    /// # When to Call
    ///
    /// Call this method when:
    /// - Starting transmission after application was idle
    /// - Processing ECN feedback
    /// - TLP (Tail Loss Probe) fires and detects loss
    ///
    /// # Example
    ///
    /// ```ignore
    /// // When application resumes sending after being idle
    /// if was_idle && now_sending {
    ///     bbr.cwnd_event(&mut transport, CwndEvent::TxStart);
    /// }
    ///
    /// // When receiving ECN feedback
    /// if packet_has_ce_mark {
    ///     bbr.cwnd_event(&mut transport, CwndEvent::EcnIsCe);
    /// } else if previous_had_ce_mark {
    ///     bbr.cwnd_event(&mut transport, CwndEvent::EcnNoCe);
    /// }
    /// ```
    pub fn cwnd_event<T: Transport>(&mut self, transport: &mut T, event: CwndEvent) {
        match event {
            CwndEvent::TxStart => {
                if !self.idle_restart {
                    return;
                }
                self.idle_restart = true;
                self.ack_epoch_mstamp = transport.now_us();
                self.ack_epoch_acked = 0;
                if self.mode == BbrMode::ProbeBw {
                    self.set_pacing_rate(transport, self.bw(), BBR_UNIT);
                } else if self.mode == BbrMode::ProbeRtt {
                    self.check_probe_rtt_done(transport);
                }
            }
            CwndEvent::EcnIsCe | CwndEvent::EcnNoCe => {
                if transport.ecn_eligible() && self.config.precise_ece_ack {
                    // Handle ECN state update
                    let rcv_nxt = transport.rcv_nxt();
                    if event == CwndEvent::EcnIsCe {
                        self.ce_state = true;
                        self.prior_rcv_nxt = rcv_nxt;
                    } else if rcv_nxt != self.prior_rcv_nxt {
                        self.ce_state = false;
                    }
                }
            }
            CwndEvent::TlpRecovery => {
                if self.config.loss_probe_recovery {
                    self.run_loss_probe_recovery(transport);
                }
            }
        }
    }

    /// Handle entering loss recovery
    pub fn ssthresh<T: Transport>(&mut self, transport: &T) -> u32 {
        self.save_cwnd(transport);
        self.undo_bw_lo = self.bw_lo;
        self.undo_inflight_lo = self.inflight_lo;
        self.undo_inflight_hi = self.inflight_hi;
        transport.cwnd()
    }

    /// Handle undo of congestion window reduction
    pub fn undo_cwnd(&mut self) -> u32 {
        self.reset_full_bw();
        self.loss_in_round = false;
        self.bw_lo = max(self.bw_lo, self.undo_bw_lo);
        self.inflight_lo = max(self.inflight_lo, self.undo_inflight_lo);
        self.inflight_hi = max(self.inflight_hi, self.undo_inflight_hi);
        self.try_fast_path = false;
        self.prior_cwnd
    }

    /// Handle congestion state changes.
    ///
    /// Notifies BBR when the transport enters or exits loss recovery state.
    /// This allows BBR to adjust its model appropriately.
    ///
    /// # Arguments
    ///
    /// * `transport` - The transport implementation
    /// * `new_state` - true if entering loss recovery, false if exiting
    ///
    /// # When to Call
    ///
    /// Call this when:
    /// - Entering loss recovery (first loss detected)
    /// - Exiting loss recovery (all losses recovered)
    ///
    /// # Effects
    ///
    /// - Entering loss: Resets bandwidth measurements, adjusts bounds
    /// - Exiting loss: May restore previous state
    ///
    /// # Example
    ///
    /// ```ignore
    /// // When loss is detected
    /// if detected_loss && !in_recovery {
    ///     bbr.set_state(&mut transport, true);
    ///     in_recovery = true;
    /// }
    ///
    /// // When recovery completes
    /// if in_recovery && all_losses_recovered {
    ///     bbr.set_state(&mut transport, false);
    ///     in_recovery = false;
    /// }
    /// ```
    pub fn set_state<T: Transport>(&mut self, transport: &mut T, new_state: bool) {
        if new_state && !self.prev_ca_state {
            // Entering loss recovery
            self.prev_ca_state = true;
            self.reset_full_bw();
            if !self.is_probing_bandwidth() && self.inflight_lo == u32::MAX {
                self.inflight_lo = max(transport.cwnd(), self.prior_cwnd);
            }
        } else if !new_state && self.prev_ca_state {
            // Exiting recovery
            self.exit_loss_recovery(transport);
        }
    }

    /// Handle packet loss notification.
    ///
    /// Notifies BBR that packets have been detected as lost. This allows BBR to
    /// update its congestion signals and potentially reduce the sending rate.
    ///
    /// # Arguments
    ///
    /// * `transport` - The transport implementation
    /// * `tx_in_flight` - Packets in flight when the lost packet was sent
    /// * `lost` - Number of packets marked as lost (negative indicates reordering)
    /// * `pcount` - Number of packets represented by this loss event
    ///
    /// # When to Call
    ///
    /// Call this method when:
    /// - Detecting packet loss via duplicate ACKs (Fast Recovery)
    /// - Timeout-based loss detection
    /// - RACK-based loss detection
    ///
    /// # Example
    ///
    /// ```ignore
    /// // When loss is detected via duplicate ACKs
    /// if dup_ack_count >= 3 {
    ///     let lost_packets = detect_lost_packets();
    ///     for lost in lost_packets {
    ///         bbr.skb_marked_lost(
    ///             &transport,
    ///             lost.tx_in_flight,
    ///             1,  // one packet lost
    ///             1,  // packet count
    ///         );
    ///     }
    /// }
    /// ```
    /// Handle packet loss notification.
    ///
    /// Called when the transport detects that a packet has been lost. This allows
    /// BBR to update its congestion signals and potentially adjust its sending rate.
    ///
    /// # Arguments
    ///
    /// * `transport` - The transport implementation
    /// * `tx_in_flight` - Packets in flight when the lost packet was sent
    /// * `lost` - Number of packets lost (can be negative for undo)
    /// * `pcount` - Number of packets represented by this loss event
    ///
    /// # When to Call
    ///
    /// Call this whenever:
    /// - SACK/ACK indicates a packet is lost
    /// - RTO (retransmission timeout) declares packets lost
    /// - RACK or other loss detection triggers
    ///
    /// # Example
    ///
    /// ```ignore
    /// // When SACK indicates packet loss
    /// for lost_packet in sack_lost_packets {
    ///     bbr.skb_marked_lost(
    ///         &transport,
    ///         lost_packet.tx_in_flight,
    ///         1,  // one packet lost
    ///         1,  // packet count
    ///     );
    /// }
    /// ```
    pub fn skb_marked_lost<T: Transport>(
        &mut self,
        transport: &T,
        tx_in_flight: u32,
        lost: i32,
        pcount: u32,
    ) {
        self.note_loss();

        if !self.bw_probe_samples {
            return;
        }

        let rs = RateSample {
            tx_in_flight,
            lost,
            ..Default::default()
        };

        if self.is_inflight_too_high(&rs) {
            let inflight_hi = self.inflight_hi_from_lost_skb(&rs, pcount);
            let mut rs_modified = rs;
            rs_modified.tx_in_flight = inflight_hi;
            self.handle_inflight_too_high(transport, &rs_modified);
        }
    }

    // Private methods

    fn max_bw(&self) -> u32 {
        max(self.bw_hi[0], self.bw_hi[1])
    }

    fn bw(&self) -> u32 {
        min(self.max_bw(), self.bw_lo)
    }

    fn extra_acked(&self) -> u16 {
        max(self.extra_acked[0], self.extra_acked[1])
    }

    fn full_bw_reached(&self) -> bool {
        self.full_bw_reached
    }

    fn rate_bytes_per_sec<T: Transport>(
        &self,
        transport: &T,
        rate: u64,
        gain: u32,
        margin: u32,
    ) -> u64 {
        let mss = transport.mss() as u64;
        let rate = rate.saturating_mul(mss);
        let rate = rate.saturating_mul(gain as u64) >> BBR_SCALE;
        let rate = rate.saturating_mul(1_000_000 / 100 * (100 - margin as u64));
        let rate = rate >> BW_SCALE;
        max(rate, 1)
    }

    fn bw_to_pacing_rate<T: Transport>(&self, transport: &T, bw: u32, gain: u32) -> u64 {
        let rate = bw as u64;
        let rate =
            self.rate_bytes_per_sec(transport, rate, gain, self.config.pacing_margin_percent);
        min(rate, transport.max_pacing_rate())
    }

    fn init_pacing_rate_from_rtt<T: Transport>(&mut self, transport: &mut T) {
        let bw = if let Some(srtt_us) = transport.srtt_us() {
            self.has_seen_rtt = true;
            let rtt_us = max(srtt_us >> 3, 1);
            (transport.cwnd() as u64 * BW_UNIT) / rtt_us as u64
        } else {
            (transport.cwnd() as u64 * BW_UNIT) / 1000
        };

        let rate = self.bw_to_pacing_rate(transport, bw as u32, self.config.startup_pacing_gain);
        transport.set_pacing_rate(rate);
    }

    fn set_pacing_rate<T: Transport>(&mut self, transport: &mut T, bw: u32, gain: u32) {
        let rate = self.bw_to_pacing_rate(transport, bw, gain);
        if self.full_bw_reached() || rate > transport.pacing_rate() {
            transport.set_pacing_rate(rate);
        }
    }

    fn save_cwnd<T: Transport>(&mut self, transport: &T) {
        if !self.prev_ca_state && self.mode != BbrMode::ProbeRtt {
            self.prior_cwnd = transport.cwnd();
        } else {
            self.prior_cwnd = max(self.prior_cwnd, transport.cwnd());
        }
    }

    /// Compute the target **B**andwidth-Delay **P**roduct (in packets).
    ///
    /// `bw` and `gain` are fixed-point values (see BW_UNIT/BBR_UNIT). The product is rounded
    /// to the nearest whole packet so that the congestion window is always expressed in
    /// packet units – the same unit used by `Transport::packets_in_flight()`.
    ///
    /// This helper is kept separate from `inflight()` so that callers that only need the raw
    /// BDP (e.g. min-RTT probing) do not pay for the additional head-room calculation.
    fn bdp<T: Transport>(&self, _transport: &T, bw: u32, gain: u32) -> u32 {
        if self.min_rtt_us == u32::MAX {
            return self.init_cwnd;
        }

        let w = (bw as u64) * (self.min_rtt_us as u64);
        let bdp = (((w * gain as u64) >> BBR_SCALE) + BW_UNIT - 1) / BW_UNIT;
        bdp as u32
    }

    /// Adds one-MSS of "quantization budget" (RFC-style terminology) so that integer
    /// arithmetic rounding errors never choke the ACK-clock.
    ///
    /// Linux BBR does this to make sure cwnd is always large enough to send at least one full
    /// packet when clocks or rate samples quantize unfavourably.
    fn quantization_budget<T: Transport>(&self, _transport: &T, mut cwnd: u32) -> u32 {
        cwnd = max(cwnd, self.config.cwnd_min_target);

        if self.mode == BbrMode::ProbeBw && self.cycle_idx == BbrPacingGainPhase::Up {
            cwnd += 2;
        }
        cwnd
    }

    /// Convenience helper: BDP + quantization head-room.
    fn inflight<T: Transport>(&self, transport: &T, bw: u32, gain: u32) -> u32 {
        let inflight = self.bdp(transport, bw, gain);
        self.quantization_budget(transport, inflight)
    }

    fn packets_in_net_at_edt<T: Transport>(&self, _transport: &T, inflight_now: u32) -> u32 {
        // For non-TCP transports, we don't have EDT (Earliest Departure Time)
        // scheduling, so we just return the current inflight
        inflight_now
    }

    fn ack_aggregation_cwnd(&self) -> u32 {
        if self.config.extra_acked_gain == 0 {
            return 0;
        }

        let max_aggr_cwnd = ((self.bw() as u64) * BBR_EXTRA_ACKED_MAX_US as u64) / BW_UNIT;
        let aggr_cwnd =
            ((self.config.extra_acked_gain as u64) * (self.extra_acked() as u64)) >> BBR_SCALE;
        min(aggr_cwnd as u32, max_aggr_cwnd as u32)
    }

    fn probe_rtt_cwnd<T: Transport>(&self, transport: &T) -> u32 {
        max(
            self.config.cwnd_min_target,
            self.bdp(transport, self.bw(), self.config.probe_rtt_cwnd_gain),
        )
    }

    fn set_cwnd<T: Transport>(
        &mut self,
        transport: &mut T,
        _rs: &RateSample,
        acked: u32,
        bw: u32,
        gain: u32,
    ) {
        let mut cwnd = transport.cwnd();

        if acked == 0 {
            // No packet fully ACKed; just apply caps
        } else {
            let mut target_cwnd = self.bdp(transport, bw, gain);
            target_cwnd += self.ack_aggregation_cwnd();
            target_cwnd = self.quantization_budget(transport, target_cwnd);

            self.try_fast_path = false;
            if self.full_bw_reached() {
                cwnd += acked;
                if cwnd >= target_cwnd {
                    cwnd = target_cwnd;
                    self.try_fast_path = true;
                }
            } else if cwnd < target_cwnd || cwnd < 2 * self.init_cwnd {
                cwnd += acked;
            } else {
                self.try_fast_path = true;
            }

            cwnd = max(cwnd, self.config.cwnd_min_target);
        }

        transport.set_cwnd(cwnd);

        if self.mode == BbrMode::ProbeRtt {
            let probe_cwnd = self.probe_rtt_cwnd(transport);
            transport.set_cwnd(min(transport.cwnd(), probe_cwnd));
        }
    }

    fn reset_startup_mode(&mut self) {
        self.mode = BbrMode::Startup;
    }

    fn update_round_start<T: Transport>(&mut self, transport: &T, rs: &RateSample) -> u64 {
        let mut round_delivered = 0;
        self.round_start = false;

        if rs.interval_us > 0 && rs.prior_delivered >= self.next_rtt_delivered {
            round_delivered = transport.delivered() - self.next_rtt_delivered;
            self.next_rtt_delivered = transport.delivered();
            self.round_start = true;
        }

        round_delivered
    }

    fn calculate_bw_sample(&self, rs: &RateSample) -> u32 {
        if rs.interval_us <= 0 {
            return 0;
        }

        let bw = ((rs.delivered as u64 * BW_UNIT) + rs.interval_us - 1) / rs.interval_us;
        bw as u32
    }

    fn update_ack_aggregation<T: Transport>(&mut self, transport: &T, rs: &RateSample) {
        if self.config.extra_acked_gain == 0 || rs.acked_sacked == 0 || rs.interval_us <= 0 {
            return;
        }

        if self.round_start {
            self.extra_acked_win_rtts = min(0x1F, self.extra_acked_win_rtts + 1);
            let thresh = if self.full_bw_reached() {
                self.config.extra_acked_win_rtts
            } else {
                1
            };

            if self.extra_acked_win_rtts >= thresh as u8 {
                self.extra_acked_win_rtts = 0;
                self.extra_acked_win_idx = 1 - self.extra_acked_win_idx;
                self.extra_acked[self.extra_acked_win_idx] = 0;
            }
        }

        let now = transport.now_us();
        let epoch_us = now.saturating_sub(self.ack_epoch_mstamp);
        let expected_acked = ((self.bw() as u64) * epoch_us) / BW_UNIT;

        if self.ack_epoch_acked as u64 <= expected_acked
            || (self.ack_epoch_acked + rs.acked_sacked >= BBR_ACK_EPOCH_ACKED_RESET_THRESH)
        {
            self.ack_epoch_acked = 0;
            self.ack_epoch_mstamp = now;
        }

        self.ack_epoch_acked = self.ack_epoch_acked.saturating_add(rs.acked_sacked);
        let extra_acked = self.ack_epoch_acked.saturating_sub(expected_acked as u32);
        let extra_acked = min(extra_acked, transport.cwnd());

        if extra_acked > self.extra_acked[self.extra_acked_win_idx] as u32 {
            self.extra_acked[self.extra_acked_win_idx] = extra_acked as u16;
        }
    }

    fn check_probe_rtt_done<T: Transport>(&mut self, transport: &mut T) {
        if self.probe_rtt_done_stamp == 0 || transport.now_us() <= self.probe_rtt_done_stamp {
            return;
        }

        self.probe_rtt_min_stamp = transport.now_us();
        transport.set_cwnd(max(transport.cwnd(), self.prior_cwnd));
        self.exit_probe_rtt(transport);
    }

    fn update_min_rtt<T: Transport>(&mut self, transport: &mut T, rs: &RateSample) {
        let now = transport.now_us();
        let probe_rtt_expired =
            now > self.probe_rtt_min_stamp + (self.config.probe_rtt_win_ms as u64 * 1000);

        if rs.rtt_us >= 0
            && (rs.rtt_us < self.probe_rtt_min_us as i64
                || (probe_rtt_expired && !rs.is_ack_delayed))
        {
            self.probe_rtt_min_us = rs.rtt_us as u32;
            self.probe_rtt_min_stamp = now;
        }

        let min_rtt_expired =
            now > self.min_rtt_stamp + (self.config.min_rtt_win_sec as u64 * 1_000_000);

        if self.probe_rtt_min_us <= self.min_rtt_us || min_rtt_expired {
            self.min_rtt_us = self.probe_rtt_min_us;
            self.min_rtt_stamp = self.probe_rtt_min_stamp;
        }

        if self.config.probe_rtt_mode_ms > 0
            && probe_rtt_expired
            && !self.idle_restart
            && self.mode != BbrMode::ProbeRtt
        {
            self.mode = BbrMode::ProbeRtt;
            self.save_cwnd(transport);
            self.probe_rtt_done_stamp = 0;
            self.ack_phase = BbrAckPhase::ProbeStopping;
            self.next_rtt_delivered = transport.delivered();
        }

        if self.mode == BbrMode::ProbeRtt {
            // Maintain min packets in flight
            if self.probe_rtt_done_stamp == 0
                && transport.packets_in_flight() <= self.probe_rtt_cwnd(transport)
            {
                self.probe_rtt_done_stamp = now + (self.config.probe_rtt_mode_ms as u64 * 1000);
                self.probe_rtt_round_done = false;
                self.next_rtt_delivered = transport.delivered();
            } else if self.probe_rtt_done_stamp != 0 {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(transport);
                }
            }
        }

        if rs.delivered > 0 {
            self.idle_restart = false;
        }
    }

    fn update_gains(&mut self) {
        match self.mode {
            BbrMode::Startup => {
                self.pacing_gain = self.config.startup_pacing_gain;
                self.cwnd_gain = self.config.startup_cwnd_gain;
            }
            BbrMode::Drain => {
                self.pacing_gain = self.config.drain_gain;
                self.cwnd_gain = self.config.startup_cwnd_gain;
            }
            BbrMode::ProbeBw => {
                self.pacing_gain = BBR_PACING_GAIN[self.cycle_idx as usize];
                self.cwnd_gain = self.config.cwnd_gain;
                if self.config.bw_probe_cwnd_gain > 0 && self.cycle_idx == BbrPacingGainPhase::Up {
                    self.cwnd_gain += BBR_UNIT * self.config.bw_probe_cwnd_gain / 4;
                }
            }
            BbrMode::ProbeRtt => {
                self.pacing_gain = BBR_UNIT;
                self.cwnd_gain = BBR_UNIT;
            }
        }
    }

    fn take_max_bw_sample(&mut self, bw: u32) {
        self.bw_hi[1] = max(bw, self.bw_hi[1]);
    }

    fn advance_max_bw_filter(&mut self) {
        if self.bw_hi[1] == 0 {
            return;
        }
        self.bw_hi[0] = self.bw_hi[1];
        self.bw_hi[1] = 0;
    }

    fn reset_full_bw(&mut self) {
        self.full_bw = 0;
        self.full_bw_cnt = 0;
        self.full_bw_now = false;
    }

    fn target_inflight<T: Transport>(&self, transport: &T) -> u32 {
        let bdp = self.inflight(transport, self.bw(), BBR_UNIT);
        min(bdp, transport.cwnd())
    }

    fn is_probing_bandwidth(&self) -> bool {
        self.mode == BbrMode::Startup
            || (self.mode == BbrMode::ProbeBw
                && (self.cycle_idx == BbrPacingGainPhase::Refill
                    || self.cycle_idx == BbrPacingGainPhase::Up))
    }

    fn has_elapsed_in_phase<T: Transport>(&self, transport: &T, interval_us: u64) -> bool {
        let now = transport.now_us();
        now > self.cycle_mstamp + interval_us
    }

    fn handle_queue_too_high_in_startup(&mut self) {
        self.full_bw_reached = true;
        let bdp = self.inflight_hi;
        self.inflight_hi = max(bdp, self.inflight_latest);
    }

    fn check_ecn_too_high_in_startup(&mut self, ce_ratio: u32) {
        if self.full_bw_reached()
            || !self.ecn_eligible
            || self.config.full_ecn_cnt == 0
            || self.config.ecn_thresh == 0
        {
            return;
        }

        if ce_ratio >= self.config.ecn_thresh {
            self.startup_ecn_rounds += 1;
        } else {
            self.startup_ecn_rounds = 0;
        }

        if self.startup_ecn_rounds >= self.config.full_ecn_cnt as u8 {
            self.handle_queue_too_high_in_startup();
        }
    }

    fn update_ecn_alpha<T: Transport>(&mut self, transport: &T) -> i32 {
        if !self.ecn_eligible
            && transport.ecn_eligible()
            && self.config.ecn_factor > 0
            && (self.min_rtt_us <= self.config.ecn_max_rtt_us || self.config.ecn_max_rtt_us == 0)
        {
            self.ecn_eligible = true;
        }

        if !self.ecn_eligible {
            return -1;
        }

        let delivered = transport.delivered() - self.alpha_last_delivered;
        let delivered_ce = transport.delivered_ce() - self.alpha_last_delivered_ce;

        if delivered == 0 {
            return -1;
        }

        let ce_ratio = ((delivered_ce as u64) << BBR_SCALE) / delivered;
        let gain = self.config.ecn_alpha_gain;
        let alpha = ((BBR_UNIT - gain) as u64 * self.ecn_alpha as u64) >> BBR_SCALE;
        let alpha = alpha + ((gain as u64 * ce_ratio) >> BBR_SCALE);
        self.ecn_alpha = min(alpha as u32, BBR_UNIT);

        self.alpha_last_delivered = transport.delivered();
        self.alpha_last_delivered_ce = transport.delivered_ce();

        self.check_ecn_too_high_in_startup(ce_ratio as u32);
        ce_ratio as i32
    }

    fn raise_inflight_hi_slope(&mut self) {
        let growth_this_round = 1u32 << self.bw_probe_up_rounds;
        self.bw_probe_up_rounds = min(self.bw_probe_up_rounds + 1, 30);
        let cnt = self.prior_cwnd / growth_this_round;
        self.bw_probe_up_cnt = max(cnt, 1);
    }

    fn probe_inflight_hi_upward<T: Transport>(&mut self, transport: &T, rs: &RateSample) {
        if !transport.is_cwnd_limited() || transport.cwnd() < self.inflight_hi {
            return;
        }

        self.bw_probe_up_acks += rs.acked_sacked;
        if self.bw_probe_up_acks >= self.bw_probe_up_cnt {
            let delta = self.bw_probe_up_acks / self.bw_probe_up_cnt;
            self.bw_probe_up_acks -= delta * self.bw_probe_up_cnt;
            self.inflight_hi += delta;
            self.try_fast_path = false;
        }

        if self.round_start {
            self.raise_inflight_hi_slope();
        }
    }

    fn is_inflight_too_high(&self, rs: &RateSample) -> bool {
        if rs.lost > 0 && rs.tx_in_flight > 0 {
            let loss_thresh =
                ((rs.tx_in_flight as u64) * (self.config.loss_thresh as u64)) >> BBR_SCALE;
            if rs.lost as u64 > loss_thresh {
                return true;
            }
        }

        if rs.delivered_ce > 0
            && rs.delivered > 0
            && self.ecn_eligible
            && self.config.ecn_thresh > 0
        {
            let ecn_thresh = ((rs.delivered as u64) * (self.config.ecn_thresh as u64)) >> BBR_SCALE;
            if rs.delivered_ce as u64 > ecn_thresh {
                return true;
            }
        }

        false
    }

    fn inflight_hi_from_lost_skb(&self, rs: &RateSample, pcount: u32) -> u32 {
        let loss_thresh = self.config.loss_thresh;

        // How much data was in flight before this skb?
        let inflight_prev = rs.tx_in_flight as i32 - pcount as i32;
        if inflight_prev < 0 {
            return u32::MAX;
        }

        // How much inflight data was marked lost before this skb?
        let lost_prev = rs.lost - pcount as i32;
        if lost_prev < 0 {
            return u32::MAX;
        }

        // At what prefix of this lost skb did loss rate exceed loss_thresh?
        let loss_budget =
            (inflight_prev as u64 * loss_thresh as u64 + BBR_UNIT as u64 - 1) >> BBR_SCALE;

        let lost_prefix = if lost_prev as u64 >= loss_budget {
            0 // previous losses crossed loss_thresh
        } else {
            let lost_prefix = (loss_budget - lost_prev as u64) << BBR_SCALE;
            let divisor = BBR_UNIT - loss_thresh;
            if divisor == 0 {
                return u32::MAX;
            }
            lost_prefix / divisor as u64
        };

        (inflight_prev as u64 + lost_prefix) as u32
    }

    fn inflight_with_headroom(&self) -> u32 {
        if self.inflight_hi == u32::MAX {
            return u32::MAX;
        }

        let headroom =
            ((self.inflight_hi as u64) * (self.config.inflight_headroom as u64)) >> BBR_SCALE;
        let headroom = max(headroom as u32, 1);
        max(
            self.inflight_hi.saturating_sub(headroom),
            self.config.cwnd_min_target,
        )
    }

    fn bound_cwnd_for_inflight_model<T: Transport>(&self, transport: &mut T) {
        if !self.initialized {
            return;
        }

        let mut cap = u32::MAX;
        if self.mode == BbrMode::ProbeBw && self.cycle_idx != BbrPacingGainPhase::Cruise {
            cap = self.inflight_hi;
        } else if self.mode == BbrMode::ProbeRtt
            || (self.mode == BbrMode::ProbeBw && self.cycle_idx == BbrPacingGainPhase::Cruise)
        {
            cap = self.inflight_with_headroom();
        }

        cap = min(cap, self.inflight_lo);
        cap = max(cap, self.config.cwnd_min_target);
        transport.set_cwnd(min(cap, transport.cwnd()));
    }

    fn ecn_cut(&self) -> u32 {
        BBR_UNIT - ((self.ecn_alpha * self.config.ecn_factor) >> BBR_SCALE)
    }

    fn init_lower_bounds(&mut self, init_bw: bool) {
        if init_bw && self.bw_lo == u32::MAX {
            self.bw_lo = self.max_bw();
        }
        if self.inflight_lo == u32::MAX {
            self.inflight_lo = self.prior_cwnd;
        }
    }

    fn loss_lower_bounds(&mut self) -> (u32, u32) {
        let loss_cut = BBR_UNIT - self.config.beta;
        let bw = max(
            self.bw_latest,
            ((self.bw_lo as u64 * loss_cut as u64) >> BBR_SCALE) as u32,
        );
        let inflight = max(
            self.inflight_latest,
            ((self.inflight_lo as u64 * loss_cut as u64) >> BBR_SCALE) as u32,
        );
        (bw, inflight)
    }

    fn ecn_lower_bounds(&self) -> u32 {
        let ecn_cut = self.ecn_cut();
        ((self.inflight_lo as u64 * ecn_cut as u64) >> BBR_SCALE) as u32
    }

    fn adapt_lower_bounds<T: Transport>(&mut self, _transport: &T, _rs: &RateSample) {
        if self.is_probing_bandwidth() {
            return;
        }

        let mut ecn_inflight_lo = u32::MAX;
        if self.ecn_in_round && self.config.ecn_factor > 0 {
            self.init_lower_bounds(false);
            ecn_inflight_lo = self.ecn_lower_bounds();
        }

        if self.loss_in_round {
            self.init_lower_bounds(true);
            let (bw_lo, inflight_lo) = self.loss_lower_bounds();
            self.bw_lo = bw_lo;
            self.inflight_lo = inflight_lo;
        }

        self.inflight_lo = min(self.inflight_lo, ecn_inflight_lo);
        self.bw_lo = max(1, self.bw_lo);
    }

    fn reset_lower_bounds(&mut self) {
        self.bw_lo = u32::MAX;
        self.inflight_lo = u32::MAX;
    }

    fn reset_congestion_signals(&mut self) {
        self.loss_in_round = false;
        self.ecn_in_round = false;
        self.loss_in_cycle = false;
        self.ecn_in_cycle = false;
        self.bw_latest = 0;
        self.inflight_latest = 0;
    }

    fn exit_loss_recovery<T: Transport>(&mut self, transport: &mut T) {
        transport.set_cwnd(max(transport.cwnd(), self.prior_cwnd));
        self.try_fast_path = false;
    }

    fn update_latest_delivery_signals<T: Transport>(
        &mut self,
        transport: &T,
        rs: &RateSample,
        sample_bw: u32,
    ) {
        self.loss_round_start = false;
        if rs.interval_us <= 0 || rs.acked_sacked == 0 {
            return;
        }

        self.bw_latest = max(self.bw_latest, sample_bw);
        self.inflight_latest = max(self.inflight_latest, rs.delivered as u32);

        if rs.prior_delivered >= self.loss_round_delivered {
            self.loss_round_delivered = transport.delivered();
            self.loss_round_start = true;
        }
    }

    fn advance_latest_delivery_signals<T: Transport>(
        &mut self,
        _transport: &T,
        rs: &RateSample,
        sample_bw: u32,
    ) {
        if self.loss_round_start && !rs.is_acking_tlp_retrans_seq {
            self.bw_latest = sample_bw;
            self.inflight_latest = rs.delivered as u32;
        }
    }

    fn update_congestion_signals<T: Transport>(
        &mut self,
        transport: &T,
        rs: &RateSample,
        sample_bw: u32,
    ) {
        if rs.interval_us <= 0 || rs.acked_sacked == 0 {
            return;
        }

        if !rs.is_app_limited || sample_bw >= self.max_bw() {
            self.take_max_bw_sample(sample_bw);
        }

        self.loss_in_round |= rs.losses > 0;

        if !self.loss_round_start {
            return;
        }

        self.adapt_lower_bounds(transport, rs);
        self.loss_in_round = false;
        self.ecn_in_round = false;
    }

    fn is_reno_coexistence_probe_time<T: Transport>(&self, transport: &T) -> bool {
        let rounds = min(
            self.config.bw_probe_max_rounds,
            self.target_inflight(transport) as u32,
        );
        self.rounds_since_probe >= rounds as u8
    }

    fn pick_probe_wait<T: Transport>(&mut self, transport: &T) {
        self.rounds_since_probe = transport.random_below(self.config.bw_probe_rand_rounds) as u8;
        self.probe_wait_us = self.config.bw_probe_base_us
            + transport.random_below(self.config.bw_probe_rand_us as u32) as u64;
    }

    fn set_cycle_idx(&mut self, idx: BbrPacingGainPhase) {
        self.cycle_idx = idx;
        self.try_fast_path = false;
    }

    fn start_bw_probe_refill<T: Transport>(&mut self, transport: &T, bw_probe_up_rounds: u8) {
        self.reset_lower_bounds();
        self.bw_probe_up_rounds = bw_probe_up_rounds;
        self.bw_probe_up_acks = 0;
        self.stopped_risky_probe = false;
        self.ack_phase = BbrAckPhase::Refilling;
        self.next_rtt_delivered = transport.delivered();
        self.set_cycle_idx(BbrPacingGainPhase::Refill);
    }

    fn start_bw_probe_up<T: Transport>(&mut self, transport: &T, sample_bw: u32) {
        self.ack_phase = BbrAckPhase::ProbeStarting;
        self.next_rtt_delivered = transport.delivered();
        self.cycle_mstamp = transport.now_us();
        self.reset_full_bw();
        self.full_bw = sample_bw;
        self.set_cycle_idx(BbrPacingGainPhase::Up);
        self.raise_inflight_hi_slope();
    }

    fn start_bw_probe_down<T: Transport>(&mut self, transport: &T) {
        self.reset_congestion_signals();
        self.bw_probe_up_cnt = u32::MAX;
        self.pick_probe_wait(transport);
        self.cycle_mstamp = transport.now_us();
        self.ack_phase = BbrAckPhase::ProbeStopping;
        self.next_rtt_delivered = transport.delivered();
        self.set_cycle_idx(BbrPacingGainPhase::Down);
    }

    fn start_bw_probe_cruise(&mut self) {
        if self.inflight_lo != u32::MAX {
            self.inflight_lo = min(self.inflight_lo, self.inflight_hi);
        }
        self.set_cycle_idx(BbrPacingGainPhase::Cruise);
    }

    fn handle_inflight_too_high<T: Transport>(&mut self, transport: &T, rs: &RateSample) {
        self.prev_probe_too_high = true;
        self.bw_probe_samples = false;

        if !rs.is_app_limited {
            self.inflight_hi = max(
                rs.tx_in_flight,
                ((self.target_inflight(transport) as u64 * (BBR_UNIT - self.config.beta) as u64)
                    >> BBR_SCALE) as u32,
            );
        }

        if self.mode == BbrMode::ProbeBw && self.cycle_idx == BbrPacingGainPhase::Up {
            self.start_bw_probe_down(transport);
        }
    }

    fn adapt_upper_bounds<T: Transport>(
        &mut self,
        transport: &T,
        rs: &RateSample,
        _sample_bw: u32,
    ) -> bool {
        if self.ack_phase == BbrAckPhase::ProbeStarting && self.round_start {
            self.ack_phase = BbrAckPhase::ProbeFeedback;
        }

        if self.ack_phase == BbrAckPhase::ProbeStopping && self.round_start {
            self.bw_probe_samples = false;
            self.ack_phase = BbrAckPhase::Init;

            if self.mode == BbrMode::ProbeBw && !rs.is_app_limited {
                self.advance_max_bw_filter();
            }

            if self.mode == BbrMode::ProbeBw
                && self.stopped_risky_probe
                && !self.prev_probe_too_high
            {
                self.start_bw_probe_refill(transport, 0);
                return true;
            }
        }

        if self.is_inflight_too_high(rs) {
            if self.bw_probe_samples {
                self.handle_inflight_too_high(transport, rs);
            }
        } else {
            if self.inflight_hi == u32::MAX {
                return false;
            }

            if rs.tx_in_flight > self.inflight_hi {
                self.inflight_hi = rs.tx_in_flight;
            }

            if self.mode == BbrMode::ProbeBw && self.cycle_idx == BbrPacingGainPhase::Up {
                self.probe_inflight_hi_upward(transport, rs);
            }
        }

        false
    }

    fn check_time_to_probe_bw<T: Transport>(&mut self, transport: &T, _rs: &RateSample) -> bool {
        if self.config.ecn_reprobe_gain > 0
            && self.ecn_eligible
            && self.ecn_in_cycle
            && !self.loss_in_cycle
            && !transport.in_recovery()
        {
            let n = ((self.inflight_hi as u64 * self.config.ecn_reprobe_gain as u64) >> BBR_SCALE)
                .leading_zeros()
                - 32;
            self.start_bw_probe_refill(transport, n as u8);
            return true;
        }

        if self.has_elapsed_in_phase(transport, self.probe_wait_us)
            || self.is_reno_coexistence_probe_time(transport)
        {
            self.start_bw_probe_refill(transport, 0);
            return true;
        }

        false
    }

    fn check_time_to_cruise<T: Transport>(&self, transport: &T, inflight: u32, bw: u32) -> bool {
        if inflight > self.inflight_with_headroom() {
            return false;
        }
        inflight <= self.inflight(transport, bw, BBR_UNIT)
    }

    fn update_cycle_phase<T: Transport>(&mut self, transport: &T, rs: &RateSample, sample_bw: u32) {
        if !self.full_bw_reached() {
            return;
        }

        if self.adapt_upper_bounds(transport, rs, sample_bw) {
            return;
        }

        if self.mode != BbrMode::ProbeBw {
            return;
        }

        let inflight = self.packets_in_net_at_edt(transport, rs.prior_in_flight);
        let bw = self.max_bw();

        match self.cycle_idx {
            BbrPacingGainPhase::Cruise => {
                if self.check_time_to_probe_bw(transport, rs) {
                    return;
                }
            }
            BbrPacingGainPhase::Refill => {
                if self.round_start {
                    self.bw_probe_samples = true;
                    self.start_bw_probe_up(transport, sample_bw);
                }
            }
            BbrPacingGainPhase::Up => {
                let mut is_bw_probe_done = false;

                if self.prev_probe_too_high && inflight >= self.inflight_hi {
                    self.stopped_risky_probe = true;
                    is_bw_probe_done = true;
                } else {
                    if transport.is_cwnd_limited() && transport.cwnd() >= self.inflight_hi {
                        self.reset_full_bw();
                        self.full_bw = sample_bw;
                    } else if self.full_bw_now {
                        is_bw_probe_done = true;
                    }
                }

                if is_bw_probe_done {
                    self.prev_probe_too_high = false;
                    self.start_bw_probe_down(transport);
                }
            }
            BbrPacingGainPhase::Down => {
                if self.check_time_to_probe_bw(transport, rs) {
                    return;
                }
                if self.check_time_to_cruise(transport, inflight, bw) {
                    self.start_bw_probe_cruise();
                }
            }
        }
    }

    fn exit_probe_rtt<T: Transport>(&mut self, transport: &mut T) {
        self.reset_lower_bounds();
        if self.full_bw_reached() {
            self.mode = BbrMode::ProbeBw;
            self.start_bw_probe_down(transport);
            self.start_bw_probe_cruise();
        } else {
            self.mode = BbrMode::Startup;
        }
    }

    fn check_loss_too_high_in_startup<T: Transport>(&mut self, transport: &T, rs: &RateSample) {
        if self.full_bw_reached() {
            return;
        }

        if rs.losses > 0 && self.loss_events_in_round < 0xF {
            self.loss_events_in_round += 1;
        }

        if self.config.full_loss_cnt > 0
            && self.loss_round_start
            && transport.in_recovery()
            && self.loss_events_in_round >= self.config.full_loss_cnt as u8
            && self.is_inflight_too_high(rs)
        {
            self.handle_queue_too_high_in_startup();
        }

        if self.loss_round_start {
            self.loss_events_in_round = 0;
        }
    }

    fn check_full_bw_reached<T: Transport>(
        &mut self,
        _transport: &T,
        rs: &RateSample,
        sample_bw: u32,
    ) {
        if self.full_bw_now || rs.is_app_limited {
            return;
        }

        let bw_thresh =
            ((self.full_bw as u64 * self.config.full_bw_thresh as u64) >> BBR_SCALE) as u32;
        if sample_bw >= bw_thresh {
            self.reset_full_bw();
            self.full_bw = sample_bw;
            return;
        }

        if !self.round_start {
            return;
        }

        self.full_bw_cnt += 1;
        self.full_bw_now = self.full_bw_cnt >= self.config.full_bw_cnt as u8;
        self.full_bw_reached |= self.full_bw_now;
    }

    fn check_drain<T: Transport>(&mut self, transport: &T, _rs: &RateSample, _sample_bw: u32) {
        if self.mode == BbrMode::Startup && self.full_bw_reached() {
            self.mode = BbrMode::Drain;
            self.reset_congestion_signals();
        }

        if self.mode == BbrMode::Drain
            && self.packets_in_net_at_edt(transport, transport.packets_in_flight())
                <= self.inflight(transport, self.max_bw(), BBR_UNIT)
        {
            self.mode = BbrMode::ProbeBw;
            self.start_bw_probe_down(transport);
        }
    }

    fn update_model<T: Transport>(&mut self, transport: &mut T, rs: &RateSample, sample_bw: u32) {
        self.update_congestion_signals(transport, rs, sample_bw);
        self.update_ack_aggregation(transport, rs);
        self.check_loss_too_high_in_startup(transport, rs);
        self.check_full_bw_reached(transport, rs, sample_bw);
        self.check_drain(transport, rs, sample_bw);
        self.update_cycle_phase(transport, rs, sample_bw);
        self.update_min_rtt(transport, rs);
    }

    fn run_fast_path<T: Transport>(
        &mut self,
        transport: &mut T,
        rs: &RateSample,
        sample_bw: u32,
        update_model: &mut bool,
    ) -> bool {
        if self.config.fast_path
            && self.try_fast_path
            && rs.is_app_limited
            && sample_bw < self.max_bw()
            && !self.loss_in_round
            && !self.ecn_in_round
        {
            let prev_mode = self.mode;
            let prev_min_rtt_us = self.min_rtt_us;

            self.check_drain(transport, rs, sample_bw);
            self.update_cycle_phase(transport, rs, sample_bw);
            self.update_min_rtt(transport, rs);

            if self.mode == prev_mode && self.min_rtt_us == prev_min_rtt_us && self.try_fast_path {
                return true;
            }

            *update_model = false;
        }
        false
    }

    fn note_loss(&mut self) {
        if !self.loss_in_round {
            self.loss_round_delivered = self.next_rtt_delivered;
        }
        self.loss_in_round = true;
        self.loss_in_cycle = true;
    }

    fn run_loss_probe_recovery<T: Transport>(&mut self, transport: &T) {
        self.note_loss();

        if !self.bw_probe_samples {
            return;
        }

        let rs = RateSample {
            lost: 1,
            tx_in_flight: self.inflight_latest + 1,
            is_app_limited: false,
            ..Default::default()
        };

        if self.is_inflight_too_high(&rs) {
            self.handle_inflight_too_high(transport, &rs);
        }
    }
}

/// Congestion window event types.
///
/// These events notify BBR of specific conditions that affect congestion
/// control but aren't part of normal ACK processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CwndEvent {
    /// Transmission starting after idle period.
    ///
    /// Signals that the application is resuming transmission after being idle.
    /// BBR uses this to reset certain measurements that may be stale.
    TxStart,
    /// ECN CE (Congestion Experienced) marked packet acknowledged.
    ///
    /// Indicates that the receiver reported a CE-marked packet, signaling
    /// congestion on the network path.
    EcnIsCe,
    /// ECN not CE marked after previous CE.
    ///
    /// Indicates that after receiving CE-marked packets, we're now getting
    /// ACKs for non-CE packets, suggesting congestion has cleared.
    EcnNoCe,
    /// Loss probe recovery event.
    ///
    /// Indicates that a loss probe timer fired and detected a probable loss.
    /// BBR responds by temporarily reducing sending rate.
    TlpRecovery,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple deterministic pseudo-random generator so that calls to `random_below()`
    /// return a value in the expected range while keeping the tests reproducible.
    fn simple_prng(seed: u64, max: u32) -> u32 {
        if max == 0 {
            return 0;
        }
        // A very small xorshift – good enough for tests.
        let mut x = seed as u32 + 0x9E3779B9;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x % max
    }

    /// A minimal in-memory Transport implementation that exposes just enough behaviour
    /// for exercising the BBR state-machine in unit tests. The implementation does not
    /// attempt to model a real network – instead it offers deterministic control over
    /// time, delivery counters and congestion-related signals so that test cases can
    /// craft arbitrary `RateSample`s.
    #[derive(Debug, Clone)]
    struct MockTransport {
        now_us: u64,
        delivered: u64,
        delivered_ce: u64,
        cwnd: u32,
        mss: u32,
        pacing_rate: u64,
        max_pacing_rate: u64,
        in_flight: u32,
        ecn_eligible_flag: bool,
        cwnd_limited: bool,
        srtt: Option<u32>,
        rcv_nxt: u32,
        in_recovery_flag: bool,
        lost_out: u32,
    }

    impl Default for MockTransport {
        fn default() -> Self {
            Self {
                now_us: 0,
                delivered: 0,
                delivered_ce: 0,
                cwnd: 10,
                mss: 1500,
                pacing_rate: 0,
                max_pacing_rate: 10_000_000_000, // 10 GByte/s – plenty for tests
                in_flight: 0,
                ecn_eligible_flag: false,
                cwnd_limited: true,
                srtt: Some(30_000), // 30 ms baseline RTT
                rcv_nxt: 0,
                in_recovery_flag: false,
                lost_out: 0,
            }
        }
    }

    impl MockTransport {
        /// Advance the clock by `delta` µs.
        fn tick(&mut self, delta: u64) {
            self.now_us += delta;
        }

        /// Convenience helper that crafts a `RateSample`, advances the transport internal
        /// counters and feeds it to BBR.
        fn ack(
            &mut self,
            bbr: &mut Bbr,
            delivered_pkts: u32,
            delivered_ce: u32,
            interval_us: u64,
            losses: u32,
        ) {
            let prior_delivered = self.delivered;
            self.delivered += delivered_pkts as u64;
            self.delivered_ce += delivered_ce as u64;
            // For the purpose of these unit tests we assume every ACK frees up the same
            // amount of inflight data.
            self.in_flight = self.in_flight.saturating_sub(delivered_pkts);
            self.tick(interval_us);

            let rs = RateSample {
                delivered: delivered_pkts as u64,
                interval_us,
                rtt_us: self.srtt.unwrap_or(30_000) as i64,
                losses,
                acked_sacked: delivered_pkts,
                prior_in_flight: self.in_flight + delivered_pkts, // value before the ACK
                is_ack_delayed: false,
                is_app_limited: false,
                tx_in_flight: self.in_flight + delivered_pkts,
                lost: losses as i32,
                delivered_ce,
                prior_delivered,
                is_acking_tlp_retrans_seq: false,
            };
            bbr.update(self, &rs);
        }
    }

    impl Transport for MockTransport {
        fn now_us(&self) -> u64 {
            self.now_us
        }

        fn delivered(&self) -> u64 {
            self.delivered
        }

        fn delivered_ce(&self) -> u64 {
            self.delivered_ce
        }

        fn packets_in_flight(&self) -> u32 {
            self.in_flight
        }

        fn cwnd(&self) -> u32 {
            self.cwnd
        }

        fn set_cwnd(&mut self, cwnd: u32) {
            self.cwnd = cwnd;
        }

        fn mss(&self) -> u32 {
            self.mss
        }

        fn pacing_rate(&self) -> u64 {
            self.pacing_rate
        }

        fn set_pacing_rate(&mut self, rate: u64) {
            self.pacing_rate = rate;
        }

        fn max_pacing_rate(&self) -> u64 {
            self.max_pacing_rate
        }

        fn ecn_eligible(&self) -> bool {
            self.ecn_eligible_flag
        }

        fn is_cwnd_limited(&self) -> bool {
            self.cwnd_limited
        }

        fn random_below(&self, max: u32) -> u32 {
            simple_prng(self.now_us, max)
        }

        fn srtt_us(&self) -> Option<u32> {
            self.srtt
        }

        fn rcv_nxt(&self) -> u32 {
            self.rcv_nxt
        }

        fn in_recovery(&self) -> bool {
            self.in_recovery_flag
        }

        fn lost_out(&self) -> u32 {
            self.lost_out
        }
    }

    // -------------------------------------------------------------------------------------
    //  Test cases
    // -------------------------------------------------------------------------------------

    #[test]
    fn startup_transitions_to_drain_and_probe_bw() {
        let cfg = BbrConfig::default();
        let mut bbr = Bbr::new(cfg.clone());
        let mut tr = MockTransport::default();

        // Initialise the controller.
        bbr.init(&mut tr);

        // Feed a handful of ACKs to allow BBR to grow cwnd and detect the pipe is full.
        for _ in 0..6 {
            tr.ack(&mut bbr, 10, 0, 50_000, 0);
        }

        // BBR should have exited STARTUP (it might already have progressed beyond DRAIN if the
        // mock path had very little in-flight data). We only assert that it is no longer in
        // STARTUP and eventually stabilises in PROBE_BW.
        assert_ne!(bbr.mode, BbrMode::Startup, "BBR failed to exit STARTUP");

        // One more ACK with an empty flight to make sure DRAIN (if any) completes.
        tr.in_flight = 0;
        tr.ack(&mut bbr, 0, 0, 50_000, 0);

        assert_eq!(
            bbr.mode,
            BbrMode::ProbeBw,
            "BBR should be in PROBE_BW after the queue is drained"
        );
    }

    #[test]
    fn probe_rtt_mode_is_entered_after_min_rtt_window_expires() {
        let mut cfg = BbrConfig::default();
        cfg.min_rtt_win_sec = 0; // no extra waiting for min_rtt window
        cfg.probe_rtt_win_ms = 0; // force probe_rtt_expired immediately
        cfg.probe_rtt_mode_ms = 50; // short probe RTT duration

        let mut bbr = Bbr::new(cfg);
        let mut tr = MockTransport::default();
        bbr.init(&mut tr);

        // Pretend the probe_rtt_min_stamp is in the distant past so the window is expired.
        bbr.probe_rtt_min_stamp = tr.now_us.saturating_sub(10_000_000);

        // Send one ACK; this should trigger entry into PROBE_RTT.
        tr.ack(&mut bbr, 1, 0, 25_000, 0);
        assert_eq!(
            bbr.mode,
            BbrMode::ProbeRtt,
            "BBR should enter PROBE_RTT when the ProbeRTT window has expired"
        );
    }

    #[test]
    fn ecn_alpha_updates_on_congestion_experienced_marks() {
        let mut cfg = BbrConfig::default();
        cfg.ecn_max_rtt_us = 0; // allow ECN regardless of RTT
        let mut bbr = Bbr::new(cfg.clone());
        let mut tr = MockTransport::default();
        tr.ecn_eligible_flag = true;

        bbr.init(&mut tr);

        // Baseline ACK without CE to establish initial alpha.
        tr.ack(&mut bbr, 10, 0, 50_000, 0);
        let alpha_before = bbr.ecn_alpha;

        // Now introduce 50% CE marks (5 out of 10 packets).
        tr.ack(&mut bbr, 10, 5, 50_000, 0);
        assert!(
            bbr.ecn_alpha < alpha_before,
            "ECN alpha should drop when CE marks are observed"
        );
    }

    #[test]
    fn congestion_window_never_drops_below_minimum() {
        let mut cfg = BbrConfig::default();
        cfg.cwnd_min_target = 4; // ensure we know the hard minimum
        let mut bbr = Bbr::new(cfg);
        let mut tr = MockTransport::default();
        tr.cwnd = 4;
        bbr.init(&mut tr);

        // Force PROBE_RTT which tries to shrink cwnd, but the implementation must honour
        // cwnd_min_target.
        bbr.mode = BbrMode::ProbeRtt;
        tr.ack(&mut bbr, 1, 0, 20_000, 0);
        assert!(tr.cwnd >= 4, "cwnd dropped below cwnd_min_target");
    }

    #[test]
    fn loss_signals_reduce_inflight_hi() {
        let mut bbr = Bbr::new(BbrConfig::default());
        let mut tr = MockTransport::default();
        bbr.init(&mut tr);

        // Get BBR into PROBE_BW->UP so that it raises inflight_hi.
        bbr.mode = BbrMode::ProbeBw;
        bbr.set_cycle_idx(BbrPacingGainPhase::Up);
        bbr.inflight_hi = 50;
        tr.cwnd = 50;
        tr.in_flight = 50;

        // Pretend we've been sampling during a bandwidth probe.
        bbr.bw_probe_samples = true;

        // Report substantial loss while a large amount of data was in flight.
        let rs = RateSample {
            tx_in_flight: 50,
            lost: 10,
            ..Default::default()
        };
        // `skb_marked_lost` is where inflight_hi is updated on loss.
        bbr.skb_marked_lost(&tr, rs.tx_in_flight, rs.lost, 1);

        assert!(
            bbr.inflight_hi < 50,
            "inflight_hi should have been reduced in response to loss"
        );
    }
}
