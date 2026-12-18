//! Pure-Rust, zero-OS-dependency protocol codecs and state machines for low-latency
//! AirPods Gaming Mode audio (`airbridge-protocol`).
//!
//! Modules:
//! - [`models`]: Apple AirPods & Beats hardware PID / A-number capability table.
//! - [`ble_proximity`]: Apple `0x004C` Continuity Type `0x07` Proximity Pairing TLV parser and smoothed-RSSI tracker.
//! - [`aacp`]: Apple Accessory Control Protocol (L2CAP PSM `0x1001`) encoder/decoder (incl. Gaming Mode `0x0B` jitter buffer, Pro 2/3 acoustics, rename, IMU `0x0017`/`devmotion6`, H2 head gestures).
//! - [`heart_rate`]: AirPods Pro 3 optical PPG `RtBuddy` decoder and rolling heart-rate tracker.
//! - [`latency`]: End-to-end latency range estimator and coordinated `1.1x`/`0.9x` buffer adjuster.
//! - [`eq`]: 10-band Parametric EQ presets, clamps, and Late-Night compressor config.
//! - [`motion`]: Quaternion/Euler math, `MotionCalibrator`, OpenTrack UDP & Cemuhook DSU (`DSUS`) encoders, `HeadLeanController`, and `HeadGestureDetector`.
//! - [`controllers`]: `AutoSwitchController`, `AutoPauseController`, `BatteryCoach`, `WalkAwayController`, and `RfSignalCoach`.
//! - [`pico`]: Raspberry Pi Pico 2 W (`CAFE:4015`/`CAFE:4005`) 64-byte HID Feature Report 2 & 3 RPC codec.
//! - [`types`]: Shared hardware/DSP leaf primitives (`SpatialAudioMode`, `WindowsSpatialEngine`, `PingBudTarget`, `DriverSetupStatus`, `RunningProcessInfo`, `BleProximityObservation`, `normalize_process_name`).

pub mod aacp;
pub mod ble_proximity;
pub mod controllers;
pub mod eq;
pub mod error;
pub mod heart_rate;
pub mod latency;
pub mod models;
pub mod motion;
pub mod pico;
pub mod types;

pub use error::ProtocolError;
