//! macOS 14+ native AirPods head-tracking via Apple's public `CoreMotion`
//! `CMHeadphoneMotionManager` API.
//!
//! Feeds live relative head orientation (`yaw`, `pitch`, `roll`) directly into
//! [`crate::spatial::SpatialControl`] while Head-Tracked Spatial Audio is active over
//! Standard macOS Bluetooth.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use libloading::Library;
use objc2::rc::{autoreleasepool, Retained};
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2::{msg_send, ClassType};
use objc2_foundation::NSString;

use crate::spatial::{SpatialControl, SpatialPose};

/// CoreMotion `CMAuthorizationStatus` values (`<CoreMotion/CMAuthorization.h>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotionAuthStatus {
    NotDetermined,
    Restricted,
    Denied,
    Authorized,
}

fn core_motion_class() -> Option<&'static AnyClass> {
    static FRAMEWORK: OnceLock<Option<Library>> = OnceLock::new();
    let _ = FRAMEWORK.get_or_init(|| {
        // SAFETY: Loading Apple's system CoreMotion framework once for the lifetime of the process.
        unsafe { Library::new("/System/Library/Frameworks/CoreMotion.framework/CoreMotion").ok() }
    });
    AnyClass::get(c"CMHeadphoneMotionManager")
}

/// Returns `true` if the current app bundle declares `NSMotionUsageDescription` in `Info.plist`.
///
/// macOS TCC terminates any process that starts `CMHeadphoneMotionManager` without this key,
/// so we verify its presence before starting motion updates (preventing aborts in raw CLI runs).
#[must_use]
pub fn has_motion_usage_description() -> bool {
    autoreleasepool(|_| {
        let Some(bundle_cls) = AnyClass::get(c"NSBundle") else {
            return false;
        };
        // SAFETY: Standard Foundation `[NSBundle mainBundle]` and `objectForInfoDictionaryKey:`.
        unsafe {
            let main_bundle: Option<Retained<AnyObject>> = msg_send![bundle_cls, mainBundle];
            let Some(bundle) = main_bundle else {
                return false;
            };
            let key = NSString::from_str("NSMotionUsageDescription");
            let val: Option<Retained<AnyObject>> =
                msg_send![&*bundle, objectForInfoDictionaryKey: &*key];
            val.is_some()
        }
    })
}

/// Returns the current macOS Motion & Fitness authorization status for headphone motion.
#[must_use]
pub fn authorization_status() -> MotionAuthStatus {
    let Some(cls) = core_motion_class() else {
        return MotionAuthStatus::Restricted;
    };
    // SAFETY: `+[CMHeadphoneMotionManager authorizationStatus]` returns `NSInteger`.
    let raw: isize = unsafe { msg_send![cls, authorizationStatus] };
    match raw {
        1 => MotionAuthStatus::Restricted,
        2 => MotionAuthStatus::Denied,
        3 => MotionAuthStatus::Authorized,
        _ => MotionAuthStatus::NotDetermined,
    }
}

/// Returns `true` when `CMHeadphoneMotionManager` is present and reports device motion available.
#[must_use]
pub fn is_available() -> bool {
    autoreleasepool(|_| {
        let Some(cls) = core_motion_class() else {
            return false;
        };
        // SAFETY: Allocating and querying `isDeviceMotionAvailable` on `CMHeadphoneMotionManager`.
        unsafe {
            let raw: *mut AnyObject = msg_send![cls, alloc];
            let raw: *mut AnyObject = msg_send![raw, init];
            let Some(mgr) = Retained::from_raw(raw) else {
                return false;
            };
            let avail: Bool = msg_send![&*mgr, isDeviceMotionAvailable];
            avail.as_bool()
        }
    })
}

/// Converts CoreMotion attitude radians (`yaw`, `pitch`, `roll`) relative to a captured forward
/// neutral pose into [`SpatialPose`] degrees matching [`crate::spatial::BinauralSpatializer`].
///
/// `CMHeadphoneMotionManager` yaw increases clockwise when viewed from above (turning head right
/// produces a positive delta), which directly matches `BinauralSpatializer`'s sign convention so
/// virtual speakers counter-rotate (`az = speaker - yaw_deg`) and stay anchored to the monitor.
#[must_use]
pub fn relative_head_pose_deg(
    raw_yaw_rad: f64,
    raw_pitch_rad: f64,
    raw_roll_rad: f64,
    ref_yaw_rad: f64,
    ref_pitch_rad: f64,
    ref_roll_rad: f64,
) -> SpatialPose {
    if !raw_yaw_rad.is_finite()
        || !raw_pitch_rad.is_finite()
        || !raw_roll_rad.is_finite()
        || !ref_yaw_rad.is_finite()
        || !ref_pitch_rad.is_finite()
        || !ref_roll_rad.is_finite()
    {
        return SpatialPose::default();
    }
    let dyaw_raw = (raw_yaw_rad - ref_yaw_rad).to_degrees();
    let dpitch_raw = (raw_pitch_rad - ref_pitch_rad).to_degrees();
    let droll_raw = (raw_roll_rad - ref_roll_rad).to_degrees();
    if !dyaw_raw.is_finite() || !dpitch_raw.is_finite() || !droll_raw.is_finite() {
        return SpatialPose::default();
    }
    let dyaw = (dyaw_raw + 180.0).rem_euclid(360.0) - 180.0;
    let dpitch = dpitch_raw.clamp(-90.0, 90.0);
    let droll = ((droll_raw + 180.0).rem_euclid(360.0) - 180.0).clamp(-90.0, 90.0);
    SpatialPose {
        yaw_deg: dyaw as f32,
        pitch_deg: dpitch as f32,
        roll_deg: droll as f32,
    }
}

/// Active macOS `CMHeadphoneMotionManager` polling session streaming AirPods head orientation
/// into a [`SpatialControl`] handle. Dropping it stops updates and resets the pose to center.
pub struct MacHeadphoneMotionSession {
    stop: Arc<AtomicBool>,
    recenter_req: Arc<AtomicBool>,
    spatial: SpatialControl,
    worker: Option<JoinHandle<()>>,
}

impl MacHeadphoneMotionSession {
    /// Starts streaming headphone motion into `spatial`.
    pub fn start(spatial: SpatialControl) -> Result<Self, String> {
        let Some(_) = core_motion_class() else {
            return Err("Head-tracked spatial audio requires macOS 14 or newer.".into());
        };
        if !has_motion_usage_description() {
            return Err(
                "Open GamePods from Applications (GamePods.app) to use macOS head-tracked spatial audio."
                    .into(),
            );
        }
        match authorization_status() {
            MotionAuthStatus::Denied => {
                return Err(
                    "Allow Motion & Fitness for GamePods in System Settings → Privacy & Security → Motion & Fitness for head-tracked spatial audio."
                        .into(),
                );
            }
            MotionAuthStatus::Restricted => {
                return Err(
                    "Headphone motion tracking is restricted by macOS system policy.".into(),
                );
            }
            MotionAuthStatus::NotDetermined | MotionAuthStatus::Authorized => {}
        }
        if !is_available() {
            return Err("Headphone motion sensors aren't available on this Mac or headset.".into());
        }

        let stop = Arc::new(AtomicBool::new(false));
        let recenter_req = Arc::new(AtomicBool::new(false));
        let stop_w = Arc::clone(&stop);
        let recenter_w = Arc::clone(&recenter_req);
        let spatial_w = spatial.clone();

        let worker = thread::Builder::new()
            .name("gamepods-mac-head-motion".into())
            .spawn(move || run_motion_loop(stop_w, recenter_w, spatial_w))
            .map_err(|e| format!("Failed to start macOS head-tracking thread: {e}"))?;

        Ok(Self {
            stop,
            recenter_req,
            spatial,
            worker: Some(worker),
        })
    }

    /// Requests that the next CoreMotion sample become the centered forward reference pose.
    pub fn recenter(&self) {
        self.recenter_req.store(true, Ordering::Release);
        self.spatial.set_pose(SpatialPose::default());
    }
}

impl Drop for MacHeadphoneMotionSession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.spatial.set_pose(SpatialPose::default());
    }
}

fn run_motion_loop(stop: Arc<AtomicBool>, recenter_req: Arc<AtomicBool>, spatial: SpatialControl) {
    let Some(cls) = core_motion_class() else {
        return;
    };
    let manager = autoreleasepool(|_| {
        // SAFETY: Allocating and initializing a fresh `CMHeadphoneMotionManager` owned by this thread.
        unsafe {
            let raw: *mut AnyObject = msg_send![cls, alloc];
            let raw: *mut AnyObject = msg_send![raw, init];
            Retained::from_raw(raw)
        }
    });
    let Some(manager) = manager else {
        return;
    };

    // SAFETY: `startDeviceMotionUpdates` is a documented pull-mode API on `CMHeadphoneMotionManager`.
    unsafe {
        let _: () = msg_send![&*manager, startDeviceMotionUpdates];
    }

    let mut reference: Option<(f64, f64, f64)> = None;
    while !stop.load(Ordering::Acquire) {
        if recenter_req.swap(false, Ordering::AcqRel) {
            reference = None;
        }
        autoreleasepool(|_| {
            // SAFETY: Reading `deviceMotion` and `attitude.{yaw,pitch,roll}` on the owned manager.
            unsafe {
                let motion: Option<Retained<AnyObject>> = msg_send![&*manager, deviceMotion];
                if let Some(motion) = motion {
                    let attitude: Option<Retained<AnyObject>> = msg_send![&*motion, attitude];
                    if let Some(attitude) = attitude {
                        let yaw: f64 = msg_send![&*attitude, yaw];
                        let pitch: f64 = msg_send![&*attitude, pitch];
                        let roll: f64 = msg_send![&*attitude, roll];
                        if yaw.is_finite() && pitch.is_finite() && roll.is_finite() {
                            let (ry, rp, rr) = *reference.get_or_insert((yaw, pitch, roll));
                            let pose = relative_head_pose_deg(yaw, pitch, roll, ry, rp, rr);
                            spatial.set_pose(pose);
                        }
                    }
                }
            }
        });
        thread::sleep(Duration::from_millis(16));
    }

    // SAFETY: Always stop CoreMotion updates before dropping the manager.
    unsafe {
        let _: () = msg_send![&*manager, stopDeviceMotionUpdates];
    }
    let _ = NSString::class();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_head_pose_handles_sign_and_pi_wraparound() {
        // Zero movement stays centered.
        let p0 = relative_head_pose_deg(0.5, 0.1, -0.2, 0.5, 0.1, -0.2);
        assert!(p0.yaw_deg.abs() < 1e-4);
        assert!(p0.pitch_deg.abs() < 1e-4);
        assert!(p0.roll_deg.abs() < 1e-4);

        // Turning head RIGHT increases CMHeadphoneMotionManager yaw by +30° -> +30° for spatializer.
        let right = relative_head_pose_deg(30.0_f64.to_radians(), 0.0, 0.0, 0.0, 0.0, 0.0);
        assert!((right.yaw_deg - 30.0).abs() < 0.05);

        // Wrap-around across +180/-180: turning RIGHT +20° from +170° to -170° -> +20° yaw.
        let wrap = relative_head_pose_deg(
            (-170.0_f64).to_radians(),
            0.0,
            0.0,
            170.0_f64.to_radians(),
            0.0,
            0.0,
        );
        assert!((wrap.yaw_deg - 20.0).abs() < 0.05);

        // Turning head LEFT across -180/+180: -20° from -170° to +170° -> -20° yaw.
        let wrap_left = relative_head_pose_deg(
            170.0_f64.to_radians(),
            0.0,
            0.0,
            (-170.0_f64).to_radians(),
            0.0,
            0.0,
        );
        assert!((wrap_left.yaw_deg + 20.0).abs() < 0.05);

        // Roll wrap-around across +180/-180: +20° from +170° to -170° -> +20° roll (not clamped to -90°).
        let roll_wrap = relative_head_pose_deg(
            0.0,
            0.0,
            (-170.0_f64).to_radians(),
            0.0,
            0.0,
            170.0_f64.to_radians(),
        );
        assert!((roll_wrap.roll_deg - 20.0).abs() < 0.05);

        let roll_wrap_neg = relative_head_pose_deg(
            0.0,
            0.0,
            170.0_f64.to_radians(),
            0.0,
            0.0,
            (-170.0_f64).to_radians(),
        );
        assert!((roll_wrap_neg.roll_deg + 20.0).abs() < 0.05);
    }

    #[test]
    fn relative_head_pose_guards_non_finite_and_extreme_values_in_o1() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                relative_head_pose_deg(bad, 0.0, 0.0, 0.0, 0.0, 0.0),
                SpatialPose::default()
            );
            assert_eq!(
                relative_head_pose_deg(0.0, bad, 0.0, 0.0, 0.0, 0.0),
                SpatialPose::default()
            );
            assert_eq!(
                relative_head_pose_deg(0.0, 0.0, bad, 0.0, 0.0, 0.0),
                SpatialPose::default()
            );
            assert_eq!(
                relative_head_pose_deg(0.0, 0.0, 0.0, bad, 0.0, 0.0),
                SpatialPose::default()
            );
            assert_eq!(
                relative_head_pose_deg(0.0, 0.0, 0.0, 0.0, bad, 0.0),
                SpatialPose::default()
            );
            assert_eq!(
                relative_head_pose_deg(0.0, 0.0, 0.0, 0.0, 0.0, bad),
                SpatialPose::default()
            );
        }

        // Overflowing delta returns default pose instead of NaN/inf.
        assert_eq!(
            relative_head_pose_deg(f64::MAX, 0.0, 0.0, -f64::MAX, 0.0, 0.0),
            SpatialPose::default()
        );

        // Huge finite angle completes in O(1) and lands within [-180, 180) and [-90, 90].
        let huge = relative_head_pose_deg(1e12, 0.0, -1e12, 0.0, 0.0, 0.0);
        assert!(huge.yaw_deg.is_finite() && (-180.0..=180.0).contains(&huge.yaw_deg));
        assert!(huge.roll_deg.is_finite() && (-90.0..=90.0).contains(&huge.roll_deg));
    }

    #[test]
    fn rightward_coremotion_turn_anchors_virtual_stage_to_left_ear() {
        use crate::ring::{f32_to_i16, CHANNELS, FRAME_SAMPLES_PER_CHANNEL, SAMPLE_RATE};
        use crate::spatial::{BinauralSpatializer, SpatialMode};
        use std::f32::consts::PI;

        let mut sp = BinauralSpatializer::new(SAMPLE_RATE);
        let ctrl = sp.control();
        ctrl.set_mode(SpatialMode::HeadTracked);
        // Rightward turn (+60° clockwise in CoreMotion) should leave the front monitor on the left.
        ctrl.set_pose(relative_head_pose_deg(
            60.0_f64.to_radians(),
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
        ));
        let mut buf = vec![0i16; FRAME_SAMPLES_PER_CHANNEL * CHANNELS];
        for _ in 0..5 {
            for i in 0..FRAME_SAMPLES_PER_CHANNEL {
                let s = (2.0 * PI * 2500.0 * i as f32 / SAMPLE_RATE as f32).sin();
                buf[2 * i] = f32_to_i16(s * 0.45);
                buf[2 * i + 1] = f32_to_i16(s * 0.45);
            }
            sp.process_i16_in_place(&mut buf);
        }
        let rms = |ch: usize| -> f32 {
            let sum: f64 = (0..FRAME_SAMPLES_PER_CHANNEL)
                .map(|f| {
                    let v = buf[f * CHANNELS + ch] as f64 / 32768.0;
                    v * v
                })
                .sum();
            (sum / FRAME_SAMPLES_PER_CHANNEL as f64).sqrt() as f32
        };
        assert!(rms(0) > rms(1) * 1.35);
    }
}
