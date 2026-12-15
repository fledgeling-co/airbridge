use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

use core_foundation_sys::base::CFRelease;
use core_foundation_sys::string::{kCFStringEncodingUTF8, CFStringGetCString, CFStringRef};
use cpal::traits::{DeviceTrait, HostTrait};
use libloading::Library;
use objc2::runtime::{AnyClass, AnyObject};
use objc2::{msg_send, rc::Retained, AnyThread};
use objc2_core_audio::{
    kAudioAggregateDeviceIsPrivateKey, kAudioAggregateDeviceNameKey,
    kAudioAggregateDeviceTapAutoStartKey, kAudioAggregateDeviceTapListKey,
    kAudioAggregateDeviceUIDKey, kAudioDevicePropertyTransportType,
    kAudioDeviceTransportTypeVirtual, kAudioHardwarePropertyProcessObjectList,
    kAudioHardwarePropertyTranslatePIDToProcessObject, kAudioHardwarePropertyTranslateUIDToDevice,
    kAudioProcessPropertyBundleID, kAudioProcessPropertyIsRunningOutput, kAudioProcessPropertyPID,
    kAudioSubTapDriftCompensationKey, kAudioSubTapUIDKey, AudioHardwareCreateAggregateDevice,
    AudioHardwareDestroyAggregateDevice, AudioObjectID, CATapDescription, CATapMuteBehavior,
};
use objc2_core_foundation::CFDictionary;
use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSString};

use crate::app_mixer::{normalize_app_identity, AudioAppSession};
use crate::platform::RunningProcessInfo;

use super::{
    AudioObjectGetPropertyData, AudioObjectGetPropertyDataSize, AudioObjectPropertyAddress,
    CoreAudioProcessTapConfig, PlatformError, K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL, K_AUDIO_OBJECT_SYSTEM_OBJECT,
};

type CreateTap = unsafe extern "C" fn(*const CATapDescription, *mut AudioObjectID) -> i32;
type DestroyTap = unsafe extern "C" fn(AudioObjectID) -> i32;
const TAP_INPUT_UID_PREFIX: &str = "dev.gamepods.output-tap.";

pub(super) fn is_tap_input(id: &cpal::DeviceId) -> bool {
    id.id().starts_with(TAP_INPUT_UID_PREFIX)
}

pub(super) struct TapApi {
    _framework: Library,
    create: CreateTap,
    destroy: DestroyTap,
}

impl TapApi {
    pub(super) fn load() -> Option<Self> {
        const CORE_AUDIO: &str = "/System/Library/Frameworks/CoreAudio.framework/CoreAudio";
        // Resolve the macOS 14.2 symbols at runtime so older systems can use a virtual input.
        // SAFETY: The types match the Core Audio declarations and the library outlives the pointers.
        unsafe {
            let framework = Library::new(CORE_AUDIO).ok()?;
            let create = *framework.get(b"AudioHardwareCreateProcessTap\0").ok()?;
            let destroy = *framework.get(b"AudioHardwareDestroyProcessTap\0").ok()?;
            Some(Self {
                _framework: framework,
                create,
                destroy,
            })
        }
    }
}

pub(super) struct OutputTap {
    // Fields are dropped in order. The input must release its tap before the tap is destroyed.
    _aggregate: PrivateAggregate,
    _tap: ProcessTap,
}

struct ProcessTap {
    api: TapApi,
    id: AudioObjectID,
}

struct PrivateAggregate(AudioObjectID);

impl OutputTap {
    pub(super) fn open(
        api: TapApi,
        host: &cpal::Host,
        output: &cpal::DeviceId,
        config: &CoreAudioProcessTapConfig,
    ) -> Result<(Self, cpal::Device), PlatformError> {
        // Objective-C convenience methods can use autoreleased values on this Rust worker thread.
        objc2::rc::autoreleasepool(|_| Self::open_inner(api, host, output, config))
    }

    fn open_inner(
        api: TapApi,
        host: &cpal::Host,
        output: &cpal::DeviceId,
        config: &CoreAudioProcessTapConfig,
    ) -> Result<(Self, cpal::Device), PlatformError> {
        static NEXT_AGGREGATE: AtomicU32 = AtomicU32::new(0);
        let id = NEXT_AGGREGATE.fetch_add(1, Ordering::Relaxed);
        let uid = format!("{TAP_INPUT_UID_PREFIX}{}.{id}", std::process::id());
        let output_uid = NSString::from_str(output.id());
        let description = if !config.included_pids.is_empty() {
            let included: Vec<_> = config
                .included_pids
                .iter()
                .copied()
                .filter_map(audio_process_id)
                .map(NSNumber::new_u32)
                .collect();
            if included.is_empty() {
                return Err(PlatformError::DeviceNotFound(
                    "Target audio process is not active in CoreAudio".into(),
                ));
            }
            let processes = NSArray::from_retained_slice(&included);
            // SAFETY: `processes` contains valid CoreAudio process `AudioObjectID`s.
            unsafe {
                let description = CATapDescription::initStereoMixdownOfProcesses(
                    CATapDescription::alloc(),
                    &processes,
                );
                description.setName(&NSString::from_str(&config.tap_name));
                description.setPrivate(true);
                description.setMuteBehavior(if config.mute_original {
                    CATapMuteBehavior::MutedWhenTapped
                } else {
                    CATapMuteBehavior::Unmuted
                });
                description
            }
        } else {
            let own_pid = config.exclude_self_pid.then_some(std::process::id() as i32);
            let processes: Vec<_> = config
                .excluded_pids
                .iter()
                .copied()
                .chain(own_pid)
                .filter_map(audio_process_id)
                .map(NSNumber::new_u32)
                .collect();
            let processes = NSArray::from_retained_slice(&processes);

            // SAFETY: The selected UID belongs to a Core Audio output and the process list contains
            // HAL AudioObjectIDs. The tap leaves audio on the existing output route.
            unsafe {
                let description = CATapDescription::initExcludingProcesses_andDeviceUID_withStream(
                    CATapDescription::alloc(),
                    &processes,
                    &output_uid,
                    0,
                );
                description.setName(&NSString::from_str(&config.tap_name));
                description.setPrivate(true);
                description.setMuteBehavior(if config.mute_original {
                    CATapMuteBehavior::MutedWhenTapped
                } else {
                    CATapMuteBehavior::Unmuted
                });
                description
            }
        };

        let mut tap_id = 0;
        // SAFETY: The initialized description and output ID remain valid during the call.
        let status = unsafe { (api.create)(&*description, &mut tap_id) };
        check_status(status, "create the output tap")?;
        let tap = ProcessTap { api, id: tap_id };

        // SAFETY: The initialized description owns its UUID.
        let tap_uid = unsafe { description.UUID().UUIDString() };
        let enabled = NSNumber::new_bool(true);
        let tap_properties = dictionary([
            (kAudioSubTapUIDKey, &tap_uid),
            (kAudioSubTapDriftCompensationKey, &enabled),
        ]);
        let taps = NSArray::from_retained_slice(&[tap_properties]);
        let properties = dictionary([
            (
                kAudioAggregateDeviceNameKey,
                &NSString::from_str(&config.tap_name),
            ),
            (kAudioAggregateDeviceUIDKey, &NSString::from_str(&uid)),
            (kAudioAggregateDeviceIsPrivateKey, &enabled),
            (kAudioAggregateDeviceTapAutoStartKey, &enabled),
            (kAudioAggregateDeviceTapListKey, &taps),
        ]);
        let aggregate = PrivateAggregate::create(&properties)?;
        let capture_id = cpal::DeviceId::new(output.host(), uid);
        let capture = host
            .device_by_id(&capture_id)
            .filter(DeviceTrait::supports_input)
            .ok_or_else(|| {
                PlatformError::DeviceNotFound("CoreAudio tap input is unavailable".into())
            })?;
        Ok((
            Self {
                _aggregate: aggregate,
                _tap: tap,
            },
            capture,
        ))
    }
}

impl Drop for ProcessTap {
    fn drop(&mut self) {
        // SAFETY: The tap belongs to this handle and its aggregate has been removed.
        let status = unsafe { (self.api.destroy)(self.id) };
        if status != 0 {
            tracing::warn!(status, "Failed to release the CoreAudio output tap");
        }
    }
}

impl PrivateAggregate {
    fn create(properties: &NSDictionary<NSString, AnyObject>) -> Result<Self, PlatformError> {
        let properties: &CFDictionary<NSString, AnyObject> = properties.as_ref();
        let mut id = 0;
        // SAFETY: The dictionary uses the documented Core Audio keys and value types.
        let status = unsafe {
            AudioHardwareCreateAggregateDevice(properties.as_opaque(), NonNull::from(&mut id))
        };
        check_status(status, "create the private capture device")?;
        Ok(Self(id))
    }
}

impl Drop for PrivateAggregate {
    fn drop(&mut self) {
        // SAFETY: The private device belongs to this handle and its stream has been released.
        let status = unsafe { AudioHardwareDestroyAggregateDevice(self.0) };
        if status != 0 {
            tracing::warn!(status, "Failed to release the CoreAudio capture device");
        }
    }
}

fn audio_process_id(pid: i32) -> Option<AudioObjectID> {
    read_property(
        K_AUDIO_OBJECT_SYSTEM_OBJECT,
        kAudioHardwarePropertyTranslatePIDToProcessObject,
        Some(&pid),
    )
    .filter(|&id| id != 0)
}

pub(super) fn device_id_for_uid(uid: &str) -> Option<AudioObjectID> {
    if uid.is_empty() {
        return None;
    }
    objc2::rc::autoreleasepool(|_| {
        let uid = NSString::from_str(uid);
        let qualifier: *const NSString = &*uid;
        read_property(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            kAudioHardwarePropertyTranslateUIDToDevice,
            Some(&qualifier),
        )
        .filter(|&id| id != 0)
    })
}

pub(super) fn is_virtual_device(id: &cpal::DeviceId) -> bool {
    device_id_for_uid(id.id())
        .and_then(|id| read_property::<()>(id, kAudioDevicePropertyTransportType, None))
        == Some(kAudioDeviceTransportTypeVirtual)
}

fn read_property<T>(object: AudioObjectID, selector: u32, qualifier: Option<&T>) -> Option<u32> {
    let address = AudioObjectPropertyAddress {
        m_selector: selector,
        m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let mut value: u32 = 0;
    let mut size = size_of::<u32>() as u32;
    let qualifier_size = qualifier.map_or(0, |_| size_of::<T>() as u32);
    let qualifier = qualifier.map_or(std::ptr::null(), |value| std::ptr::from_ref(value).cast());
    // SAFETY: The callers supply the documented qualifier type and each property returns a u32.
    let status = unsafe {
        AudioObjectGetPropertyData(
            object,
            &address,
            qualifier_size,
            qualifier,
            &mut size,
            (&mut value as *mut u32).cast(),
        )
    };
    (status == 0 && size == size_of::<u32>() as u32).then_some(value)
}

fn dictionary<const N: usize>(
    values: [(&CStr, &AnyObject); N],
) -> Retained<NSDictionary<NSString, AnyObject>> {
    let keys =
        values.map(|(key, _)| NSString::from_str(key.to_str().expect("ASCII Core Audio key")));
    NSDictionary::from_slices(
        &keys.each_ref().map(|key| &**key),
        &values.map(|(_, value)| value),
    )
}

fn check_status(status: i32, operation: &str) -> Result<(), PlatformError> {
    if status == 0 {
        Ok(())
    } else {
        Err(PlatformError::Backend(format!(
            "CoreAudio could not {operation} (OSStatus {status})"
        )))
    }
}

fn ensure_appkit_loaded() {
    static APPKIT: OnceLock<Option<Library>> = OnceLock::new();
    let _ = APPKIT.get_or_init(|| {
        // SAFETY: Loading Apple's system AppKit framework once for process metadata lookup.
        unsafe { Library::new("/System/Library/Frameworks/AppKit.framework/AppKit").ok() }
    });
}

fn read_cfstring_property(object: AudioObjectID, selector: u32) -> Option<String> {
    let address = AudioObjectPropertyAddress {
        m_selector: selector,
        m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let mut cf_ref: CFStringRef = std::ptr::null();
    let mut size = size_of::<CFStringRef>() as u32;
    // SAFETY: Standard CoreAudio HAL CFStringRef query; caller releases returned reference.
    let status = unsafe {
        AudioObjectGetPropertyData(
            object,
            &address,
            0,
            std::ptr::null(),
            &mut size,
            (&mut cf_ref as *mut CFStringRef).cast::<c_void>(),
        )
    };
    if status != 0 || cf_ref.is_null() {
        return None;
    }
    let mut buf = [0u8; 512];
    // SAFETY: `cf_ref` is non-null and released immediately after UTF-8 conversion.
    let ok = unsafe {
        let converted = CFStringGetCString(
            cf_ref,
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len() as isize,
            kCFStringEncodingUTF8,
        );
        CFRelease(cf_ref.cast());
        converted != 0
    };
    if !ok {
        return None;
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..nul]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn running_app_localized_name(pid: i32) -> Option<String> {
    ensure_appkit_loaded();
    objc2::rc::autoreleasepool(|_| {
        let cls = AnyClass::get(c"NSRunningApplication")?;
        // SAFETY: `runningApplicationWithProcessIdentifier:` and `localizedName` are documented AppKit APIs.
        unsafe {
            let app: Option<Retained<AnyObject>> =
                msg_send![cls, runningApplicationWithProcessIdentifier: pid];
            let app = app?;
            let name: Option<Retained<NSString>> = msg_send![&*app, localizedName];
            let s = name?.to_string();
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
    })
}

/// Lists applications registered with macOS CoreAudio (highlighting those actively playing audio).
pub(super) fn list_audio_apps() -> Vec<AudioAppSession> {
    let address = AudioObjectPropertyAddress {
        m_selector: kAudioHardwarePropertyProcessObjectList,
        m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
        m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
    };
    let mut bytes: u32 = 0;
    // SAFETY: Querying byte size of the CoreAudio process object array.
    let st_sz = unsafe {
        AudioObjectGetPropertyDataSize(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            &address,
            0,
            std::ptr::null(),
            &mut bytes,
        )
    };
    if st_sz != 0 || bytes < size_of::<AudioObjectID>() as u32 {
        return Vec::new();
    }
    let count = (bytes as usize) / size_of::<AudioObjectID>();
    let mut objs = vec![0 as AudioObjectID; count];
    // SAFETY: `objs` has exact capacity for `bytes`.
    let st = unsafe {
        AudioObjectGetPropertyData(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            &address,
            0,
            std::ptr::null(),
            &mut bytes,
            objs.as_mut_ptr().cast::<c_void>(),
        )
    };
    if st != 0 {
        return Vec::new();
    }
    let actual = ((bytes as usize) / size_of::<AudioObjectID>()).min(objs.len());
    let my_pid = std::process::id() as i32;
    let mut grouped: BTreeMap<String, AudioAppSession> = BTreeMap::new();

    for &obj in &objs[..actual] {
        let Some(pid_u32) = read_property::<()>(obj, kAudioProcessPropertyPID, None) else {
            continue;
        };
        let pid = pid_u32 as i32;
        if pid <= 0 || pid == my_pid {
            continue;
        }
        let is_playing =
            read_property::<()>(obj, kAudioProcessPropertyIsRunningOutput, None).unwrap_or(0) != 0;
        let bundle_id = read_cfstring_property(obj, kAudioProcessPropertyBundleID);
        let localized = running_app_localized_name(pid);
        let fallback_proc = localized
            .as_deref()
            .or_else(|| bundle_id.as_deref().and_then(|b| b.rsplit('.').next()))
            .unwrap_or("");
        let Some((app_id, display_name, process_name)) =
            normalize_app_identity(bundle_id.as_deref(), localized.as_deref(), fallback_proc)
        else {
            continue;
        };
        let entry = grouped
            .entry(app_id.clone())
            .or_insert_with(|| AudioAppSession {
                app_id,
                display_name,
                process_name,
                pids: Vec::new(),
                volume: 1.0,
                muted: false,
                is_playing: false,
            });
        if !entry.pids.contains(&pid_u32) {
            entry.pids.push(pid_u32);
        }
        if is_playing {
            entry.is_playing = true;
        }
    }

    let mut out: Vec<AudioAppSession> = grouped.into_values().collect();
    out.sort_by(|a, b| {
        b.is_playing.cmp(&a.is_playing).then_with(|| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        })
    });
    out
}

/// Lists regular macOS GUI apps via `NSWorkspace.sharedWorkspace.runningApplications` with clean
/// display titles for the per-app/game preset picker.
pub(super) fn list_running_gui_apps() -> Vec<RunningProcessInfo> {
    ensure_appkit_loaded();
    objc2::rc::autoreleasepool(|_| {
        let Some(ws_cls) = AnyClass::get(c"NSWorkspace") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        // SAFETY: Standard read-only `NSWorkspace.sharedWorkspace.runningApplications` enumeration.
        unsafe {
            let ws: Option<Retained<AnyObject>> = msg_send![ws_cls, sharedWorkspace];
            let Some(ws) = ws else {
                return Vec::new();
            };
            let apps: Option<Retained<NSArray<AnyObject>>> = msg_send![&*ws, runningApplications];
            let Some(apps) = apps else {
                return Vec::new();
            };
            let my_pid = std::process::id() as i32;
            for i in 0..apps.len() {
                let app = apps.objectAtIndex(i);
                let policy: isize = msg_send![&*app, activationPolicy];
                // 0 = NSApplicationActivationPolicyRegular (real user-visible apps & games)
                if policy != 0 {
                    continue;
                }
                let pid: i32 = msg_send![&*app, processIdentifier];
                if pid <= 0 || pid == my_pid {
                    continue;
                }
                let loc: Option<Retained<NSString>> = msg_send![&*app, localizedName];
                let bid: Option<Retained<NSString>> = msg_send![&*app, bundleIdentifier];
                let exec_url: Option<Retained<AnyObject>> = msg_send![&*app, executableURL];
                let exec_name: Option<String> = exec_url.and_then(|u| {
                    let last: Option<Retained<NSString>> = msg_send![&*u, lastPathComponent];
                    last.map(|s| s.to_string())
                });
                let loc_s = loc.map(|s| s.to_string());
                let bid_s = bid.map(|s| s.to_string());
                let raw_proc = exec_name.as_deref().or(loc_s.as_deref()).unwrap_or("");
                let Some((_, display_name, clean_proc)) =
                    normalize_app_identity(bid_s.as_deref(), loc_s.as_deref(), raw_proc)
                else {
                    continue;
                };
                out.push(RunningProcessInfo {
                    pid: pid as u32,
                    process_name: if !raw_proc.is_empty() {
                        raw_proc.to_string()
                    } else {
                        clean_proc
                    },
                    display_title: Some(display_name),
                });
            }
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::super::{
        open_capture_input, AudioObjectHasProperty, DesktopMicManager, MacOsDesktopMicManager,
    };
    use super::*;
    use objc2_core_audio::{
        kAudioAggregateDeviceMainSubDeviceKey, kAudioAggregateDeviceSubDeviceListKey,
        kAudioSubDeviceUIDKey, kAudioTapPropertyUID,
    };

    #[test]
    #[ignore = "creates a private tap on the host Core Audio output without starting capture"]
    fn private_tap_input_can_be_opened_and_removed() {
        let host = cpal::default_host();
        let before = host.default_output_device().unwrap().id().unwrap();
        let config = CoreAudioProcessTapConfig::default();
        let (tap, input) =
            OutputTap::open(TapApi::load().unwrap(), &host, &before, &config).unwrap();
        assert_capture_input(&host, &before, &config.tap_name, tap, input);
        assert_eq!(host.default_output_device().unwrap().id().unwrap(), before);
    }

    #[test]
    #[ignore = "uses the host Core Audio devices without starting capture or changing the system route"]
    fn duplex_output_uses_a_separate_input() {
        let host = cpal::default_host();
        let output_id = host.default_output_device().unwrap().id().unwrap();
        let input_id = host.default_input_device().unwrap().id().unwrap();
        let uid = format!("dev.gamepods.test-duplex.{}", std::process::id());
        objc2::rc::autoreleasepool(|_| {
            let output = NSString::from_str(output_id.id());
            let mut devices = vec![dictionary([(kAudioSubDeviceUIDKey, &output)])];
            if input_id != output_id {
                devices.push(dictionary([(
                    kAudioSubDeviceUIDKey,
                    &NSString::from_str(input_id.id()),
                )]));
            }
            let subdevices = NSArray::from_retained_slice(&devices);
            let properties = dictionary([
                (
                    kAudioAggregateDeviceNameKey,
                    &NSString::from_str("GamePods duplex test"),
                ),
                (kAudioAggregateDeviceUIDKey, &NSString::from_str(&uid)),
                (kAudioAggregateDeviceIsPrivateKey, &NSNumber::new_bool(true)),
                (kAudioAggregateDeviceMainSubDeviceKey, &output),
                (kAudioAggregateDeviceSubDeviceListKey, &subdevices),
            ]);
            let _duplex = PrivateAggregate::create(&properties).unwrap();
            let id = cpal::DeviceId::new(output_id.host(), &uid);
            let device = host.device_by_id(&id).unwrap();
            assert!(device.supports_input() && device.supports_output());
            assert!(!is_virtual_device(&id));
            let config = CoreAudioProcessTapConfig {
                tap_name: "Desktop playback test".into(),
                ..CoreAudioProcessTapConfig::default()
            };
            let capture = open_capture_input(&host, Some(&id.to_string()), &config).unwrap();
            assert_eq!(capture.source.id().unwrap(), id);
            assert_capture_input(
                &host,
                &id,
                &config.tap_name,
                capture.tap.unwrap(),
                capture.input,
            );
        });
        assert_eq!(
            host.default_output_device().unwrap().id().unwrap(),
            output_id
        );
    }

    fn assert_capture_input(
        host: &cpal::Host,
        output: &cpal::DeviceId,
        name: &str,
        tap: OutputTap,
        input: cpal::Device,
    ) {
        assert_ne!(&input.id().unwrap(), output);
        assert_eq!(input.description().unwrap().name(), name);
        assert!(!input.supports_output());
        let input_config = input.default_input_config().unwrap();
        assert!(input_config.channels() > 0);
        let tap_id = tap._tap.id;
        let has_tap_uid = || {
            let address = AudioObjectPropertyAddress {
                m_selector: kAudioTapPropertyUID,
                m_scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
                m_element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
            };
            // SAFETY: This checks a documented HAL property using a valid address.
            unsafe { AudioObjectHasProperty(tap_id, &address) != 0 }
        };
        assert!(has_tap_uid());
        let id = input.id().unwrap();
        assert!(is_tap_input(&id));
        assert!(!MacOsDesktopMicManager::new()
            .list_microphones()
            .unwrap()
            .iter()
            .any(|mic| mic.id == id.to_string()));
        drop(tap);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while (host.device_by_id(&id).is_some() || has_tap_uid())
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(host.device_by_id(&id).is_none());
        assert!(!has_tap_uid());
    }
}
