//! Windows native implementation of the FENRIR computer-use adapter.
//!
//! This module is compiled only for `cfg(windows)`. It uses Win32 APIs for
//! pinned-window validation, target-window capture and SendInput. UI
//! Automation is exposed separately and never substitutes coordinates unless
//! target revalidation succeeds.

use super::{
    is_blocked_windows_key_combo, BackendResult, CaptureBackend, CaptureStatus, ComputerUseBackend,
    FrameIdentity, FreefallCommand, HeldSyntheticInput, WindowIdentity,
};
use std::collections::HashSet;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HWND, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    ClientToScreen, DeleteDC, DeleteObject, GetDC, GetDIBits, GetMonitorInfoW, MonitorFromWindow,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HDC,
    MONITORINFO, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTONULL,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_WHEEL, MOUSEINPUT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClientRect, GetForegroundWindow, GetSystemMetrics, GetWindowTextLengthW,
    GetWindowTextW, GetWindowThreadProcessId, IsWindow, IsWindowVisible, SetForegroundWindow,
    ShowWindow, SW_RESTORE,
};

#[link(name = "user32")]
unsafe extern "system" {
    fn PrintWindow(hwnd: HWND, hdc: HDC, flags: u32) -> BOOL;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> BOOL;
}

#[derive(Debug, Clone, Default)]
pub struct CapturedFrame {
    pub frame: FrameIdentity,
    pub pixel_hash: String,
    pub pixel_hash_available: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientGeometry {
    pub screen_x: i32,
    pub screen_y: i32,
    pub width: u32,
    pub height: u32,
    pub monitor_x: i32,
    pub monitor_y: i32,
    pub monitor_width: u32,
    pub monitor_height: u32,
}

/// A Windows.Graphics.Capture session for exactly one pinned HWND.
///
/// This is intentionally separate from PrintWindow. It never switches to a
/// monitor or full-desktop item if the target item closes or protected content
/// is unavailable.
pub struct WindowsGraphicsCaptureSession {
    pinned: WindowIdentity,
    item: windows::Graphics::Capture::GraphicsCaptureItem,
    pool: windows::Graphics::Capture::Direct3D11CaptureFramePool,
    session: windows::Graphics::Capture::GraphicsCaptureSession,
    device: windows::Graphics::DirectX::Direct3D11::IDirect3DDevice,
    active: std::sync::Arc<AtomicBool>,
    sequence: u64,
    session_id: String,
    item_closed_token: Option<windows::Foundation::EventRegistrationToken>,
    frame_arrived_token: Option<windows::Foundation::EventRegistrationToken>,
}

impl WindowsGraphicsCaptureSession {
    pub fn pick_and_start(pinned: WindowIdentity) -> Result<Self, String> {
        if !pinned.is_complete() {
            return Err("Window identity is incomplete".into());
        }
        revalidate_window(&pinned)?;
        let pinned_title = pinned
            .title
            .clone()
            .ok_or_else(|| "Pinned window title is unavailable; picker rejected".to_string())?;
        use windows::Graphics::Capture::GraphicsCapturePicker;
        let picker = GraphicsCapturePicker::new()
            .map_err(|error| format!("Could not create WGC picker: {error}"))?;
        let operation = picker
            .PickSingleItemAsync()
            .map_err(|error| format!("Could not open WGC picker: {error}"))?;
        let selected = operation
            .get()
            .map_err(|error| format!("WGC picker failed or was cancelled: {error}"))?;
        let selected_name = selected
            .DisplayName()
            .map_err(|error| format!("Could not verify selected WGC item: {error}"))?
            .to_string();
        if selected_name.trim().is_empty() || selected_name.trim() != pinned_title.trim() {
            return Err("WGC picker selection does not match the pinned window".into());
        }
        let selected_size = selected
            .Size()
            .map_err(|error| format!("Could not verify selected WGC item size: {error}"))?;
        let revalidated = revalidate_window(&pinned)?;
        let hwnd = revalidated
            .hwnd
            .ok_or_else(|| "Pinned HWND missing".to_string())? as HWND;
        let (client_w, client_h) = get_client_size(hwnd)?;
        if selected_size.Width <= 0
            || selected_size.Height <= 0
            || (selected_size.Width as u32).abs_diff(client_w) > 64
            || (selected_size.Height as u32).abs_diff(client_h) > 96
        {
            return Err("WGC picker selection dimensions do not match the pinned window".into());
        }
        Self::start(revalidated)
    }

    pub fn start(pinned: WindowIdentity) -> Result<Self, String> {
        if !pinned.is_complete() {
            return Err("Window identity is incomplete".into());
        }
        let revalidated = revalidate_window(&pinned)?;
        let hwnd_value = revalidated
            .hwnd
            .ok_or_else(|| "Pinned HWND missing".to_string())?;
        unsafe {
            use windows::core::{Interface, HSTRING};
            use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem};
            use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
            use windows::Graphics::DirectX::DirectXPixelFormat;
            use windows::Graphics::SizeInt32;
            use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
            use windows::Win32::Graphics::Direct3D11::{D3D11CreateDevice, D3D11_SDK_VERSION};
            use windows::Win32::Graphics::Dxgi::IDXGIDevice;
            use windows::Win32::System::WinRT::Direct3D11::CreateDirect3D11DeviceFromDXGIDevice;
            use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
            use windows::Win32::System::WinRT::RoGetActivationFactory;

            let interop: IGraphicsCaptureItemInterop = RoGetActivationFactory(&HSTRING::from(
                "Windows.Graphics.Capture.GraphicsCaptureItem",
            ))
            .map_err(|error| format!("WGC activation factory unavailable: {error}"))?;
            let item: GraphicsCaptureItem = interop
                .CreateForWindow(windows::Win32::Foundation::HWND(
                    hwnd_value as *mut core::ffi::c_void,
                ))
                .map_err(|error| format!("Could not create WGC item for HWND: {error}"))?;

            let mut d3d_device = None;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                None,
                Default::default(),
                None,
                D3D11_SDK_VERSION,
                Some(&mut d3d_device),
                None,
                None,
            )
            .map_err(|error| format!("Could not create Direct3D11 device: {error}"))?;
            let d3d_device =
                d3d_device.ok_or_else(|| "Direct3D11 device creation returned null".to_string())?;
            let dxgi_device: IDXGIDevice = d3d_device
                .cast()
                .map_err(|error| format!("Could not obtain DXGI device: {error}"))?;
            let inspectable = CreateDirect3D11DeviceFromDXGIDevice(&dxgi_device)
                .map_err(|error| format!("Could not create WinRT Direct3D device: {error}"))?;
            let direct3d_device: IDirect3DDevice = inspectable
                .cast()
                .map_err(|error| format!("Could not obtain WinRT Direct3D device: {error}"))?;

            let size = item
                .Size()
                .map_err(|error| format!("Could not read WGC item size: {error}"))?;
            let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
                &direct3d_device,
                DirectXPixelFormat::B8G8R8A8UIntNormalized,
                3,
                SizeInt32 {
                    Width: size.Width,
                    Height: size.Height,
                },
            )
            .map_err(|error| format!("Could not create WGC frame pool: {error}"))?;
            let session = pool
                .CreateCaptureSession(&item)
                .map_err(|error| format!("Could not create WGC capture session: {error}"))?;
            session
                .SetIsCursorCaptureEnabled(false)
                .map_err(|error| format!("Could not disable cursor capture: {error}"))?;
            session
                .SetIsBorderRequired(true)
                .map_err(|error| format!("Could not enable capture border: {error}"))?;
            let active = std::sync::Arc::new(AtomicBool::new(true));
            let item_active = active.clone();
            let item_closed_token = item
                .Closed(&windows::Foundation::TypedEventHandler::new(
                    move |_item: &Option<windows::Graphics::Capture::GraphicsCaptureItem>,
                          _args: &Option<windows::core::IInspectable>| {
                        item_active.store(false, Ordering::SeqCst);
                        Ok(())
                    },
                ))
                .map_err(|error| format!("Could not subscribe to WGC item close: {error}"))?;
            let frame_active = active.clone();
            let frame_arrived_token = pool
                .FrameArrived(&windows::Foundation::TypedEventHandler::new(
                    move |_pool: &Option<
                        windows::Graphics::Capture::Direct3D11CaptureFramePool,
                    >,
                          _args: &Option<windows::core::IInspectable>| {
                        if frame_active.load(Ordering::SeqCst) {
                            Ok(())
                        } else {
                            Ok(())
                        }
                    },
                ))
                .map_err(|error| format!("Could not subscribe to WGC frames: {error}"))?;
            session
                .StartCapture()
                .map_err(|error| format!("Could not start WGC capture: {error}"))?;

            let session_id = format!("wgc-{hwnd_value}-{}", now_ms());
            Ok(Self {
                pinned: revalidated,
                item,
                pool,
                session,
                device: direct3d_device,
                active,
                sequence: 0,
                session_id,
                item_closed_token: Some(item_closed_token),
                frame_arrived_token: Some(frame_arrived_token),
            })
        }
    }

    pub fn stop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
        if let Some(token) = self.item_closed_token.take() {
            let _ = self.item.RemoveClosed(token);
        }
        if let Some(token) = self.frame_arrived_token.take() {
            let _ = self.pool.RemoveFrameArrived(token);
        }
        let _ = self.session.Close();
        let _ = self.pool.Close();
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn capture(&mut self) -> Result<CapturedFrame, String> {
        if !self.is_active() {
            return Err("WGC capture session is stopped".into());
        }
        let revalidated = match revalidate_window(&self.pinned) {
            Ok(window) => window,
            Err(error) => {
                self.stop();
                return Err(error);
            }
        };
        self.pinned = revalidated.clone();

        let frame = match self.pool.TryGetNextFrame() {
            Ok(frame) => frame,
            Err(error) => {
                let size = self.item.Size().map_err(|size_error| {
                    format!("WGC frame unavailable: {error}; item size unavailable: {size_error}")
                })?;
                self.pool
                    .Recreate(
                        &self.device,
                        windows::Graphics::DirectX::DirectXPixelFormat::B8G8R8A8UIntNormalized,
                        3,
                        windows::Graphics::SizeInt32 {
                            Width: size.Width,
                            Height: size.Height,
                        },
                    )
                    .map_err(|recreate_error| {
                        self.active.store(false, Ordering::SeqCst);
                        format!(
                            "WGC frame unavailable and frame pool recreation failed: {recreate_error}"
                        )
                    })?;
                self.pool.TryGetNextFrame().map_err(|retry_error| {
                    self.active.store(false, Ordering::SeqCst);
                    format!("WGC frame unavailable after frame pool recreation: {retry_error}")
                })?
            }
        };
        let size = match frame.ContentSize() {
            Ok(size) => size,
            Err(error) => {
                frame.Close().ok();
                return Err(format!("Could not read WGC frame size: {error}"));
            }
        };
        if size.Width <= 0 || size.Height <= 0 {
            frame.Close().ok();
            return Err("WGC frame dimensions are invalid".into());
        }
        let width = size.Width as u32;
        let height = size.Height as u32;
        let hwnd = revalidated
            .hwnd
            .ok_or_else(|| "Pinned HWND missing".to_string())?;
        let hwnd = hwnd as HWND;
        let dpi = unsafe { GetDpiForWindow(hwnd) as u32 };
        if dpi == 0 {
            frame.Close().ok();
            return Err("Could not resolve WGC target DPI".into());
        }
        let (monitor_x, monitor_y) = match monitor_origin(hwnd) {
            Ok(origin) => origin,
            Err(error) => {
                frame.Close().ok();
                return Err(error);
            }
        };
        if let Err(error) = frame.Surface() {
            frame.Close().ok();
            return Err(format!("WGC surface unavailable: {error}"));
        }
        frame.Close().ok();

        self.sequence = self.sequence.saturating_add(1);
        let identity = FrameIdentity {
            sequence: self.sequence,
            timestamp_ms: now_ms(),
            width,
            height,
            window: Some(revalidated),
            dpi_x: dpi,
            dpi_y: dpi,
            monitor_x,
            monitor_y,
            private_mode: true,
            capture_backend: CaptureBackend::Wgc,
            capture_status: CaptureStatus::Capturing,
            capture_session_id: self.session_id.clone(),
        };
        Ok(CapturedFrame {
            frame: identity,
            pixel_hash: String::new(),
            pixel_hash_available: false,
        })
    }
}

impl Drop for WindowsGraphicsCaptureSession {
    fn drop(&mut self) {
        self.stop();
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn process_creation_time(pid: u32) -> Option<u64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut creation = std::mem::zeroed();
        let mut exit = std::mem::zeroed();
        let mut kernel = std::mem::zeroed();
        let mut user = std::mem::zeroed();
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        CloseHandle(handle);
        if ok == 0 {
            None
        } else {
            let creation = creation.dwLowDateTime as u64 | ((creation.dwHighDateTime as u64) << 32);
            Some(creation)
        }
    }
}

fn hwnd_text(hwnd: HWND) -> Option<String> {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return None;
        }
        let mut text = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, text.as_mut_ptr(), text.len() as i32);
        if copied <= 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&text[..copied as usize]))
        }
    }
}

fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        }
    }
}

fn process_session_id(pid: u32) -> Option<u32> {
    unsafe {
        let mut session_id = 0u32;
        if ProcessIdToSessionId(pid, &mut session_id) == 0 {
            None
        } else {
            Some(session_id)
        }
    }
}

fn monitor_origin(hwnd: HWND) -> Result<(i32, i32), String> {
    unsafe {
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONULL);
        if monitor.is_null() {
            return Err("Could not resolve target monitor".into());
        }
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            rcMonitor: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            rcWork: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            dwFlags: 0,
        };
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return Err("Could not read target monitor bounds".into());
        }
        Ok((info.rcMonitor.left, info.rcMonitor.top))
    }
}

/// Resolve and pin a target HWND to PID, process creation time, session and DPI.
/// A missing PID, creation time, process image path or app id fails closed.
pub fn window_identity(hwnd: HWND, app_id: &str) -> Result<WindowIdentity, String> {
    unsafe {
        if IsWindow(hwnd) == 0 {
            return Err("Target HWND is no longer valid".into());
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return Err("Could not resolve target PID".into());
        }
        let creation = process_creation_time(pid)
            .ok_or_else(|| "Could not resolve target process creation time".to_string())?;
        let image_path = process_image_path(pid)
            .ok_or_else(|| "Could not resolve target process image path".to_string())?;
        let session_id = process_session_id(pid)
            .ok_or_else(|| "Could not resolve target session id".to_string())?;
        let app_id = app_id.trim();
        if app_id.is_empty() {
            return Err("Target app id is required".into());
        }
        let exe_name = std::path::Path::new(&image_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&image_path);
        let exe_stem = std::path::Path::new(&image_path)
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or(exe_name);
        if !app_id.eq_ignore_ascii_case(&image_path)
            && !app_id.eq_ignore_ascii_case(exe_name)
            && !app_id.eq_ignore_ascii_case(exe_stem)
        {
            return Err("Target process image does not match pinned app_id".into());
        }
        Ok(WindowIdentity {
            hwnd: Some(hwnd as u64),
            pid: Some(pid),
            process_creation_time: Some(creation),
            app_id: Some(app_id.to_string()),
            session_id: Some(session_id.to_string()),
            title: hwnd_text(hwnd),
        })
    }
}

pub fn list_windows() -> Result<Vec<WindowIdentity>, String> {
    let mut windows: Vec<WindowIdentity> = Vec::new();
    let result = unsafe {
        EnumWindows(
            Some(collect_top_level_window),
            &mut windows as *mut Vec<WindowIdentity> as isize,
        )
    };
    if result == 0 {
        return Err("Could not enumerate desktop windows".into());
    }
    windows.sort_by(|left, right| left.title.cmp(&right.title));
    Ok(windows)
}

pub fn client_geometry(pinned: &WindowIdentity) -> Result<ClientGeometry, String> {
    let current = revalidate_window(pinned)?;
    let hwnd = current
        .hwnd
        .ok_or_else(|| "Pinned HWND is missing".to_string())? as HWND;
    unsafe {
        let mut client = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if GetClientRect(hwnd, &mut client) == 0 {
            return Err("Could not resolve target client rectangle".into());
        }
        let mut origin = POINT { x: 0, y: 0 };
        if ClientToScreen(hwnd, &mut origin) == 0 {
            return Err("Could not resolve target client screen origin".into());
        }
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if monitor.is_null() {
            return Err("Could not resolve target monitor".into());
        }
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            rcMonitor: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            rcWork: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            dwFlags: 0,
        };
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return Err("Could not read target monitor geometry".into());
        }
        Ok(ClientGeometry {
            screen_x: origin.x,
            screen_y: origin.y,
            width: (client.right - client.left).max(0) as u32,
            height: (client.bottom - client.top).max(0) as u32,
            monitor_x: info.rcMonitor.left,
            monitor_y: info.rcMonitor.top,
            monitor_width: (info.rcMonitor.right - info.rcMonitor.left).max(0) as u32,
            monitor_height: (info.rcMonitor.bottom - info.rcMonitor.top).max(0) as u32,
        })
    }
}

unsafe extern "system" fn collect_top_level_window(hwnd: HWND, lparam: isize) -> BOOL {
    if hwnd.is_null() || IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let Some(windows) = (lparam as *mut Vec<WindowIdentity>).as_mut() else {
        return 0;
    };
    let mut pid = 0_u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == 0 || pid == GetCurrentProcessId() || hwnd_text(hwnd).is_none() {
        return 1;
    }
    let Some(image_path) = process_image_path(pid) else {
        return 1;
    };
    let app_id = std::path::Path::new(&image_path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(&image_path)
        .to_string();
    if let Ok(identity) = window_identity(hwnd, &app_id) {
        if identity.is_complete() && windows.len() < 128 {
            windows.push(identity);
        }
    }
    1
}

/// Revalidate an already pinned window. PID, process creation time, HWND,
/// session_id and title must all remain consistent.
pub fn revalidate_window(pinned: &WindowIdentity) -> Result<WindowIdentity, String> {
    let hwnd = pinned
        .hwnd
        .and_then(|value| {
            if value > i64::MAX as u64 {
                None
            } else {
                Some(value as HWND)
            }
        })
        .ok_or_else(|| "Pinned HWND is missing".to_string())?;
    let current = window_identity(hwnd, pinned.app_id.as_deref().unwrap_or(""))?;
    if current.pid != pinned.pid {
        return Err("Pinned target PID changed".into());
    }
    if current.process_creation_time != pinned.process_creation_time {
        return Err("Pinned target process instance changed".into());
    }
    if current.hwnd != pinned.hwnd {
        return Err("Pinned HWND changed".into());
    }
    if pinned.session_id.is_some() && current.session_id != pinned.session_id {
        return Err("Pinned target session changed".into());
    }
    if pinned.title.is_some() && current.title != pinned.title {
        return Err("Pinned target title drifted".into());
    }
    Ok(current)
}

pub fn activate_window(pinned: &WindowIdentity) -> Result<WindowIdentity, String> {
    let current = revalidate_window(pinned)?;
    let hwnd = current
        .hwnd
        .ok_or_else(|| "Pinned HWND is missing".to_string())? as HWND;
    unsafe {
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    let activated = revalidate_window(&current)?;
    foreground_matches(&activated)?;
    Ok(activated)
}

fn get_client_size(hwnd: HWND) -> Result<(u32, u32), String> {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetClientRect(hwnd, &mut rect) } == 0 {
        return Err("Could not read target client rectangle".into());
    }
    let width = (rect.right - rect.left).max(0) as u32;
    let height = (rect.bottom - rect.top).max(0) as u32;
    if width == 0 || height == 0 {
        return Err("Target client rectangle is empty".into());
    }
    Ok((width, height))
}

/// Target-only capture through PrintWindow. It does not enumerate or capture
/// another application and does not fall back to the full desktop.
pub struct WindowsCaptureBackend {
    pinned: WindowIdentity,
    sequence: u64,
}

impl WindowsCaptureBackend {
    pub fn new(pinned: WindowIdentity) -> Result<Self, String> {
        if !pinned.is_complete() {
            return Err("Window identity is incomplete".into());
        }
        revalidate_window(&pinned)?;
        Ok(Self {
            pinned,
            sequence: 0,
        })
    }

    pub fn capture(&mut self) -> Result<CapturedFrame, String> {
        let revalidated = revalidate_window(&self.pinned)?;
        self.pinned = revalidated.clone();

        let hwnd = revalidated
            .hwnd
            .map(|value| value as HWND)
            .ok_or_else(|| "Pinned HWND missing".to_string())?;
        let (width, height) = get_client_size(hwnd)?;
        if unsafe { windows_sys::Win32::UI::WindowsAndMessaging::IsIconic(hwnd) } != 0 {
            return Err("Target window is minimized; capture refused".into());
        }

        unsafe {
            let screen_dc = GetDC(hwnd);
            let memory_dc = windows_sys::Win32::Graphics::Gdi::CreateCompatibleDC(screen_dc);
            let bitmap = windows_sys::Win32::Graphics::Gdi::CreateCompatibleBitmap(
                screen_dc,
                width as i32,
                height as i32,
            );
            if screen_dc.is_null() || memory_dc.is_null() || bitmap.is_null() {
                if !screen_dc.is_null() {
                    ReleaseDC(hwnd, screen_dc);
                }
                if !memory_dc.is_null() {
                    DeleteDC(memory_dc);
                }
                if !bitmap.is_null() {
                    DeleteObject(bitmap);
                }
                return Err("Could not allocate target frame buffer".into());
            }
            let old = SelectObject(memory_dc, bitmap);
            let printed = PrintWindow(hwnd, memory_dc, 0);

            let mut bitmap_info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width as i32,
                    biHeight: -(height as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [std::mem::zeroed(); 1],
            };
            let mut pixels = vec![
                0u8;
                (width as usize)
                    .saturating_mul(height as usize)
                    .saturating_mul(4)
            ];
            let copied = if printed != 0 {
                GetDIBits(
                    memory_dc,
                    bitmap,
                    0,
                    height,
                    pixels.as_mut_ptr().cast(),
                    &mut bitmap_info,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };

            SelectObject(memory_dc, old);
            DeleteObject(bitmap);
            DeleteDC(memory_dc);
            ReleaseDC(hwnd, screen_dc);

            if copied == 0 {
                return Err("Target capture failed; full desktop fallback is prohibited".into());
            }

            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(&pixels);
            let pixel_hash = digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let dpi = GetDpiForWindow(hwnd) as u32;
            if dpi == 0 {
                return Err("Could not resolve target DPI; frame refused".into());
            }
            let (monitor_x, monitor_y) = monitor_origin(hwnd)?;
            self.sequence = self.sequence.saturating_add(1);
            let frame = FrameIdentity {
                sequence: self.sequence,
                timestamp_ms: now_ms(),
                width,
                height,
                window: Some(revalidated),
                dpi_x: dpi,
                dpi_y: dpi,
                monitor_x,
                monitor_y,
                private_mode: true,
                capture_backend: CaptureBackend::PrintWindow,
                capture_status: CaptureStatus::Capturing,
                capture_session_id: format!("print-window-{}", self.sequence),
            };
            Ok(CapturedFrame {
                frame,
                pixel_hash,
                pixel_hash_available: true,
            })
        }
    }
}

/// A fail-closed UI Automation backend marker.
///
/// Native UIA element discovery is not inferred in this module. A real UIA
/// implementation must be supplied before UIA dispatch is enabled.
#[derive(Debug, Clone)]
pub struct WindowsUiaElement {
    pub hwnd: HWND,
    pub pid: u32,
    pub automation_id: Option<String>,
    pub control_type: Option<String>,
    pub name: Option<String>,
    pub bounding_rectangle: Option<(i32, i32, i32, i32)>,
    pub is_password: bool,
    pub secure_subtree: bool,
}

struct ComApartmentGuard {
    initialized_here: bool,
}

impl ComApartmentGuard {
    fn enter() -> Result<Self, String> {
        unsafe {
            use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
            let result = CoInitializeEx(None, COINIT_MULTITHREADED);
            if result.is_ok() {
                Ok(Self {
                    initialized_here: true,
                })
            } else if result.0 as u32 == 0x80010106 {
                Ok(Self {
                    initialized_here: false,
                })
            } else {
                Err(format!(
                    "Could not initialize COM UIA apartment (HRESULT {:#010x})",
                    result.0 as u32
                ))
            }
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.initialized_here {
            unsafe {
                windows::Win32::System::Com::CoUninitialize();
            }
        }
    }
}

pub struct WindowsUiaBackend {
    pinned: WindowIdentity,
    emergency: Option<std::sync::Arc<super::EmergencyStop>>,
}

impl WindowsUiaBackend {
    pub fn new(pinned: WindowIdentity) -> Result<Self, String> {
        revalidate_window(&pinned)?;
        Ok(Self {
            pinned,
            emergency: None,
        })
    }

    pub fn with_emergency_stop(mut self, emergency: std::sync::Arc<super::EmergencyStop>) -> Self {
        self.emergency = Some(emergency);
        self
    }

    fn ensure_not_stopped(&self) -> Result<(), String> {
        if self
            .emergency
            .as_deref()
            .is_some_and(super::EmergencyStop::is_stopped)
        {
            return Err("Emergency stop is active; UIA action blocked".into());
        }
        Ok(())
    }

    unsafe fn find_com_element(
        &self,
        instruction: &str,
    ) -> Result<windows::Win32::UI::Accessibility::IUIAutomationElement, String> {
        self.ensure_not_stopped()?;
        use windows::core::{BSTR, VARIANT};
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
        use windows::Win32::UI::Accessibility::{
            CUIAutomation, IUIAutomation, IUIAutomationElement, TreeScope_Subtree,
            UIA_NamePropertyId,
        };

        let pinned = revalidate_window(&self.pinned)?;
        let hwnd = pinned
            .hwnd
            .ok_or_else(|| "Pinned HWND missing".to_string())?;
        let _com = ComApartmentGuard::enter()?;
        let automation: IUIAutomation =
            CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                .map_err(|error| format!("Could not create UI Automation: {error}"))?;
        let root: IUIAutomationElement = automation
            .ElementFromHandle(windows::Win32::Foundation::HWND(
                hwnd as *mut core::ffi::c_void,
            ))
            .map_err(|error| format!("Could not bind UI Automation to target: {error}"))?;
        let name_variant = VARIANT::from(BSTR::from(instruction.trim()));
        let condition = automation
            .CreatePropertyCondition(UIA_NamePropertyId, &name_variant)
            .map_err(|error| format!("Could not create UIA name condition: {error}"))?;
        let found = root
            .FindFirst(TreeScope_Subtree, &condition)
            .map_err(|error| format!("Could not search target UIA tree: {error}"))?;
        let pid = found
            .CurrentProcessId()
            .map_err(|error| format!("Could not verify UIA element process: {error}"))?
            as u32;
        if pinned.pid != Some(pid) {
            return Err("UIA element belongs to a different process".into());
        }
        if found
            .CurrentIsPassword()
            .map_err(|error| format!("Could not verify secure UIA field: {error}"))?
            .as_bool()
        {
            return Err("Password UIA field is prohibited".into());
        }
        let walker = automation
            .ControlViewWalker()
            .map_err(|error| format!("Could not create UIA secure-subtree walker: {error}"))?;
        let desktop_root = automation
            .GetRootElement()
            .map_err(|error| format!("Could not resolve UIA desktop root: {error}"))?;
        let desktop_runtime_id = desktop_root
            .GetRuntimeId()
            .map_err(|error| format!("Could not read UIA desktop runtime id: {error}"))?;
        let mut parent = found.clone();
        for _ in 0..64 {
            if let Ok(rt_id) = parent.GetRuntimeId() {
                if rt_id == desktop_runtime_id {
                    break;
                }
            }
            let next = walker
                .GetParentElement(&parent)
                .map_err(|error| format!("Could not walk UIA ancestor tree: {error}"))?;
            let next_is_pwd = next
                .CurrentIsPassword()
                .map_err(|error| format!("Could not verify UIA ancestor security: {error}"))?
                .as_bool();
            if next_is_pwd {
                return Err("UIA element is inside a secure subtree".into());
            }
            parent = next;
        }
        Ok(found)
    }

    fn validate_element_instruction(&self, instruction: &str) -> Result<(), String> {
        if instruction.trim().is_empty() || instruction.len() > 1024 {
            return Err("UIA element instruction is empty or too large".into());
        }
        Ok(())
    }

    pub fn invoke(&self, instruction: &str) -> Result<(), String> {
        self.ensure_not_stopped()?;
        self.validate_element_instruction(instruction)?;
        unsafe {
            use windows::Win32::UI::Accessibility::{
                IUIAutomationInvokePattern, UIA_InvokePatternId,
            };
            let element = self.find_com_element(instruction)?;
            let pattern: IUIAutomationInvokePattern = element
                .GetCurrentPatternAs(UIA_InvokePatternId)
                .map_err(|error| format!("Invoke pattern unavailable: {error}"))?;
            self.ensure_not_stopped()?;
            revalidate_window(&self.pinned)?;
            foreground_matches(&self.pinned)?;
            let res = pattern
                .Invoke()
                .map_err(|error| format!("UIA invoke failed: {error}"));
            self.ensure_not_stopped()?;
            res
        }
    }

    pub fn select(&self, instruction: &str) -> Result<(), String> {
        self.ensure_not_stopped()?;
        self.validate_element_instruction(instruction)?;
        unsafe {
            use windows::Win32::UI::Accessibility::{
                IUIAutomationSelectionItemPattern, UIA_SelectionItemPatternId,
            };
            let element = self.find_com_element(instruction)?;
            let pattern: IUIAutomationSelectionItemPattern = element
                .GetCurrentPatternAs(UIA_SelectionItemPatternId)
                .map_err(|error| format!("Selection pattern unavailable: {error}"))?;
            self.ensure_not_stopped()?;
            revalidate_window(&self.pinned)?;
            foreground_matches(&self.pinned)?;
            let res = pattern
                .Select()
                .map_err(|error| format!("UIA selection failed: {error}"));
            self.ensure_not_stopped()?;
            res
        }
    }

    pub fn set_value(&self, instruction: &str, value: &str) -> Result<(), String> {
        self.ensure_not_stopped()?;
        self.validate_element_instruction(instruction)?;
        if !super::secure_text(value) {
            return Err("Sensitive UIA value is prohibited".into());
        }
        if value.is_empty() || value.chars().count() > 1000 {
            return Err("UIA value is empty or too large".into());
        }
        unsafe {
            use windows::core::BSTR;
            use windows::Win32::UI::Accessibility::{
                IUIAutomationValuePattern, UIA_ValuePatternId,
            };
            let element = self.find_com_element(instruction)?;
            let pattern: IUIAutomationValuePattern = element
                .GetCurrentPatternAs(UIA_ValuePatternId)
                .map_err(|error| format!("Value pattern unavailable: {error}"))?;
            let value = BSTR::from(value);
            self.ensure_not_stopped()?;
            revalidate_window(&self.pinned)?;
            foreground_matches(&self.pinned)?;
            let res = pattern
                .SetValue(&value)
                .map_err(|error| format!("UIA value rejected: {error}"));
            self.ensure_not_stopped()?;
            res
        }
    }

    pub fn scroll(&self, instruction: &str, increment: bool) -> Result<(), String> {
        self.ensure_not_stopped()?;
        self.validate_element_instruction(instruction)?;
        unsafe {
            use windows::Win32::UI::Accessibility::{
                IUIAutomationScrollPattern, ScrollAmount_LargeDecrement,
                ScrollAmount_LargeIncrement, ScrollAmount_NoAmount, UIA_ScrollPatternId,
            };
            let element = self.find_com_element(instruction)?;
            let pattern: IUIAutomationScrollPattern = element
                .GetCurrentPatternAs(UIA_ScrollPatternId)
                .map_err(|error| format!("Scroll pattern unavailable: {error}"))?;
            self.ensure_not_stopped()?;
            revalidate_window(&self.pinned)?;
            foreground_matches(&self.pinned)?;
            let res = pattern
                .Scroll(
                    ScrollAmount_NoAmount,
                    if increment {
                        ScrollAmount_LargeIncrement
                    } else {
                        ScrollAmount_LargeDecrement
                    },
                )
                .map_err(|error| format!("UIA scroll failed: {error}"));
            self.ensure_not_stopped()?;
            res
        }
    }

    pub fn find_element(&self, _instruction: &str) -> Result<WindowsUiaElement, String> {
        self.ensure_not_stopped()?;
        let pinned = revalidate_window(&self.pinned)?;
        let hwnd = pinned
            .hwnd
            .ok_or_else(|| "Pinned HWND missing".to_string())?;
        if _instruction.trim().is_empty() || _instruction.len() > 1024 {
            return Err("UIA element instruction is empty or too large".into());
        }
        unsafe {
            use windows::core::{BSTR, VARIANT};
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            use windows::Win32::UI::Accessibility::{
                CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationTreeWalker,
                TreeScope_Subtree, UIA_NamePropertyId,
            };

            let _com = ComApartmentGuard::enter()?;
            let automation: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                    .map_err(|error| format!("Could not create UI Automation: {error}"))?;
            let root: IUIAutomationElement = automation
                .ElementFromHandle(windows::Win32::Foundation::HWND(
                    hwnd as *mut core::ffi::c_void,
                ))
                .map_err(|error| format!("Could not bind UI Automation to target: {error}"))?;
            let name = BSTR::from(_instruction.trim());
            let name_variant = VARIANT::from(name);
            let condition = automation
                .CreatePropertyCondition(UIA_NamePropertyId, &name_variant)
                .map_err(|error| format!("Could not create UIA name condition: {error}"))?;
            let found = root
                .FindFirst(TreeScope_Subtree, &condition)
                .map_err(|error| format!("Could not search target UIA tree: {error}"))?;
            let pid = found
                .CurrentProcessId()
                .map_err(|error| format!("Could not verify UIA element process: {error}"))?
                as u32;
            if pinned.pid != Some(pid) {
                return Err("UIA element belongs to a different process".into());
            }
            let is_password = found
                .CurrentIsPassword()
                .map_err(|error| format!("Could not verify secure UIA field: {error}"))?
                .as_bool();
            if is_password {
                return Err("Password UIA field is prohibited".into());
            }

            let mut secure_subtree = false;
            let walker: IUIAutomationTreeWalker = automation
                .ControlViewWalker()
                .map_err(|error| format!("Could not create UIA tree walker: {error}"))?;
            let desktop_root = automation
                .GetRootElement()
                .map_err(|error| format!("Could not resolve UIA desktop root: {error}"))?;
            let desktop_runtime_id = desktop_root
                .GetRuntimeId()
                .map_err(|error| format!("Could not read UIA desktop runtime id: {error}"))?;
            let mut parent = found.clone();
            for _ in 0..64 {
                if let Ok(rt_id) = parent.GetRuntimeId() {
                    if rt_id == desktop_runtime_id {
                        break;
                    }
                }
                let next = walker
                    .GetParentElement(&parent)
                    .map_err(|error| format!("Could not walk UIA ancestor tree: {error}"))?;
                let next_is_pwd = next
                    .CurrentIsPassword()
                    .map_err(|error| format!("Could not verify UIA ancestor security: {error}"))?
                    .as_bool();
                if next_is_pwd {
                    secure_subtree = true;
                    break;
                }
                parent = next;
            }
            if secure_subtree {
                return Err("Element is inside a secure UIA subtree".into());
            }

            let automation_id = found
                .CurrentAutomationId()
                .ok()
                .map(|value| value.to_string());
            let control_type = found
                .CurrentControlType()
                .ok()
                .map(|value| format!("{value:?}"));
            let name = found.CurrentName().ok().map(|value| value.to_string());
            let rect = found.CurrentBoundingRectangle().ok();
            let bounding_rectangle =
                rect.map(|value| (value.left, value.top, value.right, value.bottom));
            Ok(WindowsUiaElement {
                hwnd: hwnd as HWND,
                pid,
                automation_id,
                control_type,
                name,
                bounding_rectangle,
                is_password: false,
                secure_subtree: false,
            })
        }
    }

    pub fn revalidate_element(
        &self,
        expected: &WindowsUiaElement,
        instruction: &str,
    ) -> Result<WindowsUiaElement, String> {
        let current = self.find_element(instruction)?;
        if current.hwnd != expected.hwnd || current.pid != expected.pid {
            return Err("UIA element window or process changed".into());
        }
        if expected.automation_id.is_some() && current.automation_id != expected.automation_id {
            return Err("UIA AutomationId changed".into());
        }
        if expected.control_type.is_some() && current.control_type != expected.control_type {
            return Err("UIA ControlType changed".into());
        }
        if expected.bounding_rectangle.is_some()
            && current.bounding_rectangle != expected.bounding_rectangle
        {
            return Err("UIA BoundingRectangle changed".into());
        }
        if current.is_password || current.secure_subtree {
            return Err("UIA element became password or secure-subtree protected".into());
        }
        Ok(current)
    }
}

const INPUT_KEYBOARD: u32 = 1;
const INPUT_MOUSE_KIND: u32 = 0;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const KEYEVENTF_UNICODE: u32 = 0x0004;

fn foreground_matches(pinned: &WindowIdentity) -> Result<(), String> {
    unsafe {
        let foreground = GetForegroundWindow();
        let pinned_hwnd = pinned
            .hwnd
            .ok_or_else(|| "Pinned HWND missing".to_string())?;
        if foreground == (pinned_hwnd as HWND) {
            return Ok(());
        }
        Err("Drive target is not the active foreground window".into())
    }
}

fn virtual_key(name: &str) -> Option<u16> {
    let normalized = name.trim().to_ascii_uppercase().replace([' ', '_'], "");
    match normalized.as_str() {
        "BACKSPACE" | "BACK" => Some(0x08),
        "TAB" => Some(0x09),
        "ENTER" | "RETURN" => Some(0x0D),
        "ESC" | "ESCAPE" => Some(0x1B),
        "SPACE" => Some(0x20),
        "LEFT" => Some(0x25),
        "UP" => Some(0x26),
        "RIGHT" => Some(0x27),
        "DOWN" => Some(0x28),
        "DELETE" => Some(0x2E),
        "CTRL" | "CONTROL" => Some(0x11),
        "ALT" => Some(0x12),
        "SHIFT" => Some(0x10),
        "WIN" | "WINDOWS" => Some(0x5B),
        "A" => Some(0x41),
        "C" => Some(0x43),
        "V" => Some(0x56),
        "X" => Some(0x58),
        "Z" => Some(0x5A),
        "F4" => Some(0x73),
        key if key.len() == 1 => {
            let value = key.as_bytes()[0];
            if value.is_ascii_digit() {
                Some(value as u16)
            } else if value.is_ascii_uppercase() {
                Some(value as u16)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Native SendInput backend. It fails closed on target mismatch and tracks
/// only synthetic keys/buttons for release-all.
pub struct WindowsInputBackend {
    pinned: WindowIdentity,
    held: HeldSyntheticInput,
    stopped: AtomicBool,
    emergency: Option<std::sync::Arc<super::EmergencyStop>>,
    synthetic_keys: HashSet<u16>,
}

impl WindowsInputBackend {
    pub fn new(pinned: WindowIdentity) -> Result<Self, String> {
        revalidate_window(&pinned)?;
        Ok(Self {
            pinned,
            held: HeldSyntheticInput::default(),
            stopped: AtomicBool::new(false),
            emergency: None,
            synthetic_keys: HashSet::new(),
        })
    }

    pub fn with_emergency_stop(mut self, emergency: std::sync::Arc<super::EmergencyStop>) -> Self {
        self.emergency = Some(emergency);
        self
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
            || self
                .emergency
                .as_deref()
                .is_some_and(super::EmergencyStop::is_stopped)
    }

    pub fn stop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(emergency) = &self.emergency {
            emergency.trigger(0);
        }
    }

    pub fn user_intervention(&self) -> bool {
        unsafe {
            for vk in [
                0x01, 0x02, 0x04, 0x05, 0x06, // mouse buttons
                0x10, 0x11, 0x12, 0x5B, 0x5C, // modifiers
            ] {
                if (GetAsyncKeyState(vk) as u16) & 0x8000 != 0 {
                    return true;
                }
            }
        }
        false
    }

    fn ensure_dispatch_target(&mut self) -> Result<(), String> {
        if self.is_stopped() {
            return Err("Emergency stop is active".into());
        }
        let revalidated = revalidate_window(&self.pinned)?;
        self.pinned = revalidated;
        foreground_matches(&self.pinned)
    }

    fn send_keyboard_key(&mut self, key: &str, up: bool) -> Result<(), String> {
        self.ensure_dispatch_target()?;
        let vk = virtual_key(key).ok_or_else(|| format!("Unsupported key: {key}"))?;
        let mut input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: windows_sys::Win32::UI::Input::KeyboardAndMouse::KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: if up { KEYEVENTF_KEYUP } else { 0 },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let sent = unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) };
        if sent != 1 {
            return Err("SendInput did not deliver the key".into());
        }
        if up {
            self.synthetic_keys.remove(&vk);
        } else {
            self.synthetic_keys.insert(vk);
        }
        Ok(())
    }

    fn send_mouse_click(&mut self, button: &str, down: bool) -> Result<(), String> {
        self.ensure_dispatch_target()?;
        let normalized = button.to_ascii_lowercase();
        let (down_flag, up_flag) = match normalized.as_str() {
            "left" => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            "right" => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            _ => return Err("Only left and right mouse buttons are allowed".into()),
        };
        let mut input = INPUT {
            r#type: INPUT_MOUSE_KIND,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: if down { down_flag } else { up_flag },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let sent = unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) };
        if sent != 1 {
            Err("SendInput did not deliver the mouse button".into())
        } else {
            if down {
                self.held.hold_mouse(normalized);
            } else {
                self.held.mouse_buttons.retain(|held| held != &normalized);
            }
            Ok(())
        }
    }

    fn send_mouse_move(&mut self, target_x: i32, target_y: i32) -> Result<(), String> {
        self.ensure_dispatch_target()?;
        let hwnd = self
            .pinned
            .hwnd
            .ok_or_else(|| "Pinned HWND missing".to_string())?;
        let hwnd = hwnd as HWND;
        let mut client_rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if unsafe { GetClientRect(hwnd, &mut client_rect) } == 0 {
            return Err("Could not resolve target client rectangle".into());
        }
        let width = (client_rect.right - client_rect.left).max(1) as i64;
        let height = (client_rect.bottom - client_rect.top).max(1) as i64;
        if target_x < 0 || target_y < 0 || target_x as i64 > width || target_y as i64 > height {
            return Err("Coordinate is outside the target client rectangle".into());
        }

        let mut pt = POINT {
            x: target_x,
            y: target_y,
        };
        if unsafe { ClientToScreen(hwnd, &mut pt) } == 0 {
            return Err("Could not convert client coordinates to screen coordinates".into());
        }
        let virtual_left = unsafe { GetSystemMetrics(-76) };
        let virtual_top = unsafe { GetSystemMetrics(-77) };
        let virtual_width = unsafe { GetSystemMetrics(-78) }.max(1);
        let virtual_height = unsafe { GetSystemMetrics(-79) }.max(1);
        let screen_x = pt.x;
        let screen_y = pt.y;
        let dx = ((screen_x - virtual_left) as i64 * 65535 / virtual_width as i64).clamp(0, 65535)
            as i32;
        let dy = ((screen_y - virtual_top) as i64 * 65535 / virtual_height as i64).clamp(0, 65535)
            as i32;
        let mut input = INPUT {
            r#type: INPUT_MOUSE_KIND,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | 0x4000,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        if unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) } != 1 {
            return Err("SendInput could not move the mouse".into());
        }
        Ok(())
    }

    fn send_mouse_scroll(
        &mut self,
        target_x: i32,
        target_y: i32,
        delta: i32,
    ) -> Result<(), String> {
        self.send_mouse_move(target_x, target_y)?;
        let delta = delta.clamp(-1200, 1200);
        let mut input = INPUT {
            r#type: INPUT_MOUSE_KIND,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: delta as u32,
                    dwFlags: MOUSEEVENTF_WHEEL,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        if unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) } != 1 {
            Err("SendInput could not scroll".into())
        } else {
            Ok(())
        }
    }
}

impl ComputerUseBackend for WindowsInputBackend {
    fn dispatch(&mut self, command: &FreefallCommand) -> Result<BackendResult, String> {
        if self.is_stopped() {
            return Err("Emergency stop is active".into());
        }
        if self.user_intervention() {
            self.release_all()?;
            return Err("User intervention detected; automation paused".into());
        }
        let revalidated = revalidate_window(&self.pinned)?;
        self.pinned = revalidated;
        foreground_matches(&self.pinned)?;

        match command {
            FreefallCommand::MoveMouse { x, y } => {
                self.send_mouse_move(*x, *y)?;
            }
            FreefallCommand::Click { x, y, button } => {
                self.send_mouse_move(*x, *y)?;
                if let Err(err) = self.send_mouse_click(button, true) {
                    let _ = self.release_all();
                    return Err(err);
                }
                if let Err(err) = self.send_mouse_click(button, false) {
                    let _ = self.release_all();
                    return Err(err);
                }
            }
            FreefallCommand::DoubleClick { x, y } => {
                self.send_mouse_move(*x, *y)?;
                for down in [true, false, true, false] {
                    if let Err(err) = self.send_mouse_click("left", down) {
                        let _ = self.release_all();
                        return Err(err);
                    }
                }
            }
            FreefallCommand::RightClick { x, y } => {
                self.send_mouse_move(*x, *y)?;
                if let Err(err) = self.send_mouse_click("right", true) {
                    let _ = self.release_all();
                    return Err(err);
                }
                if let Err(err) = self.send_mouse_click("right", false) {
                    let _ = self.release_all();
                    return Err(err);
                }
            }
            FreefallCommand::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
            } => {
                self.send_mouse_move(*from_x, *from_y)?;
                if let Err(err) = self.send_mouse_click("left", true) {
                    let _ = self.release_all();
                    return Err(err);
                }
                if let Err(err) = self.send_mouse_move(*to_x, *to_y) {
                    let _ = self.release_all();
                    return Err(err);
                }
                if let Err(err) = self.send_mouse_click("left", false) {
                    let _ = self.release_all();
                    return Err(err);
                }
            }
            FreefallCommand::Scroll { x, y, delta } => {
                self.send_mouse_scroll(*x, *y, *delta)?;
            }
            FreefallCommand::HoldMouse { button } => self.send_mouse_click(button, true)?,
            FreefallCommand::ReleaseMouse { button } => self.send_mouse_click(button, false)?,
            FreefallCommand::HoldKey { key } => {
                let mut combined = self.held.keys.clone();
                combined.push(key.clone());
                if is_blocked_windows_key_combo(&combined.join("+")) {
                    return Err("Blocked destructive Windows key combination".into());
                }
                self.send_keyboard_key(key, false)?;
            }
            FreefallCommand::ReleaseKey { key } => self.send_keyboard_key(key, true)?,
            FreefallCommand::PressKey { keys } => {
                if is_blocked_windows_key_combo(keys) {
                    return Err("Blocked destructive Windows key combination".into());
                }
                let parts: Vec<&str> = keys
                    .split(['+', ' '])
                    .filter(|part| !part.is_empty())
                    .collect();
                for key in &parts {
                    self.ensure_dispatch_target()?;
                    let vk = match virtual_key(key) {
                        Some(vk) => vk,
                        None => {
                            let _ = self.release_all();
                            return Err(format!("Unsupported key: {key}"));
                        }
                    };
                    let mut input = INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: windows_sys::Win32::UI::Input::KeyboardAndMouse::KEYBDINPUT {
                                wVk: vk,
                                wScan: 0,
                                dwFlags: 0,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    if unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) } != 1 {
                        let _ = self.release_all();
                        return Err("SendInput key-down failed".into());
                    }
                    self.synthetic_keys.insert(vk);
                    self.held.hold_key(*key);
                }
                for key in parts.iter().rev() {
                    if let Err(err) = self.send_keyboard_key(key, true) {
                        let _ = self.release_all();
                        return Err(err);
                    }
                    self.held.keys.retain(|held| held != key);
                }
            }
            FreefallCommand::TypeText { text } => {
                if text.chars().count() > 1000 {
                    return Err("Text exceeds the 1000-character drive limit".into());
                }
                for character in text.encode_utf16() {
                    self.ensure_dispatch_target()?;
                    if self.user_intervention() {
                        let _ = self.release_all();
                        return Err("User intervention interrupted text entry".into());
                    }
                    let mut input = INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: windows_sys::Win32::UI::Input::KeyboardAndMouse::KEYBDINPUT {
                                wVk: 0,
                                wScan: character,
                                dwFlags: KEYEVENTF_UNICODE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    if unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) } != 1 {
                        let _ = self.release_all();
                        return Err("SendInput text entry failed".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
            }
            _ => return Err("This command is not allowed by the Windows input backend".into()),
        }
        // Post-action target revalidation: detect window swap/termination after dispatch.
        if let Err(error) = revalidate_window(&self.pinned) {
            let _ = self.release_all();
            return Err(format!(
                "Post-action WindowIdentity verification failed: {error}"
            ));
        }
        Ok(BackendResult::Executed {
            command: command.target_description(),
        })
    }

    fn release_all(&mut self) -> Result<(), String> {
        // Flip stop flag BEFORE issuing releases so no new action can race in.
        self.stopped.store(true, Ordering::SeqCst);
        let mut first_error = None;
        let keys: Vec<u16> = self.synthetic_keys.iter().copied().collect();
        for vk in keys {
            let mut input = INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: windows_sys::Win32::UI::Input::KeyboardAndMouse::KEYBDINPUT {
                        wVk: vk,
                        wScan: 0,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            if unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) } != 1
                && first_error.is_none()
            {
                first_error = Some("Could not release a synthetic key".to_string());
            }
        }
        self.synthetic_keys.clear();
        // Release synthetic mouse buttons unconditionally via raw SendInput:
        // do NOT call ensure_dispatch_target() here, because the target window
        // may already have closed or lost focus during emergency stop.
        for button in self.held.mouse_buttons.drain(..) {
            let up_flag = match button.as_str() {
                "left" => MOUSEEVENTF_LEFTUP,
                "right" => MOUSEEVENTF_RIGHTUP,
                _ => continue,
            };
            let mut input = INPUT {
                r#type: INPUT_MOUSE_KIND,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: 0,
                        dwFlags: up_flag,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            if unsafe { SendInput(1, &mut input, size_of::<INPUT>() as i32) } != 1
                && first_error.is_none()
            {
                first_error = Some("Could not release a synthetic mouse button".to_string());
            }
        }
        self.held.release_all();
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
