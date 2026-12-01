use std::ffi::{c_char, c_void, CString};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const WINDIVERT_LAYER_NETWORK: i32 = 0;
pub const WINDIVERT_LAYER_FLOW: i32 = 2;

pub const WINDIVERT_EVENT_FLOW_ESTABLISHED: u32 = 1;
pub const WINDIVERT_EVENT_FLOW_DELETED: u32 = 2;

pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub raw: [u8; 80],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self { raw: [0u8; 80] }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn flags(&self) -> u32 {
        u32::from_ne_bytes(self.raw[8..12].try_into().unwrap())
    }

    #[inline]
    pub fn set_flags(&mut self, val: u32) {
        self.raw[8..12].copy_from_slice(&val.to_ne_bytes());
    }

    #[inline]
    pub fn event(&self) -> u32 {
        (self.flags() >> 8) & 0xFF
    }

    #[inline]
    pub fn outbound(&self) -> bool {
        (self.flags() & (1 << 17)) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, v: bool) {
        let f = if v { self.flags() | (1 << 17) } else { self.flags() & !(1 << 17) };
        self.set_flags(f);
    }

    #[inline]
    pub fn loopback(&self) -> bool {
        (self.flags() & (1 << 18)) != 0
    }

    #[inline]
    pub fn set_loopback(&mut self, v: bool) {
        let f = if v { self.flags() | (1 << 18) } else { self.flags() & !(1 << 18) };
        self.set_flags(f);
    }

    #[inline]
    pub fn set_impostor(&mut self, v: bool) {
        let f = if v { self.flags() | (1 << 19) } else { self.flags() & !(1 << 19) };
        self.set_flags(f);
    }

    #[inline]
    pub fn ipv6(&self) -> bool {
        (self.flags() & (1 << 20)) != 0
    }

    #[inline]
    pub fn if_idx(&self) -> u32 {
        u32::from_ne_bytes(self.raw[16..20].try_into().unwrap())
    }

    #[inline]
    pub fn set_if_idx(&mut self, v: u32) {
        self.raw[16..20].copy_from_slice(&v.to_ne_bytes());
    }

    #[inline]
    pub fn sub_if_idx(&self) -> u32 {
        u32::from_ne_bytes(self.raw[20..24].try_into().unwrap())
    }

    #[inline]
    pub fn set_sub_if_idx(&mut self, v: u32) {
        self.raw[20..24].copy_from_slice(&v.to_ne_bytes());
    }

    #[inline]
    pub fn process_id(&self) -> u32 {
        u32::from_ne_bytes(self.raw[32..36].try_into().unwrap())
    }

    #[inline]
    pub fn local_port(&self) -> u16 {
        u16::from_ne_bytes(self.raw[68..70].try_into().unwrap())
    }

    #[inline]
    pub fn protocol(&self) -> u8 {
        self.raw[72]
    }
}

type FnWinDivertOpen = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> HANDLE;
type FnWinDivertRecv = unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnWinDivertSend = unsafe extern "C" fn(HANDLE, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnWinDivertHelperCalcChecksums = unsafe extern "C" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;
type FnWinDivertClose = unsafe extern "C" fn(HANDLE) -> i32;

pub struct WinDivertApi {
    _module: HMODULE,
    fn_open: FnWinDivertOpen,
    fn_recv: FnWinDivertRecv,
    fn_send: FnWinDivertSend,
    fn_checksum: FnWinDivertHelperCalcChecksums,
    fn_close: FnWinDivertClose,
}

unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

impl WinDivertApi {
    pub fn load(dll_path: &Path) -> Result<Self, String> {
        let wide: Vec<u16> = dll_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!("加载 WinDivert.dll 失败 (错误码: {err})，请确认其位于程序同级目录"));
        }

        unsafe {
            let open = GetProcAddress(module, b"WinDivertOpen\0".as_ptr())
                .ok_or("导出函数 WinDivertOpen 缺失")?;
            let recv = GetProcAddress(module, b"WinDivertRecv\0".as_ptr())
                .ok_or("导出函数 WinDivertRecv 缺失")?;
            let send = GetProcAddress(module, b"WinDivertSend\0".as_ptr())
                .ok_or("导出函数 WinDivertSend 缺失")?;
            let checksum = GetProcAddress(module, b"WinDivertHelperCalcChecksums\0".as_ptr())
                .ok_or("导出函数 WinDivertHelperCalcChecksums 缺失")?;
            let close = GetProcAddress(module, b"WinDivertClose\0".as_ptr())
                .ok_or("导出函数 WinDivertClose 缺失")?;

            Ok(Self {
                _module: module,
                fn_open: std::mem::transmute(open),
                fn_recv: std::mem::transmute(recv),
                fn_send: std::mem::transmute(send),
                fn_checksum: std::mem::transmute(checksum),
                fn_close: std::mem::transmute(close),
            })
        }
    }

    pub fn open(&self, filter: &str, layer: i32, priority: i16, flags: u64) -> Result<HANDLE, u32> {
        let c_filter = CString::new(filter).map_err(|_| 87u32)?;
        let handle = unsafe { (self.fn_open)(c_filter.as_ptr(), layer, priority, flags) };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            Err(unsafe { GetLastError() })
        } else {
            Ok(handle)
        }
    }

    #[inline]
    pub fn recv(&self, handle: HANDLE, buf: Option<&mut [u8]>, addr: &mut WinDivertAddress) -> Option<u32> {
        let (ptr, len) = match buf {
            Some(b) => (b.as_mut_ptr() as *mut c_void, b.len() as u32),
            None => (ptr::null_mut(), 0),
        };
        let mut recv_len = 0u32;
        let ok = unsafe { (self.fn_recv)(handle, ptr, len, &mut recv_len, addr) };
        if ok != 0 { Some(recv_len) } else { None }
    }

    #[inline]
    pub fn send(&self, handle: HANDLE, buf: &[u8], addr: &WinDivertAddress) -> bool {
        let mut send_len = 0u32;
        let ok = unsafe {
            (self.fn_send)(
                handle,
                buf.as_ptr() as *const c_void,
                buf.len() as u32,
                &mut send_len,
                addr,
            )
        };
        ok != 0
    }

    #[inline]
    pub fn calc_checksums(&self, buf: &mut [u8], addr: &mut WinDivertAddress) {
        unsafe {
            (self.fn_checksum)(buf.as_mut_ptr() as *mut c_void, buf.len() as u32, addr, 0);
        }
    }

    pub fn close(&self, handle: HANDLE) {
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            unsafe {
                (self.fn_close)(handle);
            }
        }
    }
}