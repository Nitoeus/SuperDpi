//! WinDivert 2.2 için ince FFI sarmalayıcı.

use std::ffi::{c_void, CString};
use std::io;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Addr {
    pub timestamp: i64,
    pub flags: u32,
    reserved2: u32,
    pub data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<Addr>() == 80);

const OUTBOUND: u32 = 1 << 17;
const IMPOSTOR: u32 = 1 << 19;
const CHECKSUMS_VALID: u32 = (1 << 21) | (1 << 22) | (1 << 23);

impl Addr {
    pub fn set_outbound(&mut self, out: bool) {
        if out {
            self.flags |= OUTBOUND;
        } else {
            self.flags &= !OUTBOUND;
        }
    }
    /// Başka bir WinDivert tutamacının (veya bizim) enjekte ettiği paket.
    pub fn impostor(&self) -> bool {
        self.flags & IMPOSTOR != 0
    }
    /// Sürücüye checksum'lara dokunmamasını söyler (kendimiz hesapladık veya kasıtlı bozduk).
    pub fn mark_checksums_valid(&mut self) {
        self.flags |= CHECKSUMS_VALID;
    }
}

#[link(name = "WinDivert", kind = "raw-dylib")]
extern "C" {
    fn WinDivertOpen(filter: *const i8, layer: i32, priority: i16, flags: u64) -> *mut c_void;
    fn WinDivertRecv(h: *mut c_void, pkt: *mut c_void, len: u32, recv_len: *mut u32, addr: *mut Addr) -> i32;
    fn WinDivertSend(h: *mut c_void, pkt: *const c_void, len: u32, send_len: *mut u32, addr: *const Addr) -> i32;
    fn WinDivertShutdown(h: *mut c_void, how: i32) -> i32;
    fn WinDivertClose(h: *mut c_void) -> i32;
}

pub struct Handle(*mut c_void);

// WinDivert tutamaçları iş parçacıkları arasında güvenle paylaşılabilir.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn open(filter: &str, priority: i16) -> io::Result<Handle> {
        let f = CString::new(filter).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let h = unsafe { WinDivertOpen(f.as_ptr(), 0, priority, 0) };
        if h.is_null() || h as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle(h))
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Addr)> {
        let mut n = 0u32;
        let mut addr = Addr { timestamp: 0, flags: 0, reserved2: 0, data: [0; 64] };
        let ok = unsafe { WinDivertRecv(self.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n, &mut addr) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((n as usize, addr))
    }

    pub fn send(&self, pkt: &[u8], addr: &Addr) -> io::Result<()> {
        let mut n = 0u32;
        let ok = unsafe { WinDivertSend(self.0, pkt.as_ptr().cast(), pkt.len() as u32, &mut n, addr) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Handle {
    /// Yeni paket kuyruğa alınmaz; kuyruktakiler okunduktan sonra `recv` hata döner.
    pub fn shutdown(&self) {
        unsafe {
            WinDivertShutdown(self.0, 1);
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            WinDivertClose(self.0);
        }
    }
}
