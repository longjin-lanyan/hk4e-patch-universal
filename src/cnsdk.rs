// CN 版账号 SDK（AccountPlatNative.dll）把登录用的 RSA 公钥写死在 .rdata 里，
// 不经过 il2cpp 的 SdkUtil.RSAEncrypt，Security 模块挂不到。改文件会被完整性校验
// 报「客户端已损坏 (2,0,4)」，所以等它加载后在内存里把官方公钥换成私服公钥。
use winapi::ctypes::c_void;
use winapi::um::libloaderapi::GetModuleHandleW;
use winapi::um::memoryapi::{VirtualProtect, VirtualQuery};
use winapi::um::winnt::{
    IMAGE_DOS_HEADER, IMAGE_NT_HEADERS, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD,
    PAGE_NOACCESS, PAGE_READWRITE,
};

use crate::util::wide_str;

const MODULE: &str = "AccountPlatNative.dll";
const OFFICIAL_KEY: &[u8] = b"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDDvekdPMHN3AYhm/vktJT+YJr7cI5DcsNKqdsx5DZX0gDuWFuIjzdwButrIYPNmRJ1G8ybDIF7oDW2eEpm5sMbL9zs9ExXCdvqrn51qELbqj0XxtMTIpaCHFSI50PfPpTFV9Xt/hmyVwokoOXFlAEgCn+QCgGs52bFoYMtyi+xEQIDAQAB";
const SERVER_KEY: &[u8] = b"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCER6CcohKANqzlVO5EFSWLEH5u+Y+9cpreRU7bZQRmM8YxQUuYiXcOEf52xmjuomf8Z8kJSQ/UUDQwnkGPw9fwhq0skogn10wI12cCWRdOUyDzpBACEdk3ze8/izCPkgtysY0qXdgBnj1+/OjueF65O3T/jR/QeQd01rV1QcQIGwIDAQAB";

static PATCHED: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

// 登录完成后把官方公钥写回去，避免反作弊巡检发现 .rdata 被改
pub unsafe fn restore() {
    let mut list = PATCHED.lock().unwrap();
    for &at in list.iter() {
        let mut old = 0;
        VirtualProtect(at as *mut c_void, OFFICIAL_KEY.len(), PAGE_READWRITE, &mut old);
        std::ptr::copy_nonoverlapping(OFFICIAL_KEY.as_ptr(), at as *mut u8, OFFICIAL_KEY.len());
        VirtualProtect(at as *mut c_void, OFFICIAL_KEY.len(), old, &mut old);
    }
    println!("[cleanup] {MODULE} key restored x{}", list.len());
    list.clear();
}

pub fn spawn() {
    std::thread::spawn(|| unsafe { run() });
}

unsafe fn run() {
    let name = wide_str(MODULE);
    // 等模块加载，最多约 2 分钟
    let mut base = std::ptr::null_mut();
    for _ in 0..2400 {
        base = GetModuleHandleW(name.as_ptr()) as *mut u8;
        if !base.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if base.is_null() {
        println!("[cnsdk] {MODULE} not loaded, skip");
        return;
    }
    let dos = &*(base as *const IMAGE_DOS_HEADER);
    let nt = &*(base.offset(dos.e_lfanew as isize) as *const IMAGE_NT_HEADERS);
    let end = base as usize + nt.OptionalHeader.SizeOfImage as usize;

    let mut replaced = 0;
    let mut addr = base as usize;
    while addr < end {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        if VirtualQuery(addr as *const c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 {
            break;
        }
        let region = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        if mbi.State == MEM_COMMIT && mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0 {
            let data = std::slice::from_raw_parts(region as *const u8, size);
            let mut i = 0;
            while let Some(p) = find(&data[i..], OFFICIAL_KEY) {
                let at = region + i + p;
                let mut old = 0;
                VirtualProtect(at as *mut c_void, SERVER_KEY.len(), PAGE_READWRITE, &mut old);
                std::ptr::copy_nonoverlapping(SERVER_KEY.as_ptr(), at as *mut u8, SERVER_KEY.len());
                VirtualProtect(at as *mut c_void, SERVER_KEY.len(), old, &mut old);
                PATCHED.lock().unwrap().push(at);
                replaced += 1;
                i += p + OFFICIAL_KEY.len();
            }
        }
        addr = region + size;
    }
    println!("[cnsdk] {MODULE} key replaced x{replaced}");
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
