// 7.3+ 国际服登录改由 HYPass.dll (ma-passport) 使用 OpenSSL EVP_PKEY_encrypt 进行 RSA 加密，
// 不再经过 il2cpp 的 SdkUtil.RSAEncrypt。等 HYPass.dll 加载后挂钩其 RSA 加密入口，
// 将传入的官方 PEM 公钥替换为私服公钥（对应服务端 keys/private_key.der）。
use ilhook::x64::{CallbackOption, HookFlags, HookType, Hooker, Registers};
use winapi::um::libloaderapi::GetModuleHandleW;

use crate::util;

const MODULE: &str = "HYPass.dll";

// 匹配 HYPass.dll 中 RsaEncrypt 内部读取 std::string 公钥并调用 BIO_new_mem_buf 的唯一特征码
// 对应函数入口在匹配地址前 0x39 字节处（48 89 5C 24 08 48 89 6C 24 18 56 57 ...）
const HYPASS_BIO_PATTERN: &str =
    "8B 52 10 48 83 78 18 0F 76 03 48 8B 00 48 8B C8 E8 ? ? ? ? 48 8B F0";
const FN_PROLOGUE_BACK_OFFSET: usize = 0x39;
const EXPECTED_PROLOGUE: [u8; 5] = [0x48, 0x89, 0x5C, 0x24, 0x08];

const SERVER_PEM: &[u8] = concat!(
    "-----BEGIN PUBLIC KEY-----\n",
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCER6CcohKANqzlVO5EFSWLEH5u\n",
    "+Y+9cpreRU7bZQRmM8YxQUuYiXcOEf52xmjuomf8Z8kJSQ/UUDQwnkGPw9fwhq0s\n",
    "kogn10wI12cCWRdOUyDzpBACEdk3ze8/izCPkgtysY0qXdgBnj1+/OjueF65O3T/\n",
    "jR/QeQd01rV1QcQIGwIDAQAB\n",
    "-----END PUBLIC KEY-----\n",
)
.as_bytes();

// MSVC x64 Release std::string 布局（cap > 15 时 [0x00] 为外部指针，[0x10] 为长度，[0x18] 为容量）
#[repr(C)]
struct MsvcString {
    ptr: *const u8,
    _pad: usize,
    len: usize,
    cap: usize,
}

unsafe impl Sync for MsvcString {}

static SERVER_PEM_STR: MsvcString = MsvcString {
    ptr: SERVER_PEM.as_ptr(),
    _pad: 0,
    len: SERVER_PEM.len(),
    cap: SERVER_PEM.len(),
};

unsafe extern "win64" fn on_hypass_rsa_encrypt(reg: *mut Registers, _: usize) {
    println!("[hypass] RSA key replaced");
    (*reg).rdx = &SERVER_PEM_STR as *const MsvcString as u64;
}

pub fn spawn() {
    std::thread::spawn(|| unsafe { run() });
}

unsafe fn run() {
    let name = util::wide_str(MODULE);
    // 等待 HYPass.dll 加载（最长约 10 分钟，避免标题页停留过久漏挂）
    let mut base = std::ptr::null_mut();
    for _ in 0..12000 {
        base = GetModuleHandleW(name.as_ptr()) as *mut u8;
        if !base.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if base.is_null() {
        println!("[hypass] {MODULE} not loaded, skip");
        return;
    }

    let Some(hit) = util::pattern_scan_code(MODULE, HYPASS_BIO_PATTERN) else {
        println!("[hypass] Failed to find RSA encrypt pattern in {MODULE}");
        return;
    };

    let fn_addr = (hit as usize).wrapping_sub(FN_PROLOGUE_BACK_OFFSET);
    let prologue = std::slice::from_raw_parts(fn_addr as *const u8, EXPECTED_PROLOGUE.len());
    if prologue != EXPECTED_PROLOGUE {
        println!(
            "[hypass] Unexpected prologue at {:x}: {:02x?}",
            fn_addr, prologue
        );
        return;
    }

    let hooker = Hooker::new(
        fn_addr,
        HookType::JmpBack(on_hypass_rsa_encrypt),
        CallbackOption::None,
        0,
        HookFlags::empty(),
    );

    match hooker.hook() {
        Ok(hp) => {
            std::mem::forget(hp);
            println!("[hypass] rsa_encrypt hooked at {:x}", fn_addr);
        }
        Err(e) => {
            println!("[hypass] Failed to hook {:x}: {:?}", fn_addr, e);
        }
    }
}
