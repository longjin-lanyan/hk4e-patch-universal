use std::ffi::CString;

use crate::marshal;

use super::{MhyContext, MhyModule, ModuleType};
use anyhow::Result;
use ilhook::x64::Registers;
use crate::util;

const MHYRSA_PERFORM_CRYPTO_ACTION: &str = "E8 ? ? ? ? 48 83 C4 20 66 41 C7 06 30 82";
const KEY_SIGN_CHECK: &str = "E8 ? ? ? ? 48 83 C4 30 84 C0 74 ? 41 8B 04 24";
const KEY_SIGN_CHECK_OFFSET: usize = 0x5;
const SDK_UTIL_RSA_ENCRYPT: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 83 EC ?? 49 89 D6 48 89 CE 48 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 49 89 C5";
// 7.3 国际服 SDKUtil.RSAEncrypt (0x149ed1c0)：寄存器变为 r15/rdi 且改走新 RSA 类，xmlKey 仍在 rcx
const SDK_UTIL_RSA_ENCRYPT_73: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 83 EC ?? 49 89 D7 48 89 CE 48 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 89 C7 48 89 C1 E8 ?? ?? ?? ?? 48 85 FF";

const KEY_SIZE: usize = 268;
static SERVER_PUBLIC_KEY: &[u8] = include_bytes!("../../server_public_key.bin");
static SDK_PUBLIC_KEY: &str = include_str!("../../sdk_public_key.xml");

#[repr(C)]
struct Il2CppStringBuf {
    klass: usize,
    monitor: usize,
    length: i32,
    chars: [u16; 256],
}

static SDK_KEY_INIT: std::sync::Once = std::sync::Once::new();
static mut SDK_KEY_IL2CPP: Il2CppStringBuf = Il2CppStringBuf {
    klass: 0,
    monitor: 0,
    length: 0,
    chars: [0; 256],
};

pub struct Security;

// 游戏服握手用的 RSA 公钥已替换；之后可以撤掉挂钩躲开反作弊巡检
pub static KEY_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl MhyModule for MhyContext<Security> {
    unsafe fn init(&mut self) -> Result<()> {

        let mhyrsa_perform_crypto_action = util::pattern_scan_code(self.assembly_name, MHYRSA_PERFORM_CRYPTO_ACTION);
        if let Some(addr) = mhyrsa_perform_crypto_action {
            println!("mhyrsa_perform_crypto_action: {:x}", addr as usize);
            self.interceptor.attach(
                addr as usize,
                on_mhy_rsa,
            )?;
        }
        else
        {
            println!("Failed to find mhyrsa_perform_crypto_action");
        }

        let key_sign_check = util::pattern_scan_code(self.assembly_name, KEY_SIGN_CHECK);
        if let Some(addr) = key_sign_check {
            let addr_offset = addr as usize + KEY_SIGN_CHECK_OFFSET;
            println!("key_sign_check: {:x}", addr_offset as usize);
            self.interceptor.attach(
                addr_offset as usize,
                after_key_sign_check,
            )?;
        }
        else
        {
            println!("Failed to find key_sign_check");
        }


        let sdk_util_rsa_encrypt = util::pattern_scan_il2cpp(self.assembly_name, SDK_UTIL_RSA_ENCRYPT)
            .or_else(|| util::pattern_scan_il2cpp(self.assembly_name, SDK_UTIL_RSA_ENCRYPT_73));
        if let Some(addr) = sdk_util_rsa_encrypt {
            println!("sdk_util_rsa_encrypt: {:x}", addr as usize);
            self.interceptor.attach(
                addr as usize,
                on_sdk_util_rsa_encrypt,
            )?;
        }
        else
        {
            println!("Failed to find sdk_util_rsa_encrypt");
        }

        Ok(())
    }

    unsafe fn de_init(&mut self) -> Result<()> {
        Ok(())
    }

    fn get_module_type(&self) -> super::ModuleType {
        ModuleType::Security
    }
}

unsafe extern "win64" fn after_key_sign_check(reg: *mut Registers, _: usize) {
    println!("key sign check!");
    (*reg).rax = 1
}

unsafe extern "win64" fn on_mhy_rsa(reg: *mut Registers, _: usize) {
    println!("key: {:X}", *((*reg).r12 as *const u64));
    println!("len: {:X}", (*reg).r8 -3);

    if ((*reg).r8 as usize) - 3 == KEY_SIZE {
        println!("[*] key replaced");
        KEY_DONE.store(true, std::sync::atomic::Ordering::SeqCst);

        std::ptr::copy_nonoverlapping(
            SERVER_PUBLIC_KEY.as_ptr(),
            (*reg).r13 as *mut u8,
            SERVER_PUBLIC_KEY.len(),
        );
    }
}

unsafe extern "win64" fn on_sdk_util_rsa_encrypt(reg: *mut Registers, _: usize) {
    if marshal::is_found() {
        println!("[*] SDK RSA: key replaced (marshal)");
        (*reg).rcx =
            marshal::ptr_to_string_ansi(CString::new(SDK_PUBLIC_KEY.trim()).unwrap().as_c_str()) as u64;
        return;
    }

    let orig_rcx = (*reg).rcx as usize;
    if orig_rcx == 0 {
        return;
    }
    let klass = *(orig_rcx as *const usize);
    SDK_KEY_INIT.call_once(|| {
        let key_str = SDK_PUBLIC_KEY.trim();
        let buf = &mut *std::ptr::addr_of_mut!(SDK_KEY_IL2CPP);
        buf.klass = klass;
        buf.monitor = 0;
        let mut n = 0usize;
        for u in key_str.encode_utf16() {
            if n + 1 >= buf.chars.len() {
                break;
            }
            buf.chars[n] = u;
            n += 1;
        }
        buf.chars[n] = 0;
        buf.length = n as i32;
    });
    println!("[*] SDK RSA: key replaced (il2cpp string)");
    (*reg).rcx = std::ptr::addr_of!(SDK_KEY_IL2CPP) as u64;
}
