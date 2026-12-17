use std::{sync::RwLock};

use lazy_static::lazy_static;
use modules::{CcpBlocker, Misc};
use windows::Win32::System::Console;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::{Foundation::HINSTANCE, System::LibraryLoader::GetModuleFileNameA};
use std::ffi::CStr;
use std::path::Path;

mod cnsdk;
mod hypass;
mod interceptor;
mod marshal;
mod modules;
mod util;

use crate::modules::{MhyContext, ModuleManager, Security, ModuleType};

unsafe fn thread_func() {
    let mut module_manager = MODULE_MANAGER.write().unwrap();

    // Block query_security_file ASAP
    module_manager.enable(MhyContext::<CcpBlocker>::new(""));

    util::disable_memprotect_guard();
    Console::AllocConsole().unwrap();

    println!("Genshin Impact encryption patch\nMade by xeondev\n(Modded for all version >= 6.5)");

    let mut buffer = [0u8; 260];
    GetModuleFileNameA(None, &mut buffer);
    let exe_path = CStr::from_ptr(buffer.as_ptr() as *const i8).to_str().unwrap();
    let exe_name = Path::new(exe_path).file_name().unwrap().to_str().unwrap();
    println!("Current executable name: {}", exe_name);

    if exe_name != "GenshinImpact.exe" && exe_name != "YuanShen.exe" {
        println!("Executable is not Genshin. Skipping initialization.");
        return;
    }

    println!("Initializing modules...");

    cnsdk::spawn();
    hypass::spawn();
    module_manager.enable(MhyContext::<Security>::new(&exe_name));
    marshal::find();

    println!("Successfully initialized!");
    // 撤挂钩实验无效（照样被 MHYPBase 判损坏），且会在登录慢时提前撤掉导致 4309，停用
    // std::thread::spawn(|| cleanup_after_login());
}

// CN 7.1 的 MHYPBase 会定时巡检，发现内联挂钩/ntdll/SDK 公钥被改就主动崩溃（报 2,0,4）。
// 这些改动只在登录握手时需要：游戏服 RSA 公钥替换完成后稍等，再全部还原。
// 代价：断线重连需要重新握手，届时挂钩已撤，只能重开游戏。
unsafe fn cleanup_after_login() {
    use std::sync::atomic::Ordering;
    while !modules::KEY_DONE.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    std::thread::sleep(std::time::Duration::from_secs(15));
    let mut module_manager = MODULE_MANAGER.write().unwrap();
    module_manager.disable(ModuleType::Security);
    module_manager.disable(ModuleType::CcpBlocker);
    println!("[cleanup] inline hooks removed");
    cnsdk::restore();
    util::restore_memprotect_guard();
}

// 导出全部转发到同目录的 Astrolabe_o.dll（原版）；Plugins 不在 DLL 搜索路径里，先按全路径载入
unsafe fn load_original_astrolabe(hinst: HINSTANCE) {
    let mut buf = [0u16; 1024];
    let n = winapi::um::libloaderapi::GetModuleFileNameW(hinst.0 as _, buf.as_mut_ptr(), buf.len() as u32) as usize;
    let path = String::from_utf16_lossy(&buf[..n]);
    let Some(dir) = Path::new(&path).parent() else { return };
    let orig = util::wide_str(dir.join("Astrolabe_o.dll").to_str().unwrap_or_default());
    winapi::um::libloaderapi::LoadLibraryW(orig.as_ptr());
}

lazy_static! {
    static ref MODULE_MANAGER: RwLock<ModuleManager> = RwLock::new(ModuleManager::default());
}

#[no_mangle]
#[allow(non_snake_case)]
unsafe extern "system" fn DllMain(hinst: HINSTANCE, call_reason: u32, _: *mut ()) -> bool {
    if call_reason == DLL_PROCESS_ATTACH {
        load_original_astrolabe(hinst);
        #[cfg(debug_assertions)]
        {
            thread_func();
        }
        #[cfg(not(debug_assertions))]
        {
            std::thread::spawn(|| thread_func());
        }
    }

    true
}
