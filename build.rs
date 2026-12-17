// 把原版 Astrolabe 的 36 个导出转发到改名后的 Astrolabe_o.dll，
// 让游戏/反作弊的心跳、崩溃上报照常走原版实现（整个替换会被 CN 版 MHYPBase 判损坏）
fn main() {
    let def = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("astrolabe_forward.def");
    println!("cargo:rerun-if-changed={}", def.display());
    println!("cargo:rustc-cdylib-link-arg={}", def.display());
}
