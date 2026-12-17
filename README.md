# hk4e-patch-universal

### Genshin Impact encryption patch that should work on 6.5 and forward for a while
### I have already removed the proxy forwarding, so I need to use another tool for proxying myself, and the connection to the server will not be abnormal due to the built-in proxy forwarding.

### Patching the game
- Install [**Rust**](https://rust-lang.org/learn/get-started/) and **Cargo** (comes with rustup)
- Go to the `patch/` folder (make sure you have cloned this repository with the `--recurse-submodules` flag)
- Run `cargo build --release` to build the DLL at `target/release`
- Inject the DLL into the game: in `GenshinImpact_Data/Plugins` (`YuanShen_Data/Plugins` for CN), rename the original `Astrolabe.dll` to `Astrolabe_o.dll`, then put the patch there as `Astrolabe.dll`. The patch forwards all Astrolabe exports to `Astrolabe_o.dll`, so the original file must stay next to it.

### 7.3 notes
- 7.3 OS client: `SdkUtil.RSAEncrypt` got a new signature (`SDK_UTIL_RSA_ENCRYPT_73`); if `Marshal.PtrToStringAnsi` isn't found the key is passed as a hand-built il2cpp string.
- 7.3+ OS login encrypts through `HYPass.dll` (OpenSSL); `src/hypass.rs` hooks its RSA encrypt and swaps in the server PEM key.
- CN client: `AccountPlatNative.dll` hardcodes the SDK public key; `src/cnsdk.rs` replaces it in memory after the module loads.

## Credits
[xeondev](https://git.xeondev.com/reversedrooms/hk4e-patch) for the original patch and [oureveryday](https://github.com/oureveryday/) for the original hk4e-patch-universal. 7.3 support mainly by Gemini, with help from Claude
