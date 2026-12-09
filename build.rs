use std::env;
use std::fs;
use std::path::PathBuf;

fn push_res_header(buf: &mut Vec<u8>, res_type: u16, res_name: u16, data_size: u32) {
    buf.extend_from_slice(&data_size.to_le_bytes());
    buf.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize (two 16-bit ordinal IDs -> 32 bytes)
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_type.to_le_bytes());
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_name.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    buf.extend_from_slice(&0x1030u16.to_le_bytes()); // MemoryFlags: MOVEABLE | PURE
    buf.extend_from_slice(&0x0409u16.to_le_bytes()); // LanguageId: en-US
    buf.extend_from_slice(&0u32.to_le_bytes()); // Version
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/fastsh.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let ico = fs::read("assets/fastsh.ico").expect("failed to read assets/fastsh.ico");
    assert!(ico.len() >= 6, "assets/fastsh.ico too small");
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!(count > 0 && ico.len() >= 6 + count * 16, "invalid ICO header");

    let mut res = Vec::new();
    // Standard 32-byte empty Win32 .res sentinel header
    res.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]);

    let mut group_dir = Vec::with_capacity(6 + count * 14);
    group_dir.extend_from_slice(&ico[0..6]);

    for idx in 0..count {
        let base = 6 + idx * 16;
        let data_size = u32::from_le_bytes([
            ico[base + 8],
            ico[base + 9],
            ico[base + 10],
            ico[base + 11],
        ]);
        let offset = u32::from_le_bytes([
            ico[base + 12],
            ico[base + 13],
            ico[base + 14],
            ico[base + 15],
        ]) as usize;
        let end = offset
            .checked_add(data_size as usize)
            .expect("ICO entry offset overflow");
        assert!(end <= ico.len(), "ICO entry out of bounds");

        let icon_id = (idx + 1) as u16;
        // RT_ICON = 3
        push_res_header(&mut res, 3, icon_id, data_size);
        res.extend_from_slice(&ico[offset..end]);
        pad4(&mut res);

        // GRPICONDIRENTRY (14 bytes: first 12 bytes from ICONDIRENTRY + u16 nId)
        group_dir.extend_from_slice(&ico[base..base + 12]);
        group_dir.extend_from_slice(&icon_id.to_le_bytes());
    }

    // RT_GROUP_ICON = 14, resource ID = 1
    push_res_header(&mut res, 14, 1, group_dir.len() as u32);
    res.extend_from_slice(&group_dir);
    pad4(&mut res);

    // RT_MANIFEST = 24, resource ID = 1
    // 声明长路径感知（>260 字符中文深层目录不依赖全局注册表开关）与 UTF-8 进程活动代码页，
    // 降低不同 Windows 10/11 主机区域设置与路径长度差异带来的兼容性风险。
    const MANIFEST_XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    </windowsSettings>
  </application>
</assembly>
"#;
    push_res_header(&mut res, 24, 1, MANIFEST_XML.len() as u32);
    res.extend_from_slice(MANIFEST_XML);
    pad4(&mut res);

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let res_path = out_dir.join("fastsh.res");
    fs::write(&res_path, res).expect("failed to write fastsh.res");
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}
