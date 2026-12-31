//! 本机标识（计算机名 / 操作系统）和 Windows 构建号。计算机名未知时为空字符串。

use std::sync::OnceLock;

pub fn host_identity() -> (String, String) {
    static CACHE: OnceLock<(String, String)> = OnceLock::new();
    CACHE.get_or_init(|| (hostname(), os_name())).clone()
}

fn hostname() -> String {
    // macOS："系统设置 → 通用 → 共享"里的电脑名称（例如"张三的 MacBook Pro"），比主机名好认
    #[cfg(target_os = "macos")]
    if let Some(name) = mac_computer_name() {
        return name;
    }
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(key)
            && !v.trim().is_empty()
        {
            return v;
        }
    }
    #[cfg(unix)]
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(v) = std::fs::read_to_string(path)
            && !v.trim().is_empty()
        {
            return v.trim().to_string();
        }
    }
    // 不知道名称：发空字符串，由显示的一方按自己的语言显示"未知设备"
    String::new()
}

#[cfg(windows)]
fn windows_version(name: &str) -> Option<String> {
    use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .ok()?
        .get_value(name)
        .ok()
}

#[cfg(windows)]
pub(crate) fn windows_build() -> u32 {
    static BUILD: OnceLock<u32> = OnceLock::new();
    *BUILD.get_or_init(|| {
        windows_version("CurrentBuild")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    })
}

#[cfg(windows)]
fn os_name() -> String {
    let product = windows_version("ProductName").unwrap_or_else(|| "Windows".into());
    // Windows 11 的注册表 ProductName 仍然写着 Windows 10
    let product = if windows_build() >= 22000 {
        product.replace("Windows 10", "Windows 11")
    } else {
        product
    };
    match windows_version("DisplayVersion") {
        Some(v) => format!("{product} {v}"),
        None => product,
    }
}

/// Windows 构建号文本（非 Windows 为空字符串）。
pub fn windows_build_text() -> String {
    #[cfg(windows)]
    {
        let b = windows_build();
        if b > 0 { b.to_string() } else { String::new() }
    }
    #[cfg(not(windows))]
    {
        String::new()
    }
}

/// 本机网卡地址信息（名称、MAC、IP、前缀长度、是否回环）；用于客户端自动接入上报。
pub fn network_info() -> serde_json::Value {
    let mut adapters: Vec<serde_json::Value> = Vec::new();
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return serde_json::json!([]);
    };
    let macs = adapter_macs();
    for iface in interfaces {
        // 跳过回环地址，保留真实网卡；同一网卡多个地址合并
        if iface.addr.is_loopback() {
            continue;
        }
        let ip = iface.addr.ip();
        let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
        let (netmask, prefixlen) = match &iface.addr {
            if_addrs::IfAddr::V4(v4) => (v4.netmask.to_string(), v4.prefixlen),
            if_addrs::IfAddr::V6(v6) => (String::new(), v6.prefixlen),
        };
        let name = iface.name.clone();
        let mut entry = adapters
            .iter_mut()
            .find(|a| a["name"].as_str() == Some(name.as_str()));
        if entry.is_none() {
            let mac = macs
                .iter()
                .find(|(n, _, physical)| n == &name && *physical)
                .map(|(_, mac, _)| mac.clone());
            adapters.push(serde_json::json!({
                "name": name,
                "mac": mac,
                "addresses": [],
            }));
            entry = adapters.last_mut();
        }
        if let Some(e) = entry {
            if let Some(list) = e.get_mut("addresses").and_then(|v| v.as_array_mut()) {
                list.push(serde_json::json!({
                    "address": ip.to_string(),
                    "family": family,
                    "prefixLen": prefixlen,
                    "netmask": netmask,
                }));
            }
        }
    }
    serde_json::json!(adapters)
}

/// 规范化 MAC 文本为 `AA:BB:CC:DD:EE:FF`；不合法或全 0/全 F 返回 None。
fn normalize_mac_text(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 12 || hex.chars().all(|c| c == '0') || hex.chars().all(|c| c == 'F') {
        return None;
    }
    let pairs: Vec<String> = (0..12).step_by(2).map(|i| hex[i..i + 2].to_string()).collect();
    Some(pairs.join(":"))
}

/// 物理网卡 MAC 列表（去重、`AA:BB:CC:DD:EE:FF`）；客户端自动接入与上报时提交。
pub fn physical_macs() -> Vec<String> {
    let mut out = Vec::new();
    for (_, mac, physical) in adapter_macs() {
        if physical && !out.contains(&mac) {
            out.push(mac);
        }
    }
    out
}

/// 所有以太网/Wi-Fi 网卡的 (名称, MAC, 是否物理网卡)。
fn adapter_macs() -> Vec<(String, String, bool)> {
    #[cfg(windows)]
    {
        use windows::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GET_ADAPTERS_ADDRESSES_FLAGS, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::Networking::WinSock::AF_UNSPEC;

        fn pwstr(p: *const u16) -> String {
            use std::os::windows::ffi::OsStringExt;
            if p.is_null() {
                return String::new();
            }
            let mut len = 0usize;
            while len < 512 && unsafe { *p.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(p, len) };
            std::ffi::OsString::from_wide(slice).to_string_lossy().into_owned()
        }

        let mut size: u32 = 16 * 1024;
        let mut buf: Vec<u8> = vec![0; size as usize];
        let ok = loop {
            let ret = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC.0 as u32,
                    GET_ADAPTERS_ADDRESSES_FLAGS(0),
                    None,
                    Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                    &mut size,
                )
            };
            if ret == 111 {
                // ERROR_BUFFER_OVERFLOW：缓冲区不够，按返回的大小重试
                buf = vec![0; size as usize];
                continue;
            }
            break ret == 0;
        };
        if !ok {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let a = unsafe { &*ptr };
            let len = a.PhysicalAddressLength as usize;
            // 以太网（6）/ IEEE 802.11 无线（71），6 字节 MAC
            if matches!(a.IfType, 6 | 71) && len == 6 {
                let raw: Vec<u8> = a.PhysicalAddress[..6].to_vec();
                let text = raw.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
                if let Some(mac) = normalize_mac_text(&text) {
                    out.push((pwstr(a.FriendlyName.0), mac, is_physical_adapter(&pwstr(a.Description.0))));
                }
            }
            ptr = a.Next;
        }
        out
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name == "lo" {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(format!("/sys/class/net/{name}/address")) else {
                    continue;
                };
                let Some(mac) = normalize_mac_text(raw.trim()) else { continue };
                let lower = name.to_ascii_lowercase();
                let virtual_name = ["veth", "docker", "br-", "virbr", "tun", "tap", "wg", "tailscale", "zt", "dummy"]
                    .iter()
                    .any(|p| lower.starts_with(p));
                let has_device = std::path::Path::new(&format!("/sys/class/net/{name}/device")).exists();
                out.push((name, mac, has_device && !virtual_name));
            }
        }
        out
    }
    #[cfg(target_os = "macos")]
    {
        use std::sync::OnceLock;
        static CACHE: OnceLock<Vec<(String, String, bool)>> = OnceLock::new();
        CACHE
            .get_or_init(|| {
                let mut out = Vec::new();
                let Ok(text) = std::process::Command::new("/sbin/ifconfig").arg("-a").output() else {
                    return out;
                };
                let text = String::from_utf8_lossy(&text.stdout);
                let mut current = String::new();
                for line in text.lines() {
                    if !line.starts_with(char::is_whitespace) {
                        current = line.split(':').next().unwrap_or("").trim().to_string();
                    } else if let Some(mac) = line
                        .trim()
                        .strip_prefix("ether ")
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(normalize_mac_text)
                    {
                        let virtual_name = !current.starts_with("en");
                        out.push((current.clone(), mac, !virtual_name));
                    }
                }
                out
            })
            .clone()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// 是否是物理网卡（排除虚拟机宿主网卡、虚拟网桥、VPN/TUN、蓝牙、Wi-Fi Direct 等）。
#[cfg(any(windows, test))]
fn is_physical_adapter(description: &str) -> bool {
    let d = description.to_ascii_lowercase();
    const VIRTUAL_HINTS: &[&str] = &[
        "virtual",
        "hyper-v",
        "vethernet",
        "vmware virtual",
        "vbox",
        "virtualbox",
        "tap-windows",
        "tap adapter",
        "tunnel",
        "wireguard",
        "tailscale",
        "zerotier",
        "loopback",
        "bluetooth",
        "wi-fi direct",
        "wan miniport",
        "npcap",
        "pseudo",
        "docker",
        "wsl",
        "easytier",
        "openvpn",
        "anyconnect",
        "sangfor",
        "clash",
        "mihomo",
        "isatap",
        "teredo",
        "6to4",
        "kernel debug",
        "pppoe",
    ];
    !VIRTUAL_HINTS.iter().any(|hint| d.contains(hint))
}

/// 发行版名称，例如 "Ubuntu 24.04.1 LTS"。
#[cfg(target_os = "linux")]
fn os_name() -> String {
    let release = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    parse_os_release(&release).unwrap_or_else(|| "Linux".into())
}

#[cfg(target_os = "linux")]
fn parse_os_release(text: &str) -> Option<String> {
    let field = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .map(|v| v.trim().trim_matches(['"', '\'']).to_string())
            .filter(|v| !v.is_empty())
    };
    field("PRETTY_NAME").or_else(|| field("NAME"))
}

#[cfg(target_os = "macos")]
fn mac_computer_name() -> Option<String> {
    use objc2_core_foundation::{CFRetained, CFString};

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCopyComputerName(
            store: *const std::ffi::c_void,
            encoding: *mut u32,
        ) -> *mut CFString;
    }
    // 返回 +1 引用
    let name = std::ptr::NonNull::new(unsafe {
        SCDynamicStoreCopyComputerName(std::ptr::null(), std::ptr::null_mut())
    })
    .map(|p| unsafe { CFRetained::from_raw(p) })?;
    let name = name.to_string();
    (!name.trim().is_empty()).then_some(name)
}

/// 例如 "macOS 15.3.1"
#[cfg(target_os = "macos")]
fn os_name() -> String {
    let v = objc2_foundation::NSProcessInfo::processInfo().operatingSystemVersion();
    if v.patchVersion > 0 {
        format!(
            "macOS {}.{}.{}",
            v.majorVersion, v.minorVersion, v.patchVersion
        )
    } else {
        format!("macOS {}.{}", v.majorVersion, v.minorVersion)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn os_name() -> String {
    std::env::consts::OS.to_string()
}

#[cfg(all(test, target_os = "macos"))]
mod mac_tests {
    #[test]
    fn identity() {
        let (name, os) = super::host_identity();
        println!("{name:?} / {os:?}");
        assert!(!name.is_empty());
        assert!(os.starts_with("macOS "), "{os}");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn os_release() {
        let ubuntu = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n";
        assert_eq!(
            super::parse_os_release(ubuntu).as_deref(),
            Some("Ubuntu 24.04.1 LTS")
        );
        assert_eq!(
            super::parse_os_release("NAME=Fedora\nVERSION=40").as_deref(),
            Some("Fedora")
        );
        assert_eq!(
            super::parse_os_release("NAME='Arch Linux'").as_deref(),
            Some("Arch Linux")
        );
        assert_eq!(super::parse_os_release(""), None);
    }
}

#[cfg(test)]
mod mac_tests {
    #[test]
    fn normalizes_mac_text() {
        assert_eq!(
            super::normalize_mac_text("aa-bb-cc-dd-ee-ff").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(super::normalize_mac_text("00:00:00:00:00:00"), None);
        assert_eq!(super::normalize_mac_text("FF:FF:FF:FF:FF:FF"), None);
        assert_eq!(super::normalize_mac_text("not-a-mac"), None);
    }

    #[test]
    fn enumerated_macs_are_normalized() {
        let macs = super::physical_macs();
        println!("physical_macs = {macs:?}");
        for mac in &macs {
            assert_eq!(super::normalize_mac_text(mac).as_deref(), Some(mac.as_str()));
        }
    }

    #[test]
    fn filters_virtual_adapters() {
        assert!(super::is_physical_adapter("Intel(R) Ethernet Connection (7) I219-LM"));
        assert!(super::is_physical_adapter("Realtek PCIe GbE Family Controller"));
        assert!(super::is_physical_adapter("VMware vmxnet3 Ethernet Adapter"));
        assert!(!super::is_physical_adapter("VMware Virtual Ethernet Adapter for VMnet8"));
        assert!(!super::is_physical_adapter("Hyper-V Virtual Ethernet Adapter"));
        assert!(!super::is_physical_adapter("Microsoft Wi-Fi Direct Virtual Adapter"));
        assert!(!super::is_physical_adapter("WireGuard Tunnel"));
        assert!(!super::is_physical_adapter("TAP-Windows Adapter V9"));
    }
}
