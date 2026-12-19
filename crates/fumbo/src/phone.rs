//! Phone proxy setup: QR code generated locally (qrcode crate, free,
//! no external service) pointing at a setup page with the CA download
//! and Android/iOS proxy steps. The proxy itself still binds where the
//! user told it to; phone mode never silently binds 0.0.0.0.

use anyhow::{anyhow, Result};
use serde::Serialize;
use std::net::UdpSocket;

#[derive(Clone, Debug, Serialize)]
pub struct PhoneSetup {
    pub lan_ip: String,
    pub setup_url: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub qr_svg: String,
    pub warnings: Vec<String>,
}

/// Best-effort LAN IP: ask the OS which interface routes outward.
/// Sends nothing (UDP connect only picks a route).
pub fn lan_ip() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let addr = socket.local_addr().ok()?;
    let ip = addr.ip().to_string();
    if ip == "0.0.0.0" {
        None
    } else {
        Some(ip)
    }
}

pub fn qr_svg(text: &str) -> Result<String> {
    let code =
        qrcode::QrCode::new(text.as_bytes()).map_err(|e| anyhow!("QR encode failed: {e}"))?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .dark_color(qrcode::render::svg::Color("#101418"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build())
}

pub fn phone_setup(
    api_port: u16,
    proxy_port: u16,
    host_override: Option<&str>,
) -> Result<PhoneSetup> {
    let host = match host_override {
        Some(h) if !h.trim().is_empty() => h.trim().to_string(),
        _ => lan_ip().ok_or_else(|| {
            anyhow!("could not detect a LAN IP. Pass --host with this machine Wi-Fi IP")
        })?,
    };
    let setup_url = format!("http://{host}:{api_port}/phone");
    Ok(PhoneSetup {
        qr_svg: qr_svg(&setup_url)?,
        lan_ip: host.clone(),
        setup_url,
        proxy_host: host,
        proxy_port,
        warnings: vec![
            "Phone and computer must be on the same Wi-Fi network.".into(),
            "Trusting the Fumbo CA lets Fumbo read HTTPS traffic from the phone. Only do this on your own phone, and remove the CA when done.".into(),
            "For the phone to reach the proxy, start Fumbo with an explicit LAN bind, for example: fumbo serve --proxy-addr 0.0.0.0:8080 --api-addr 0.0.0.0:8090 --scope your-target. Fumbo never binds 0.0.0.0 by itself.".into(),
            "Keep scope tight: only hosts you own or have permission to test.".into(),
        ],
    })
}

/// Setup page served at /phone. CA download plus per-OS steps.
pub fn setup_page(proxy_host: &str, proxy_port: u16) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fumbo phone setup</title>
<style>body{{background:#101418;color:#d7dee8;font-family:system-ui,sans-serif;margin:20px;line-height:1.6}}
a{{color:#7fd4ff}} code{{background:#232b36;padding:2px 6px;border-radius:4px}}
.warn{{background:#3a2b12;border-radius:8px;padding:10px 14px}}</style></head>
<body>
<h1>Fumbo phone setup</h1>
<p class="warn">Only do this on your own phone, on the same Wi-Fi as the computer.
Trusting the Fumbo CA lets Fumbo read HTTPS traffic from this phone.
Remove the CA and proxy when you finish testing.</p>
<h2>1. Install the CA certificate</h2>
<p><a href="/ca.pem">Download the Fumbo CA certificate</a></p>
<p><b>Android:</b> Settings, Security, Encryption and credentials, Install a
certificate, CA certificate, pick the downloaded file. Some apps ignore
user CAs; browsers usually accept them.</p>
<p><b>iOS:</b> open the download, allow the profile, then Settings, General,
VPN and Device Management, install the profile, then Settings, General,
About, Certificate Trust Settings, enable full trust for Fumbo CA.</p>
<h2>2. Set the Wi-Fi proxy</h2>
<p>Proxy host: <code>{proxy_host}</code> &nbsp; Port: <code>{proxy_port}</code></p>
<p><b>Android:</b> long-press the Wi-Fi network, Modify, Advanced, Proxy:
Manual, enter host and port above.</p>
<p><b>iOS:</b> Settings, Wi-Fi, tap the network, Configure Proxy, Manual,
enter server and port above.</p>
<h2>3. Check the certificate</h2>
<p>Open <a href="https://fumbo.local/">https://fumbo.local/</a> on the phone.
If it loads with no certificate warning, the proxy and CA trust both work.
If you get a warning, the CA is not fully trusted yet: redo step 1,
including the iOS Certificate Trust Settings toggle.</p>
<p><a href="/phone/check">Or run the one-tap check on this page</a></p>
<h2>4. Browse</h2>
<p>Open an in-scope target on the phone. Requests appear in Fumbo History.
When done, set the proxy back to Off and remove the CA.</p>
</body></html>"#
    )
}

/// One-tap check page: loading it through the setup server proves
/// reachability; the https://fumbo.local/ link proves CA trust.
pub fn check_page() -> String {
    r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fumbo phone check</title>
<style>body{background:#101418;color:#d7dee8;font-family:system-ui,sans-serif;margin:20px;line-height:1.6}
a{color:#7fd4ff} .ok{background:#14301c;border-radius:8px;padding:10px 14px}</style></head>
<body>
<h1>Fumbo phone check</h1>
<p class="ok">This page loaded, so the phone can reach Fumbo on this Wi-Fi.</p>
<p>Now the certificate test: open <a href="https://fumbo.local/?fumbo-check=1">https://fumbo.local/</a>.
No warning means the Wi-Fi proxy is set and the Fumbo CA is trusted.
A certificate warning means step 1 of the setup page is not finished.</p>
<p>Back in Fumbo, the Phone tab shows whether proxied traffic and the
cert check have been seen.</p>
</body></html>"#.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_svg_is_real_svg() {
        let svg = qr_svg("http://192.168.1.10:8090/phone").unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.len() > 1000, "QR svg too small: {}", svg.len());
    }

    #[test]
    fn setup_page_has_ca_and_steps() {
        let page = setup_page("192.168.1.10", 8080);
        assert!(page.contains("/ca.pem"));
        assert!(page.contains("192.168.1.10"));
        assert!(page.contains("Android"));
        assert!(page.contains("iOS"));
        assert!(page.contains("Remove the CA"));
    }
}
