//! Grid login over XML-RPC (`login_to_simulator`): request builder,
//! password-hash rule and response model. Transport (HTTPS) belongs to the
//! session layer; this module is pure text transformation.
//!
//! Password rule (see docs/SOURCES.md): the `passwd` field is `$1$` followed
//! by the MD5 hex of the password. Linden login hosts only ever read the
//! first 16 characters, so the password is truncated to 16 characters before
//! hashing for Linden hosts (`lindenlab.com` / `secondlife.com` and their
//! subdomains) and hashed whole everywhere else (OpenSim grids accept longer
//! passwords). A value that already looks like `$1$<32 hex>` passes through
//! unchanged.

use crate::md5::md5_hex;
use crate::uuid::Uuid;
use crate::ProtocolError;

/// True if `host` is a Linden login host.
pub fn is_linden_host(host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    host == "lindenlab.com"
        || host.ends_with(".lindenlab.com")
        || host == "secondlife.com"
        || host.ends_with(".secondlife.com")
}

/// Extract the host from a login URI such as
/// `https://login.agni.lindenlab.com/cgi-bin/login.cgi`.
pub fn host_of(uri: &str) -> &str {
    let after_scheme = uri.split("://").nth(1).unwrap_or(uri);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    host_port.split(':').next().unwrap_or(host_port)
}

fn looks_prehashed(password: &str) -> bool {
    let Some(hex) = password.strip_prefix("$1$") else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The `passwd` field value for a login to `login_uri`.
pub fn password_field(password: &str, login_uri: &str) -> String {
    if looks_prehashed(password) {
        return password.to_string();
    }
    let effective: String = if is_linden_host(host_of(login_uri)) {
        password.chars().take(16).collect()
    } else {
        password.to_string()
    };
    format!("$1${}", md5_hex(effective.as_bytes()))
}

/// Parameters for one `login_to_simulator` call. The password is held only
/// for the duration of request construction and is never logged or stored
/// by this crate.
#[derive(Clone, Debug)]
pub struct LoginRequest {
    /// Avatar first name.
    pub first: String,
    /// Avatar last name (`Resident` for single-name accounts).
    pub last: String,
    /// Plaintext password, or a pre-hashed `$1$...` value.
    pub password: String,
    /// Start location: `last`, `home`, or `uri:<region>&x&y&z`.
    pub start: String,
    /// Client channel name identifying this software.
    pub channel: String,
    /// Client version string.
    pub version: String,
    /// Platform string (`Win`, `Mac`, `Lnx`).
    pub platform: String,
    /// MAC address string, or a stable placeholder where unavailable.
    pub mac: String,
    /// Hardware id hash; all-zero UUID when not provided.
    pub id0: String,
    /// Optional response sections to request.
    pub options: Vec<String>,
    /// Whether the account has agreed to the grid terms of service.
    pub agree_to_tos: bool,
}

impl LoginRequest {
    /// A request with Linkpoint-Bot defaults; fill in the identity fields.
    pub fn new(first: &str, last: &str, password: &str) -> LoginRequest {
        LoginRequest {
            first: first.to_string(),
            last: last.to_string(),
            password: password.to_string(),
            start: "last".to_string(),
            channel: "Linkpoint-Bot".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            platform: platform_string().to_string(),
            mac: "00:00:00:00:00:00".to_string(),
            id0: Uuid::NIL.to_string(),
            options: Vec::new(),
            agree_to_tos: true,
        }
    }

    /// Serialize as an XML-RPC `login_to_simulator` method call for the
    /// given login URI (the URI decides the password-hash rule).
    pub fn to_xmlrpc(&self, login_uri: &str) -> String {
        let mut out = String::new();
        out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        out.push_str("<methodCall><methodName>login_to_simulator</methodName>");
        out.push_str("<params><param><value><struct>");
        member(&mut out, "first", &self.first);
        member(&mut out, "last", &self.last);
        member(
            &mut out,
            "passwd",
            &password_field(&self.password, login_uri),
        );
        member(&mut out, "start", &self.start);
        member(&mut out, "channel", &self.channel);
        member(&mut out, "version", &self.version);
        member(&mut out, "platform", &self.platform);
        member(&mut out, "mac", &self.mac);
        member(&mut out, "id0", &self.id0);
        out.push_str("<member><name>options</name><value><array><data>");
        for option in &self.options {
            out.push_str("<value><string>");
            out.push_str(&xml_escape(option));
            out.push_str("</string></value>");
        }
        out.push_str("</data></array></value></member>");
        out.push_str("<member><name>agree_to_tos</name><value><boolean>");
        out.push_str(if self.agree_to_tos { "1" } else { "0" });
        out.push_str("</boolean></value></member>");
        out.push_str("</struct></value></param></params></methodCall>");
        out
    }
}

fn platform_string() -> &'static str {
    if cfg!(target_os = "windows") {
        "Win"
    } else if cfg!(target_os = "macos") {
        "Mac"
    } else {
        "Lnx"
    }
}

fn member(out: &mut String, name: &str, value: &str) {
    out.push_str("<member><name>");
    out.push_str(name);
    out.push_str("</name><value><string>");
    out.push_str(&xml_escape(value));
    out.push_str("</string></value></member>");
}

/// Escape the five XML predefined entities.
pub fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The fields of a login response the session layer needs. Unknown members
/// are ignored; a failed login carries `reason`/`message` instead.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LoginResponse {
    /// True when the grid accepted the login.
    pub login: bool,
    /// Machine-readable failure reason, when present.
    pub reason: Option<String>,
    /// Human-readable message from the grid, when present.
    pub message: Option<String>,
    /// Agent (avatar) UUID.
    pub agent_id: Option<Uuid>,
    /// Session UUID.
    pub session_id: Option<Uuid>,
    /// Secure session UUID.
    pub secure_session_id: Option<Uuid>,
    /// Circuit code for the first simulator connection.
    pub circuit_code: Option<u32>,
    /// First simulator IP address.
    pub sim_ip: Option<String>,
    /// First simulator UDP port.
    pub sim_port: Option<u16>,
    /// Seed capability URL for the first region.
    pub seed_capability: Option<String>,
    /// Region grid coordinates, when present.
    pub region_x: Option<u32>,
    /// Region grid coordinates, when present.
    pub region_y: Option<u32>,
}

/// Parse an XML-RPC login response. This is a deliberately small scanner for
/// the flat struct the login service returns, not a general XML parser:
/// nested structs/arrays in optional sections are skipped by name matching
/// on the members we care about. TODO-verify against a captured OpenSim
/// response before the first live login.
pub fn parse_login_response(xml: &str) -> Result<LoginResponse, ProtocolError> {
    if !xml.contains("<methodResponse>") {
        return Err(ProtocolError::MalformedLoginResponse);
    }
    let mut response = LoginResponse::default();
    for (name, value) in struct_members(xml) {
        match name.as_str() {
            "login" => {
                response.login = matches!(value.trim(), "true" | "1" | "TRUE" | "True");
            }
            "reason" => response.reason = Some(value),
            "message" => response.message = Some(value),
            "agent_id" => response.agent_id = Uuid::parse(value.trim()),
            "session_id" => response.session_id = Uuid::parse(value.trim()),
            "secure_session_id" => response.secure_session_id = Uuid::parse(value.trim()),
            "circuit_code" => {
                response.circuit_code = value.trim().parse::<i64>().ok().map(|n| n as u32);
            }
            "sim_ip" => response.sim_ip = Some(value),
            "sim_port" => {
                response.sim_port = value.trim().parse::<i64>().ok().map(|n| n as u16);
            }
            "seed_capability" => response.seed_capability = Some(value),
            "region_x" => {
                response.region_x = value.trim().parse::<i64>().ok().map(|n| n as u32);
            }
            "region_y" => {
                response.region_y = value.trim().parse::<i64>().ok().map(|n| n as u32);
            }
            _ => {}
        }
    }
    Ok(response)
}

/// Yield (name, scalar value) for each `<member>` whose value is a scalar
/// (string/int/boolean or untyped). Members with struct/array values are
/// skipped.
fn struct_members(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<member>") {
        rest = &rest[start + "<member>".len()..];
        let Some(name_end) = rest.find("</name>") else {
            break;
        };
        let name_block = &rest[..name_end];
        let Some(name_start) = name_block.rfind("<name>") else {
            continue;
        };
        let name = name_block[name_start + "<name>".len()..].trim().to_string();
        rest = &rest[name_end + "</name>".len()..];
        let Some(value_end) = rest.find("</value>") else {
            break;
        };
        let value_block = &rest[..value_end];
        if let Some(value) = scalar_value(value_block) {
            out.push((name, value));
        }
        rest = &rest[value_end + "</value>".len()..];
    }
    out
}

fn scalar_value(block: &str) -> Option<String> {
    let inner = block.trim().strip_prefix("<value>")?.trim();
    for tag in ["string", "i4", "int", "boolean", "double"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        if let Some(start) = inner.find(&open) {
            let after = &inner[start + open.len()..];
            let end = after.find(&close)?;
            return Some(xml_unescape(after[..end].trim()));
        }
    }
    if inner.starts_with('<') {
        // Struct/array value: not a scalar member.
        return None;
    }
    Some(xml_unescape(inner))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINDEN: &str = "https://login.agni.lindenlab.com/cgi-bin/login.cgi";
    const OPENSIM: &str = "http://127.0.0.1:9000/";

    #[test]
    fn linden_hosts_recognized() {
        assert!(is_linden_host("login.agni.lindenlab.com"));
        assert!(is_linden_host("secondlife.com"));
        assert!(is_linden_host("id.secondlife.com"));
        assert!(!is_linden_host("127.0.0.1"));
        assert!(!is_linden_host("notlindenlab.com"));
        assert!(!is_linden_host("lindenlab.com.evil.example"));
        assert_eq!(host_of(LINDEN), "login.agni.lindenlab.com");
        assert_eq!(host_of(OPENSIM), "127.0.0.1");
    }

    #[test]
    fn password_truncated_only_for_linden() {
        // 17-character password: Linden hashes the first 16 characters,
        // OpenSim hashes the whole thing.
        let long = "0123456789abcdefg";
        assert_eq!(
            password_field(long, LINDEN),
            format!("$1${}", md5_hex(b"0123456789abcdef"))
        );
        assert_eq!(
            password_field(long, OPENSIM),
            format!("$1${}", md5_hex(long.as_bytes()))
        );
        // Short passwords hash identically on both.
        assert_eq!(
            password_field("hunter2", LINDEN),
            password_field("hunter2", OPENSIM)
        );
    }

    #[test]
    fn prehashed_password_passes_through() {
        let hashed = "$1$900150983cd24fb0d6963f7d28e17f72";
        assert_eq!(password_field(hashed, LINDEN), hashed);
        assert_eq!(password_field(hashed, OPENSIM), hashed);
    }

    #[test]
    fn request_xmlrpc_shape_and_escaping() {
        let mut request = LoginRequest::new("Bot<Alt>", "Resident", "hunter2");
        request.options = vec!["inventory-root".to_string()];
        let xml = request.to_xmlrpc(LINDEN);
        assert!(xml.contains("<methodName>login_to_simulator</methodName>"));
        assert!(xml.contains("<name>first</name><value><string>Bot&lt;Alt&gt;</string>"));
        assert!(xml.contains(&format!(
            "<name>passwd</name><value><string>{}</string>",
            password_field("hunter2", LINDEN)
        )));
        assert!(xml.contains("<name>channel</name><value><string>Linkpoint-Bot</string>"));
        assert!(xml.contains("<string>inventory-root</string>"));
        assert!(!xml.contains("hunter2"));
    }

    #[test]
    fn response_parsing_success() {
        let xml = r#"<?xml version="1.0"?>
<methodResponse><params><param><value><struct>
<member><name>login</name><value><string>true</string></value></member>
<member><name>agent_id</name><value><string>123e4567-e89b-12d3-a456-426614174000</string></value></member>
<member><name>session_id</name><value><string>123e4567-e89b-12d3-a456-426614174001</string></value></member>
<member><name>secure_session_id</name><value><string>123e4567-e89b-12d3-a456-426614174002</string></value></member>
<member><name>circuit_code</name><value><i4>305419896</i4></value></member>
<member><name>sim_ip</name><value><string>203.0.113.7</string></value></member>
<member><name>sim_port</name><value><i4>13000</i4></value></member>
<member><name>seed_capability</name><value><string>https://example.invalid/cap/abc</string></value></member>
<member><name>region_x</name><value><i4>262144</i4></value></member>
<member><name>region_y</name><value><i4>262144</i4></value></member>
</struct></value></param></params></methodResponse>"#;
        let response = parse_login_response(xml).unwrap();
        assert!(response.login);
        assert_eq!(
            response.agent_id,
            Uuid::parse("123e4567-e89b-12d3-a456-426614174000")
        );
        assert_eq!(response.circuit_code, Some(305_419_896));
        assert_eq!(response.sim_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(response.sim_port, Some(13000));
        assert_eq!(
            response.seed_capability.as_deref(),
            Some("https://example.invalid/cap/abc")
        );
        assert_eq!(response.region_x, Some(262144));
    }

    #[test]
    fn response_parsing_failure_and_garbage() {
        let xml = r#"<methodResponse><params><param><value><struct>
<member><name>login</name><value><string>false</string></value></member>
<member><name>reason</name><value><string>key</string></value></member>
<member><name>message</name><value><string>bad &amp; wrong</string></value></member>
</struct></value></param></params></methodResponse>"#;
        let response = parse_login_response(xml).unwrap();
        assert!(!response.login);
        assert_eq!(response.reason.as_deref(), Some("key"));
        assert_eq!(response.message.as_deref(), Some("bad & wrong"));
        assert_eq!(
            parse_login_response("<html>nope</html>"),
            Err(ProtocolError::MalformedLoginResponse)
        );
    }
}
