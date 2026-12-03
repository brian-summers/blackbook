//! What a tunnel acceptor will dial on its peer's behalf.
//!
//! `bbk tunnel accept` serves OPEN frames from its authenticated peer, each
//! naming a `host:port` to connect to. Without a policy that is an open proxy
//! into the acceptor's network, its loopback services (the `bbk web` console
//! on 127.0.0.1:8088, for one) and its cloud metadata service. This module is
//! that policy, and the acceptor applies it to TCP and UDP alike:
//!
//! - **An exact allow-list.** The acceptor names every destination with
//!   `--allow HOST:PORT`, and an OPEN is served only when its destination
//!   equals an entry: the same port, and the same host name (ASCII
//!   case-insensitively) or the same IP address. There are no wildcards and no
//!   port ranges, so an entry means exactly one service.
//! - **Resolve once, check every address, dial what was checked.** A host name
//!   is resolved once per connection; if *any* address it resolves to is in a
//!   blocked class (below) the connection is refused, and otherwise the
//!   connector gets those checked socket addresses, never the name. A second
//!   lookup at connect time (DNS rebinding) never happens.
//! - **Blocked classes only by literal IP.** Loopback, link-local,
//!   unspecified, multicast and broadcast addresses, and the cloud metadata
//!   services, are reachable only through an entry that spells that literal
//!   IP, e.g. `--allow 127.0.0.1:8088`. A *name* that resolves into a blocked
//!   class is refused even when the name itself is allowed: the acceptor
//!   allowed a name, not whatever the resolver (or whoever controls the zone,
//!   or a hosts file) maps it to at dial time. `localhost:8088` is therefore
//!   refused; `127.0.0.1:8088` says what it means.
//!
//! Entries are parsed strictly. A host is a dotted-quad IPv4 address, a
//! bracketed IPv6 address, or an ASCII DNS name whose last label is not
//! numeric: `127.1`, `2130706433` and `0x7f.0.0.1` would be read as addresses
//! by the system resolver, so they are rejected rather than allowed to dodge
//! the literal-IP rule. `0.0.0.0` and `::` are rejected as entries: they are
//! not destinations, and not wildcards either.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Longest `host:port` accepted: a 253-byte name, a colon and a 5-digit port.
const MAX_DEST_LEN: usize = 253 + 1 + 5;
/// How long one name resolution may take before the connection is refused.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The host part of a destination.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// An IP literal. Never resolved; dialled as written.
    Ip(IpAddr),
    /// A DNS name, lower-cased.
    Name(String),
}

/// One `HOST:PORT` destination, from `--allow` or from a peer's OPEN frame.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dest {
    pub host: Host,
    pub port: u16,
}

impl fmt::Display for Dest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            Host::Ip(IpAddr::V4(ip)) => write!(f, "{ip}:{}", self.port),
            Host::Name(n) => write!(f, "{n}:{}", self.port),
        }
    }
}

/// Parse `HOST:PORT` strictly (see the module docs). Used as the clap value
/// parser for `--allow`, and on every OPEN frame, so the two compare alike.
pub fn parse_dest(s: &str) -> Result<Dest, String> {
    if s.is_empty() {
        return Err("empty destination: write HOST:PORT".into());
    }
    if s.len() > MAX_DEST_LEN {
        return Err("destination is too long".into());
    }
    if !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("destination may contain only printable ASCII, without spaces".into());
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or("write an IPv6 destination as [ADDRESS]:PORT")?;
        let ip: Ipv6Addr = h
            .parse()
            .map_err(|_| format!("'{h}' is not an IPv6 address"))?;
        (Host::Ip(IpAddr::V6(ip)), p)
    } else {
        let (h, p) = s.rsplit_once(':').ok_or("missing port: write HOST:PORT")?;
        if h.contains(':') {
            return Err("write an IPv6 address in brackets, e.g. [2001:db8::5]:443".into());
        }
        (parse_host(h)?, p)
    };
    let port = parse_port(port)?;
    if let Host::Ip(ip) = &host {
        if classify(*ip) == Some(Blocked::Unspecified) {
            return Err(format!(
                "{ip} is not a destination (and not a wildcard): name the host the peer may reach"
            ));
        }
    }
    Ok(Dest { host, port })
}

fn parse_host(h: &str) -> Result<Host, String> {
    if h.is_empty() {
        return Err("missing host: write HOST:PORT".into());
    }
    if let Ok(v4) = h.parse::<Ipv4Addr>() {
        return Ok(Host::Ip(IpAddr::V4(v4)));
    }
    let bad = || {
        format!(
            "'{h}' is not a host name (letters, digits, '-' and '_' between dots; no wildcards)"
        )
    };
    // One trailing dot (an absolute name) is allowed, and kept: `db.` and
    // `db` can resolve differently, so they are different entries.
    let name = h.strip_suffix('.').unwrap_or(h);
    if name.is_empty() || name.len() > 253 {
        return Err(bad());
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(bad());
        }
    }
    // The system resolver reads `127.1`, `2130706433` or `0x7f.0.0.1` as an
    // IPv4 address. No real name ends in a numeric label, so refuse them
    // rather than let an address in through the name path.
    let last = name.rsplit('.').next().unwrap_or(name);
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()));
    if hex || last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "'{h}' reads as a numeric address: write IPv4 as four decimal numbers (a.b.c.d) \
             and IPv6 in brackets"
        ));
    }
    Ok(Host::Name(h.to_ascii_lowercase()))
}

fn parse_port(p: &str) -> Result<u16, String> {
    let bad =
        || format!("'{p}' is not a port: use one number from 1 to 65535 (no wildcards or ranges)");
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match p.parse::<u16>() {
        Ok(0) | Err(_) => Err(bad()),
        Ok(n) => Ok(n),
    }
}

// --- address classes ----------------------------------------------------------

/// Address classes a host *name* may never resolve into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    Loopback,
    LinkLocal,
    Unspecified,
    Multicast,
    Broadcast,
    Metadata,
}

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Blocked::Loopback => "loopback",
            Blocked::LinkLocal => "link-local",
            Blocked::Unspecified => "unspecified",
            Blocked::Multicast => "multicast",
            Blocked::Broadcast => "broadcast",
            Blocked::Metadata => "cloud-metadata",
        })
    }
}

/// Cloud metadata and platform services outside the link-local range (which
/// is blocked whole, and holds 169.254.169.254 and 169.254.170.2).
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud
    Ipv4Addr::new(168, 63, 129, 16),   // Azure WireServer
    Ipv4Addr::new(192, 0, 0, 192),     // Oracle Cloud (classic)
];

/// The class an address belongs to, if it is one a name may not resolve to.
/// IPv6 addresses that embed an IPv4 address (mapped, compatible, NAT64 and
/// 6to4) are also judged by the IPv4 address inside.
pub fn classify(ip: IpAddr) -> Option<Blocked> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6).or_else(|| embedded_v4(v6).and_then(classify_v4)),
    }
}

fn classify_v4(ip: Ipv4Addr) -> Option<Blocked> {
    if METADATA_V4.contains(&ip) || is_metadata_ll(ip) {
        Some(Blocked::Metadata)
    } else if ip.is_loopback() {
        Some(Blocked::Loopback)
    } else if ip.is_link_local() {
        Some(Blocked::LinkLocal)
    } else if ip.octets()[0] == 0 {
        // 0.0.0.0/8, "this network": 0.0.0.0 reaches the local host.
        Some(Blocked::Unspecified)
    } else if ip.is_multicast() {
        Some(Blocked::Multicast)
    } else if ip.is_broadcast() {
        Some(Blocked::Broadcast)
    } else {
        None
    }
}

/// The well-known metadata endpoints inside 169.254.0.0/16, named as such in
/// messages (the whole range is blocked as link-local anyway).
fn is_metadata_ll(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [169, 254, 169, 254] | [169, 254, 170, 2] | [169, 254, 170, 23]
    )
}

fn classify_v6(ip: Ipv6Addr) -> Option<Blocked> {
    let s = ip.segments();
    if s[0] == 0xfd00 && s[1] == 0x0ec2 {
        // fd00:ec2::/32: AWS's IPv6 instance services (IMDS at fd00:ec2::254).
        Some(Blocked::Metadata)
    } else if ip.is_loopback() {
        Some(Blocked::Loopback)
    } else if ip.is_unspecified() {
        Some(Blocked::Unspecified)
    } else if s[0] & 0xffc0 == 0xfe80 {
        Some(Blocked::LinkLocal)
    } else if ip.is_multicast() {
        Some(Blocked::Multicast)
    } else {
        None
    }
}

/// The IPv4 address an IPv6 address carries, for the forms a stack may route
/// to IPv4: mapped `::ffff:a.b.c.d`, compatible `::a.b.c.d`, NAT64
/// `64:ff9b::a.b.c.d` (and the local-use `64:ff9b:1::/48`), and 6to4
/// `2002:AABB:CCDD::`.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let o = ip.octets();
    let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    let mapped_or_compatible = s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0);
    let nat64 = s[0] == 0x0064 && s[1] == 0xff9b && (s[2..6] == [0; 4] || s[2] == 1);
    if mapped_or_compatible || nat64 {
        Some(tail)
    } else if s[0] == 0x2002 {
        Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]))
    } else {
        None
    }
}

// --- the policy ---------------------------------------------------------------

/// Why the acceptor refused to dial a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The OPEN frame's destination doesn't parse.
    Malformed(String),
    /// Not on the `--allow` list.
    NotAllowed(Dest),
    /// An allowed name resolved to a blocked address.
    Blocked {
        dest: Dest,
        addr: IpAddr,
        class: Blocked,
    },
    /// An allowed name didn't resolve.
    Unresolved(Dest, String),
}

impl Refusal {
    /// The full reason, for the acceptor's own log.
    pub fn local(&self) -> String {
        match self {
            Refusal::Malformed(e) => format!("malformed destination: {e}"),
            Refusal::NotAllowed(d) => format!("{d} is not on the --allow list"),
            Refusal::Blocked { dest, addr, class } => format!(
                "{dest} resolves to {addr}, a {class} address; a name may not reach one \
                 (allow the literal IP to permit it)"
            ),
            Refusal::Unresolved(d, e) => format!("{d} did not resolve: {e}"),
        }
    }

    /// What the peer is told: enough to act on, without the acceptor's
    /// allow-list or the addresses its resolver returned.
    pub fn for_peer(&self) -> String {
        match self {
            Refusal::Malformed(_) => "the acceptor refused a malformed destination".into(),
            Refusal::NotAllowed(d) => {
                format!("the acceptor refused {d}: it is not on their --allow list")
            }
            Refusal::Blocked { dest, class, .. } => format!(
                "the acceptor refused {dest}: the name resolves to a {class} address, which \
                 they allow only by literal IP"
            ),
            Refusal::Unresolved(d, _) => format!("the acceptor could not resolve {d}"),
        }
    }
}

/// The destinations an acceptor dials. Never empty.
#[derive(Debug, Clone)]
pub struct AllowList {
    entries: Vec<Dest>,
}

impl AllowList {
    /// Build the list. An empty list is refused: no `--allow` means nothing
    /// is reachable, so there is nothing to accept a tunnel for.
    pub fn new(mut entries: Vec<Dest>) -> Result<Self, String> {
        entries.dedup();
        if entries.is_empty() {
            return Err("tunnel accept needs at least one --allow HOST:PORT".into());
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[Dest] {
        &self.entries
    }

    /// Is `dest` exactly one of the entries?
    pub fn permits(&self, dest: &Dest) -> bool {
        self.entries.iter().any(|e| e == dest)
    }

    /// Decide on one OPEN frame's destination: parse it, match it against the
    /// list, resolve an allowed name once, and check every address. Returns
    /// the socket addresses to dial; the caller must dial only those.
    pub async fn resolve(&self, raw: &str) -> Result<(Dest, Vec<SocketAddr>), Refusal> {
        let dest = parse_dest(raw).map_err(Refusal::Malformed)?;
        if !self.permits(&dest) {
            return Err(Refusal::NotAllowed(dest));
        }
        let addrs = match &dest.host {
            Host::Ip(ip) => Ok(vec![SocketAddr::new(*ip, dest.port)]),
            Host::Name(name) => {
                let lookup = tokio::net::lookup_host((name.as_str(), dest.port));
                match tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await {
                    Ok(Ok(it)) => Ok(it.collect()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err("timed out".to_string()),
                }
            }
        };
        let addrs = addrs.map_err(|e| Refusal::Unresolved(dest.clone(), e))?;
        let addrs = check_resolved(&dest, addrs)?;
        Ok((dest, addrs))
    }
}

/// Check what an allowed destination resolved to. An IP literal is dialled
/// as written, whatever its class: the acceptor spelled it out. A name is
/// refused if it resolved to nothing, or if *any* of its addresses is in a
/// blocked class (one bad answer is enough: the resolver's answers are not
/// the acceptor's choice).
pub fn check_resolved(dest: &Dest, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, Refusal> {
    if addrs.is_empty() {
        return Err(Refusal::Unresolved(dest.clone(), "no addresses".into()));
    }
    for a in &addrs {
        if a.port() != dest.port {
            return Err(Refusal::Unresolved(
                dest.clone(),
                "resolved to another port".into(),
            ));
        }
        match &dest.host {
            Host::Ip(ip) if a.ip() != *ip => {
                return Err(Refusal::Unresolved(
                    dest.clone(),
                    "resolved to another address".into(),
                ));
            }
            Host::Ip(_) => {}
            Host::Name(_) => {
                if let Some(class) = classify(a.ip()) {
                    return Err(Refusal::Blocked {
                        dest: dest.clone(),
                        addr: a.ip(),
                        class,
                    });
                }
            }
        }
    }
    Ok(addrs)
}

/// Peer-supplied text made safe for a terminal or log: printable ASCII only
/// (anything else becomes `?`), at most `max` characters.
pub fn printable(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .take(max)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if s.chars().count() > max {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Dest {
        parse_dest(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_names_and_literals() {
        assert_eq!(
            d("e2e-web:8080"),
            Dest {
                host: Host::Name("e2e-web".into()),
                port: 8080
            }
        );
        assert_eq!(
            d("DB.Example.COM:5432").host,
            Host::Name("db.example.com".into())
        );
        assert_eq!(
            d("db.example.com.:5432").host,
            Host::Name("db.example.com.".into())
        );
        assert_eq!(d("svc_1.local:53").host, Host::Name("svc_1.local".into()));
        assert_eq!(d("10.0.0.5:5432").host, Host::Ip(ip("10.0.0.5")));
        assert_eq!(d("[2001:db8::5]:443").host, Host::Ip(ip("2001:db8::5")));
        assert_eq!(d("[::1]:8088").host, Host::Ip(ip("::1")));
        assert_eq!(d("127.0.0.1:8088").port, 8088);
        assert_eq!(d("host:65535").port, 65535);
        // Display round-trips through the parser.
        for s in ["e2e-web:8080", "10.0.0.5:5432", "[2001:db8::5]:443"] {
            assert_eq!(d(s).to_string(), s);
            assert_eq!(d(&d(s).to_string()), d(s));
        }
    }

    #[test]
    fn rejects_wildcards_ranges_and_junk() {
        for s in [
            "",
            "e2e-web",
            "e2e-web:",
            ":8080",
            "e2e-web:*",
            "*:8080",
            "*.example.com:443",
            "e2e-web:8080-8090",
            "e2e-web:0",
            "e2e-web:65536",
            "e2e-web:+80",
            "e2e-web:080800",
            "e2e web:80",
            "e2e-web:80 ",
            "exa\u{e9}mple.com:80",
            "-flag:80",
            "a..b:80",
            "bad-.example:80",
            "under/score:80",
            "user@host:80",
            "::1:80",
            "2001:db8::5:443",
            "[2001:db8::5]",
            "[2001:db8::5]443",
            "[10.0.0.5]:80",
            "[fe80::1%eth0]:80",
            "0.0.0.0:80",
            "[::]:80",
            "[::ffff:0.0.0.0]:80",
        ] {
            assert!(parse_dest(s).is_err(), "{s:?} should be rejected");
        }
        assert!(parse_dest(&format!("{}.com:80", "a".repeat(64))).is_err());
        assert!(parse_dest(&format!("{}:80", "a.".repeat(130))).is_err());
    }

    #[test]
    fn rejects_numeric_names_the_resolver_would_read_as_addresses() {
        for s in [
            "127.1:80",
            "2130706433:80",
            "0x7f000001:80",
            "0x7f.0.0.1:80",
            "0177.0.0.1:80",
            "010.0.0.1:80",
            "127.0.0.1.:80",
            "1.2.3:80",
            "host.0X1F:80",
        ] {
            let e = parse_dest(s).expect_err(s);
            assert!(
                e.contains("numeric") || e.contains("not a host"),
                "{s}: {e}"
            );
        }
        // A numeric label that isn't last is an ordinary name.
        assert!(parse_dest("0x7f.example.com:80").is_ok());
        assert!(parse_dest("1e100.net:443").is_ok());
    }

    #[test]
    fn matching_is_exact() {
        let allow =
            AllowList::new(vec![d("e2e-web:8080"), d("10.0.0.5:5432"), d("[::1]:22")]).unwrap();
        assert!(allow.permits(&d("e2e-web:8080")));
        assert!(
            allow.permits(&d("E2E-WEB:8080")),
            "names compare case-insensitively"
        );
        assert!(
            allow.permits(&d("[0:0::1]:22")),
            "IPv6 compares as an address"
        );
        assert!(!allow.permits(&d("e2e-web:8081")), "another port");
        assert!(
            !allow.permits(&d("e2e-web.:8080")),
            "the absolute name is another entry"
        );
        assert!(!allow.permits(&d("web:8080")));
        assert!(!allow.permits(&d("x.e2e-web:8080")), "no suffix matching");
        assert!(!allow.permits(&d("10.0.0.6:5432")));
        assert!(
            !allow.permits(&d("[::ffff:10.0.0.5]:5432")),
            "a mapped address is another entry"
        );
        assert!(!allow.permits(&d("127.0.0.1:22")));
        assert!(AllowList::new(vec![]).is_err(), "an empty list is refused");
    }

    #[test]
    fn classifies_addresses() {
        let cases = [
            ("127.0.0.1", Some(Blocked::Loopback)),
            ("127.255.0.9", Some(Blocked::Loopback)),
            ("::1", Some(Blocked::Loopback)),
            ("169.254.1.1", Some(Blocked::LinkLocal)),
            ("fe80::1", Some(Blocked::LinkLocal)),
            ("febf::1", Some(Blocked::LinkLocal)),
            ("0.0.0.0", Some(Blocked::Unspecified)),
            ("0.1.2.3", Some(Blocked::Unspecified)),
            ("::", Some(Blocked::Unspecified)),
            ("224.0.0.1", Some(Blocked::Multicast)),
            ("239.255.255.250", Some(Blocked::Multicast)),
            ("ff02::1", Some(Blocked::Multicast)),
            ("255.255.255.255", Some(Blocked::Broadcast)),
            ("169.254.169.254", Some(Blocked::Metadata)),
            ("169.254.170.2", Some(Blocked::Metadata)),
            ("100.100.100.200", Some(Blocked::Metadata)),
            ("168.63.129.16", Some(Blocked::Metadata)),
            ("192.0.0.192", Some(Blocked::Metadata)),
            ("fd00:ec2::254", Some(Blocked::Metadata)),
            // IPv4 inside IPv6.
            ("::ffff:127.0.0.1", Some(Blocked::Loopback)),
            ("::ffff:169.254.169.254", Some(Blocked::Metadata)),
            ("::ffff:10.0.0.5", None),
            ("::127.0.0.1", Some(Blocked::Loopback)),
            ("64:ff9b::a9fe:a9fe", Some(Blocked::Metadata)),
            ("64:ff9b:1::7f00:1", Some(Blocked::Loopback)),
            ("2002:7f00:1::", Some(Blocked::Loopback)),
            ("2002:a00:5::1", None),
            // Ordinary destinations, private ones included: reaching an
            // internal service is what a tunnel is for.
            ("10.0.0.5", None),
            ("172.31.250.7", None),
            ("192.168.1.10", None),
            ("100.64.0.1", None),
            ("8.8.8.8", None),
            ("2001:db8::5", None),
            ("fd12:3456::1", None),
            ("fec0::1", None),
        ];
        for (a, want) in cases {
            assert_eq!(classify(ip(a)), want, "{a}");
        }
    }

    #[test]
    fn names_may_not_resolve_into_blocked_classes() {
        let web = d("e2e-web:8080");
        let ok = check_resolved(
            &web,
            vec![sa("172.31.250.7:8080"), sa("[2001:db8::7]:8080")],
        );
        assert_eq!(ok.unwrap().len(), 2);
        // One bad answer among good ones refuses the whole destination.
        for bad in [
            "127.0.0.1:8080",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:8080",
            "169.254.169.254:8080",
            "[fd00:ec2::254]:8080",
            "0.0.0.0:8080",
            "224.0.0.1:8080",
        ] {
            let r = check_resolved(&web, vec![sa("172.31.250.7:8080"), sa(bad)]);
            assert!(matches!(r, Err(Refusal::Blocked { .. })), "{bad}: {r:?}");
        }
        // localhost is a name, so it gets no exemption.
        let local = d("localhost:8088");
        assert!(matches!(
            check_resolved(&local, vec![sa("127.0.0.1:8088")]),
            Err(Refusal::Blocked {
                class: Blocked::Loopback,
                ..
            })
        ));
        assert!(matches!(
            check_resolved(&web, vec![]),
            Err(Refusal::Unresolved(..))
        ));
        assert!(check_resolved(&web, vec![sa("172.31.250.7:9999")]).is_err());
    }

    #[test]
    fn literal_ips_are_dialled_as_written() {
        let lo = d("127.0.0.1:8088");
        assert_eq!(
            check_resolved(&lo, vec![sa("127.0.0.1:8088")]).unwrap(),
            vec![sa("127.0.0.1:8088")]
        );
        let md = d("169.254.169.254:80");
        assert!(check_resolved(&md, vec![sa("169.254.169.254:80")]).is_ok());
        assert!(check_resolved(&lo, vec![sa("127.0.0.2:8088")]).is_err());
    }

    #[tokio::test]
    async fn resolve_refuses_before_any_lookup() {
        let allow = AllowList::new(vec![d("e2e-web:8080"), d("127.0.0.1:8088")]).unwrap();
        assert!(matches!(
            allow.resolve("e2e-web:8081").await,
            Err(Refusal::NotAllowed(_))
        ));
        assert!(matches!(
            allow.resolve("127.0.0.1:8089").await,
            Err(Refusal::NotAllowed(_))
        ));
        assert!(matches!(
            allow.resolve("169.254.169.254:80").await,
            Err(Refusal::NotAllowed(_))
        ));
        assert!(matches!(
            allow.resolve("e2e-web:*").await,
            Err(Refusal::Malformed(_))
        ));
        assert!(matches!(
            allow.resolve("\u{1b}[2J:80").await,
            Err(Refusal::Malformed(_))
        ));
        // A literal entry needs no resolver and comes back as written.
        let (dest, addrs) = allow.resolve("127.0.0.1:8088").await.unwrap();
        assert_eq!(dest, d("127.0.0.1:8088"));
        assert_eq!(addrs, vec![sa("127.0.0.1:8088")]);
    }

    #[tokio::test]
    async fn localhost_is_refused_even_when_allowed_by_name() {
        // Resolved from the system's hosts table, not over the network.
        let allow = AllowList::new(vec![d("localhost:8088")]).unwrap();
        match allow.resolve("localhost:8088").await {
            Err(Refusal::Blocked { class, .. }) => assert_eq!(class, Blocked::Loopback),
            // A system with no localhost entry refuses too, just differently.
            Err(Refusal::Unresolved(..)) => {}
            other => panic!("localhost must not be dialled by name: {other:?}"),
        }
    }

    #[test]
    fn refusal_messages() {
        let r = Refusal::NotAllowed(d("e2e-web:8081"));
        assert!(r.for_peer().contains("e2e-web:8081"));
        assert!(r.for_peer().contains("--allow"));
        let b = Refusal::Blocked {
            dest: d("localhost:8088"),
            addr: ip("127.0.0.1"),
            class: Blocked::Loopback,
        };
        assert!(b.local().contains("127.0.0.1"));
        assert!(
            !b.for_peer().contains("127.0.0.1"),
            "the peer isn't told the address"
        );
        assert!(b.for_peer().contains("loopback"));
    }

    #[test]
    fn printable_strips_control_and_non_ascii() {
        assert_eq!(printable("ok text", 50), "ok text");
        assert_eq!(printable("a\u{1b}[2Jb\n\u{202e}c", 50), "a?[2Jb??c");
        assert_eq!(printable("abcdef", 3), "abc...");
    }
}
