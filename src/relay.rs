//! Outbound nostr relay policy: only public `wss://` relays are dialled.

use std::collections::VecDeque;
use std::fmt::{Debug, Display};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_wsocket::futures_util::stream::{FuturesUnordered, SplitSink};
use async_wsocket::futures_util::{Sink, SinkExt, StreamExt, TryStreamExt};
use async_wsocket::{ConnectionMode, Message, WebSocket};
use nostr::types::url::Host;
use nostr::util::BoxedFuture;
use nostr::{Event, RelayUrl, TagStandard, Url};
use nostr_sdk::pool::Output;
use nostr_sdk::pool::transport::error::TransportError;
use nostr_sdk::pool::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::net::TcpStream;
use tracing::warn;

/// Maximum number of nostr relays to connect to when publishing zap receipts.
const MAX_NOSTR_RELAYS: usize = 10;
/// Delay before the next address is tried alongside pending attempts (RFC 8305).
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 240
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || (a == 100 && b & 0xc0 == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && b & 0xfe == 18))
}

/// IPv4 address carried inside an IPv6 one (mapped, compatible, NAT64, 6to4).
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = match ip.segments() {
        [0, 0, 0, 0, 0, 0 | 0xffff, hi, lo]
        | [0x64, 0xff9b, 0, 0, 0, 0, hi, lo]
        | [0x2002, hi, lo, ..] => (u32::from(hi) << 16) | u32::from(lo),
        _ => return None,
    };
    Some(Ipv4Addr::from(bits))
}

fn is_public_ip(ip: IpAddr) -> bool {
    let v6 = match ip {
        IpAddr::V4(v4) => return is_public_ipv4(v4),
        IpAddr::V6(v6) => v6,
    };
    if let Some(v4) = embedded_ipv4(v6) {
        return is_public_ipv4(v4);
    }
    // Global unicast (2000::/3) only, minus the documentation range.
    let segments = v6.segments();
    segments[0] & 0xe000 == 0x2000 && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
}

/// Whether a relay URL may be dialled; hostnames are checked again once resolved.
fn is_allowed_url(url: &Url) -> bool {
    url.scheme() == "wss"
        && match url.host() {
            Some(Host::Ipv4(ip)) => is_public_ipv4(ip),
            Some(Host::Ipv6(ip)) => is_public_ip(IpAddr::V6(ip)),
            Some(Host::Domain(_)) => true,
            None => false,
        }
}

fn is_allowed_relay(relay: &RelayUrl) -> bool {
    Url::parse(relay.as_str()).is_ok_and(|url| is_allowed_url(&url))
}

/// Relays from a zap request's `relays` tag that may be dialled, capped.
pub fn zap_relays(zap_request: &Event) -> Vec<RelayUrl> {
    zap_request
        .tags
        .iter()
        .filter_map(|t| match t.as_standardized() {
            Some(TagStandard::Relays(r)) => Some(r.clone()),
            _ => None,
        })
        .flatten()
        .filter(|r| {
            let allowed = is_allowed_relay(r);
            if !allowed {
                warn!("Ignoring disallowed relay {r}");
            }
            allowed
        })
        .take(MAX_NOSTR_RELAYS)
        .collect()
}

/// Nostr client that only connects to public `wss://` relays.
pub fn client(keys: nostr::Keys) -> nostr_sdk::Client {
    nostr_sdk::Client::builder()
        .signer(keys)
        .websocket_transport(PublicOnlyTransport)
        .build()
}

/// Number of relays that accepted a sent event; an error if none did.
pub fn accepted<T: Debug, E: Display>(result: Result<Output<T>, E>) -> anyhow::Result<usize> {
    let output = result.map_err(|e| anyhow::anyhow!("failed to send event: {e}"))?;
    if output.success.is_empty() {
        let failed: Vec<String> = output
            .failed
            .iter()
            .map(|(relay, reason)| format!("{relay}: {reason}"))
            .collect();
        anyhow::bail!("no relay accepted the event [{}]", failed.join("; "));
    }
    Ok(output.success.len())
}

/// Addresses in dial order: IPv6 first, then alternating families.
fn dial_order(addrs: &[SocketAddr]) -> VecDeque<SocketAddr> {
    let (v6, v4): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs.iter().partition(|a| a.is_ipv6());
    let (mut v6, mut v4) = (v6.into_iter(), v4.into_iter());
    let mut ordered = VecDeque::with_capacity(addrs.len());
    loop {
        let (a, b) = (v6.next(), v4.next());
        if a.is_none() && b.is_none() {
            return ordered;
        }
        ordered.extend(a.into_iter().chain(b));
    }
}

/// Connect to one of the given addresses with staggered parallel attempts (RFC 8305).
async fn connect_any<T, F, Fut>(addrs: &[SocketAddr], connect: F) -> io::Result<T>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut queue = dial_order(addrs);
    let mut attempts = FuturesUnordered::new();
    let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no address to connect to");
    loop {
        if attempts.is_empty() {
            match queue.pop_front() {
                Some(addr) => attempts.push(connect(addr)),
                None => return Err(last_err),
            }
        }
        // A failure or the delay elapsing starts the next address; pending attempts stay alive.
        tokio::select! {
            Some(result) = attempts.next() => match result {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = e,
            },
            () = tokio::time::sleep(HAPPY_EYEBALLS_DELAY), if !queue.is_empty() => {}
        }
        if let Some(addr) = queue.pop_front() {
            attempts.push(connect(addr));
        }
    }
}

fn refused(reason: &str) -> TransportError {
    TransportError::backend(io::Error::new(io::ErrorKind::PermissionDenied, reason))
}

/// Resolve the relay host once, check every address, and connect to those addresses only.
async fn dial(url: &Url) -> Result<WebSocket, TransportError> {
    if !is_allowed_url(url) {
        return Err(refused("relay URL not allowed"));
    }
    let host = url.host_str().ok_or_else(|| refused("relay has no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port_or_known_default().unwrap_or(443);

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(TransportError::backend)?
        .collect();
    if addrs.is_empty() || !addrs.iter().all(|a| is_public_ip(a.ip())) {
        return Err(refused("relay does not resolve to public addresses"));
    }

    let tcp = connect_any(&addrs, TcpStream::connect)
        .await
        .map_err(TransportError::backend)?;
    let (stream, _) = Box::pin(tokio_tungstenite::client_async_tls(url.as_str(), tcp))
        .await
        .map_err(TransportError::backend)?;
    Ok(WebSocket::Tokio(stream))
}

#[derive(Debug)]
struct PublicOnlyTransport;

impl WebSocketTransport for PublicOnlyTransport {
    fn support_ping(&self) -> bool {
        true
    }

    fn connect<'a>(
        &'a self,
        url: &'a Url,
        _mode: &'a ConnectionMode,
        timeout: Duration,
    ) -> BoxedFuture<'a, Result<(WebSocketSink, WebSocketStream), TransportError>> {
        Box::pin(async move {
            let socket = tokio::time::timeout(timeout, dial(url))
                .await
                .map_err(TransportError::backend)??;
            let (tx, rx) = socket.split();
            let sink: WebSocketSink = Box::new(TransportSink(tx));
            let stream: WebSocketStream = Box::pin(rx.map_err(TransportError::backend));
            Ok((sink, stream))
        })
    }
}

struct TransportSink(SplitSink<WebSocket, Message>);

impl Sink<Message> for TransportSink {
    type Error = TransportError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready_unpin(cx).map_err(TransportError::backend)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.0
            .start_send_unpin(item)
            .map_err(TransportError::backend)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_flush_unpin(cx).map_err(TransportError::backend)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_close_unpin(cx).map_err(TransportError::backend)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::{EventBuilder, Keys, Kind, Tag};

    fn allowed(url: &str) -> bool {
        RelayUrl::parse(url).is_ok_and(|r| is_allowed_relay(&r))
    }

    #[test]
    fn accepts_public_wss() {
        assert!(allowed("wss://relay.damus.io"));
        assert!(allowed("wss://relay.example.com:8443/path"));
        assert!(allowed("wss://8.8.8.8"));
        assert!(allowed("wss://[2606:4700:4700::1111]"));
    }

    #[test]
    fn rejects_other_schemes() {
        assert!(!allowed("ws://relay.damus.io"));
        assert!(!allowed("http://relay.damus.io"));
        assert!(!allowed("https://relay.damus.io"));
    }

    #[test]
    fn rejects_non_public_ip_hosts() {
        for host in [
            "127.0.0.1",
            "2130706433",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "[::]",
            "[::1]",
            "[fe80::1]",
            "[fc00::1]",
            "[fd12:3456::1]",
            "[ff02::1]",
            "[::ffff:10.0.0.1]",
            "[::ffff:169.254.169.254]",
            "[64:ff9b::7f00:1]",
            "[2002:a00:1::1]",
        ] {
            assert!(!allowed(&format!("wss://{host}")), "{host}");
        }
    }

    #[test]
    fn classifies_resolved_addresses() {
        for ip in [
            "1.1.1.1",
            "100.128.0.1",
            "2a00:1450:4001::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.31.255.255",
            "192.168.0.1",
            "169.254.169.254",
            "100.127.255.255",
            "198.18.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff0e::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.1",
            "2001:db8::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn zap_relays_drops_disallowed_and_caps() {
        let mut relays = vec![
            "ws://relay.example.com".to_string(),
            "wss://169.254.169.254".to_string(),
        ];
        relays.extend((0..12).map(|i| format!("wss://relay{i}.example.com")));
        let mut tag = vec!["relays".to_string()];
        tag.extend(relays);
        let event = EventBuilder::new(Kind::ZapRequest, "")
            .tag(Tag::parse(tag).unwrap())
            .sign_with_keys(&Keys::generate())
            .unwrap();

        let relays = zap_relays(&event);
        assert_eq!(relays.len(), MAX_NOSTR_RELAYS);
        assert_eq!(relays[0].as_str(), "wss://relay0.example.com");
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn unreachable() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionRefused, "refused")
    }

    #[tokio::test]
    async fn connect_any_falls_back_to_ipv4_when_ipv6_stalls() {
        let addrs = [addr("[2606:4700::1]:443"), addr("1.1.1.1:443")];
        let connected = connect_any(&addrs, |a| async move {
            if a.is_ipv6() {
                std::future::pending::<()>().await;
            }
            Ok(a)
        })
        .await
        .unwrap();
        assert_eq!(connected, addrs[1]);
    }

    #[tokio::test]
    async fn connect_any_prefers_ipv6_when_it_connects() {
        let addrs = [addr("1.1.1.1:443"), addr("[2606:4700::1]:443")];
        let connected = connect_any(&addrs, |a| async move { Ok(a) }).await.unwrap();
        assert_eq!(connected, addrs[1]);
    }

    #[tokio::test]
    async fn connect_any_tries_remaining_addresses() {
        let addrs = [
            addr("[2606:4700::1]:443"),
            addr("1.1.1.1:443"),
            addr("[2606:4700::2]:443"),
            addr("1.0.0.1:443"),
        ];
        let last = addrs[3];
        let connected = connect_any(&addrs, |a| async move {
            if a == last { Ok(a) } else { Err(unreachable()) }
        })
        .await
        .unwrap();
        assert_eq!(connected, last);

        let single_family = [addr("1.1.1.1:443"), addr("1.0.0.1:443")];
        let connected = connect_any(&single_family, |a| async move {
            if a == last { Ok(a) } else { Err(unreachable()) }
        })
        .await
        .unwrap();
        assert_eq!(connected, last);
    }

    /// Connect closure: `stalled` never complete, `failing` error, the rest succeed.
    async fn attempt(
        a: SocketAddr,
        stalled: &[SocketAddr],
        failing: &[SocketAddr],
    ) -> io::Result<SocketAddr> {
        if stalled.contains(&a) {
            std::future::pending::<()>().await;
        }
        if failing.contains(&a) {
            return Err(unreachable());
        }
        Ok(a)
    }

    #[tokio::test(start_paused = true)]
    async fn connect_any_reaches_later_ipv4_while_ipv6_stalls() {
        let (v6, v4_bad, v4_good) = (
            addr("[2606:4700::1]:443"),
            addr("1.1.1.1:443"),
            addr("1.0.0.1:443"),
        );
        let (stalled, failing) = ([v6], [v4_bad]);
        let connected = connect_any(&[v6, v4_bad, v4_good], |a| attempt(a, &stalled, &failing))
            .await
            .unwrap();
        assert_eq!(connected, v4_good);
    }

    #[tokio::test(start_paused = true)]
    async fn connect_any_reaches_later_ipv6_while_ipv4_stalls() {
        let (v6_bad, v6_good, v4) = (
            addr("[2606:4700::1]:443"),
            addr("[2606:4700::2]:443"),
            addr("1.1.1.1:443"),
        );
        let (stalled, failing) = ([v4], [v6_bad]);
        let connected = connect_any(&[v4, v6_bad, v6_good], |a| attempt(a, &stalled, &failing))
            .await
            .unwrap();
        assert_eq!(connected, v6_good);
    }

    #[tokio::test(start_paused = true)]
    async fn connect_any_staggers_past_stalled_addresses() {
        let addrs = [
            addr("1.1.1.1:443"),
            addr("1.0.0.1:443"),
            addr("8.8.8.8:443"),
        ];
        let started = tokio::time::Instant::now();
        let connected = connect_any(&addrs, |a| attempt(a, &addrs[..2], &[]))
            .await
            .unwrap();
        assert_eq!(connected, addrs[2]);
        assert_eq!(started.elapsed(), HAPPY_EYEBALLS_DELAY * 2);
    }

    #[test]
    fn dial_order_alternates_families_ipv6_first() {
        let (v4a, v4b, v4c, v6a) = (
            addr("1.1.1.1:443"),
            addr("1.0.0.1:443"),
            addr("8.8.8.8:443"),
            addr("[2606:4700::1]:443"),
        );
        assert_eq!(dial_order(&[v4a, v4b, v6a, v4c]), [v6a, v4a, v4b, v4c]);
    }

    #[tokio::test]
    async fn connect_any_fails_when_every_address_fails() {
        let addrs = [addr("[2606:4700::1]:443"), addr("1.1.1.1:443")];
        let result: io::Result<SocketAddr> =
            connect_any(&addrs, |_| async { Err(unreachable()) }).await;
        assert!(result.is_err());
        let result: io::Result<SocketAddr> = connect_any(&[], |a| async move { Ok(a) }).await;
        assert!(result.is_err());
    }

    #[test]
    fn accepted_requires_a_successful_relay() {
        let relay = RelayUrl::parse("wss://relay.example.com").unwrap();

        let mut output = Output::<()>::default();
        output.failed.insert(relay.clone(), "timeout".to_string());
        let err = accepted(Ok::<_, io::Error>(output))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("relay.example.com") && err.contains("timeout"),
            "{err}"
        );

        assert!(accepted(Ok::<_, io::Error>(Output::<()>::default())).is_err());
        assert!(accepted(Err::<Output<()>, _>(unreachable())).is_err());

        let mut output = Output::<()>::default();
        output.success.insert(relay);
        assert_eq!(accepted(Ok::<_, io::Error>(output)).unwrap(), 1);
    }

    #[tokio::test]
    async fn dial_refuses_non_public_hosts() {
        for url in [
            "wss://localhost:1",
            "wss://127.0.0.1:1",
            "ws://relay.example.com",
        ] {
            assert!(dial(&Url::parse(url).unwrap()).await.is_err(), "{url}");
        }
    }
}
