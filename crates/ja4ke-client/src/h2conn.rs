//! HTTP/2 connections whose SETTINGS, WINDOW_UPDATE, PRIORITY frames,
//! pseudo-header order and HEADERS priority follow the profile.

use bytes::Bytes;
use http2::client::{Builder, SendRequest};
use http2::frame::{
    ExperimentalSettings, Priorities, Priority, PseudoId, PseudoOrder, Setting, SettingId,
    SettingsOrder, StreamDependency, StreamId,
};
use ja4ke_core::Http2Profile;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::body::ChunkSender;
use crate::error::{ClientError, Result};

/// HTTP/2's default connection window, which WINDOW_UPDATE increments add to.
const DEFAULT_WINDOW: u32 = 65_535;

/// An http2 client builder configured to send exactly the profile's frames.
pub fn builder(profile: Option<&Http2Profile>) -> Result<Builder> {
    let mut b = Builder::new();
    let Some(p) = profile else { return Ok(b) };

    let mut order = SettingsOrder::builder();
    let mut experimental = ExperimentalSettings::builder();
    let mut has_experimental = false;
    for &(id, value) in &p.settings {
        match id {
            1 => drop(b.header_table_size(value)),
            2 => drop(b.enable_push(value != 0)),
            3 => drop(b.max_concurrent_streams(value)),
            4 => drop(b.initial_window_size(value)),
            5 => drop(b.max_frame_size(value)),
            6 => drop(b.max_header_list_size(value)),
            8 => drop(b.enable_connect_protocol(value != 0)),
            9 => drop(b.no_rfc7540_priorities(value != 0)),
            _ => {
                let setting = Setting::from_id(id, value).ok_or_else(|| {
                    ClientError::Protocol(format!("HTTP/2 setting {id:#06x} not allowed"))
                })?;
                experimental = experimental.push(setting);
                has_experimental = true;
            }
        }
        order = order.push(SettingId::from(id));
    }
    b.settings_order(order.build());
    if has_experimental {
        b.experimental_settings(experimental.build());
    }
    if p.window_update > 0 {
        b.initial_connection_window_size(DEFAULT_WINDOW + p.window_update);
    }

    let mut pseudo = PseudoOrder::builder();
    for name in &p.pseudo_header_order {
        pseudo = pseudo.push(match name.as_str() {
            ":method" => PseudoId::Method,
            ":scheme" => PseudoId::Scheme,
            ":authority" => PseudoId::Authority,
            ":path" => PseudoId::Path,
            ":protocol" => PseudoId::Protocol,
            other => {
                return Err(ClientError::Protocol(format!(
                    "unknown pseudo-header {other}"
                )))
            }
        });
    }
    b.headers_pseudo_order(pseudo.build());

    if let Some(prio) = p.headers_priority {
        b.headers_stream_dependency(dependency(prio.depends_on, prio.weight, prio.exclusive));
    }
    if !p.priority_frames.is_empty() {
        let mut frames = Priorities::builder();
        for f in &p.priority_frames {
            frames = frames.push(Priority::new(
                StreamId::from(f.stream_id),
                dependency(f.depends_on, f.weight, f.exclusive),
            ));
        }
        b.priorities(frames.build());
    }
    Ok(b)
}

/// Profiles store weights as 1-256; the wire carries weight - 1.
fn dependency(depends_on: u32, weight: u16, exclusive: bool) -> StreamDependency {
    StreamDependency::new(
        StreamId::from(depends_on),
        weight.clamp(1, 256).saturating_sub(1) as u8,
        exclusive,
    )
}

/// Starts an HTTP/2 connection over `io` and runs it in the background.
pub async fn handshake<S>(profile: Option<&Http2Profile>, io: S) -> Result<SendRequest<Bytes>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = builder(profile)?.handshake::<_, Bytes>(io).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

/// Sends one request; the response body is forwarded to `tx` by a background
/// task. Dropping the receiver cancels the stream (RST_STREAM), as a browser
/// does when a download is aborted.
pub async fn send(
    sender: &SendRequest<Bytes>,
    request: http::Request<()>,
    body: Option<Bytes>,
    tx: ChunkSender,
) -> Result<http::response::Parts> {
    let mut sender = sender.clone().ready().await?;
    let end_of_stream = body.as_ref().is_none_or(|b| b.is_empty());
    let (response, mut stream) = sender.send_request(request, end_of_stream)?;
    if let Some(body) = body.filter(|b| !b.is_empty()) {
        stream.send_data(body, true)?;
    }
    let (parts, mut recv) = response.await?.into_parts();
    tokio::spawn(async move {
        while let Some(chunk) = recv.data().await {
            match chunk {
                Ok(chunk) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    if tx.send(Ok(chunk)).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e.into())).await;
                    return;
                }
            }
        }
    });
    Ok(parts)
}
