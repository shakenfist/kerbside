//! The transcoding display channel end to end, between a fake backend that
//! emits canned display messages and a fake client that reads what the
//! transcoder sends with ryll's readers and decoders.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use shakenfist_spice_protocol::constants::{capabilities, image_compression};
use shakenfist_spice_protocol::link::SpiceStream;
use shakenfist_spice_protocol::messages::{
    make_message, DisplayInit, DisplayMonitorsConfig, DrawCopy, PreferredCompression,
    ReceiveBuffer, ReceivedMessage, SetAck, SurfaceCreate, SurfaceDestroy, WireType,
};
use shakenfist_spice_protocol::{display_client, display_server, ChannelType, ImageType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::Sleep;
use tokio_util::sync::CancellationToken;

use super::geometry::{Rectangle, Size};
use super::updates::test_support::{started, Client, Desktop, LZ4};
use super::updates::{Draw, Encoding, UpdateEncoder};
use super::*;
use crate::limits::PreauthLimiter;
use crate::policy::FirewallPolicy;
use crate::rpc::KerbsideRpc;
use crate::session::{SessionRegistry, SharedState};

/// A bound on every test, so a hang fails rather than stalls.
const TEST_TIMEOUT: Duration = Duration::from_secs(30);

/// 4 x 3 tiles, the last column and row partial.
const SIZE: Size = Size {
    width: 228,
    height: 136,
};

/// A connected loopback pair: (accepted side, dialled side).
async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dial = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (accepted, _) = listener.accept().await.unwrap();
    (accepted, dial.await.unwrap())
}

/// Shared state whose control service is never reached: no test here
/// records a firewall verdict, so no audit event is sent.
fn state(options: Option<Options>) -> SharedState {
    SharedState {
        rpc: KerbsideRpc::connect(Path::new("/nonexistent/kerbside-transcode-test.sock")),
        node_name: "test-node".to_string(),
        sessions: Arc::new(SessionRegistry::default()),
        preauth: PreauthLimiter::new(1, 1),
        session_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        backend_rcvbuf_bytes: 0,
        transcode: options.map(Arc::new),
    }
}

fn options(pacing: PacingMode) -> Options {
    Options {
        jpeg_quality: JpegQuality::new(85),
        lossless_delay: Duration::from_millis(500),
        notsent_lowat: 65536,
        pacing,
        start_transcoded: true,
        switch_after: None,
    }
}

/// A client advertising LZ4 and MONITORS_CONFIG, as spice-gtk does.
fn client_caps() -> ClientCaps {
    ClientCaps {
        common: vec![
            capabilities::AUTH_SELECTION | capabilities::AUTH_SPICE | capabilities::MINI_HEADER,
        ],
        channel: vec![
            capabilities::DISPLAY_LZ4_COMPRESSION | capabilities::DISPLAY_MONITORS_CONFIG,
        ],
    }
}

/// Read the next whole message from `stream`.
async fn next_message(
    stream: &mut TcpStream,
    buffer: &mut ReceiveBuffer,
) -> Option<ReceivedMessage> {
    loop {
        if let Some(message) = buffer.take_message(64 * 1024 * 1024).unwrap() {
            return Some(message);
        }
        let mut chunk = vec![0; 64 * 1024];
        let n = stream.read(&mut chunk).await.unwrap();
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
}

/// A `SURFACE_CREATE` for the primary surface of `size`.
fn surface_create(size: Size) -> Vec<u8> {
    message(
        display_server::SURFACE_CREATE,
        &SurfaceCreate {
            surface_id: 0,
            width: size.width,
            height: size.height,
            format: shakenfist_spice_protocol::constants::surface_fmt::FMT_32_XRGB,
            flags: SURFACE_FLAGS_PRIMARY,
        },
    )
}

/// What the fake backend sends once the client has seen the first picture.
enum Next {
    /// Draws of the tiles this desktop differs in from the first.
    Change(Desktop),
    /// `SURFACE_DESTROY` for the primary surface, then `SURFACE_CREATE` at
    /// this desktop's size and all of it drawn: a guest resize.
    Resize(Desktop),
}

/// The fake backend: check the renderer's start-up messages, then send the
/// primary surface and `desktop` drawn on it in LZ4 (and, if `rop3`, a draw
/// the renderer cannot draw), then, once `go` fires, `next`. It holds the
/// channel open until the test ends.
async fn fake_backend(
    mut stream: TcpStream,
    desktop: Desktop,
    next: Next,
    rop3: bool,
    go: oneshot::Receiver<()>,
) {
    let mut buffer = ReceiveBuffer::new();
    // The renderer sends INIT, then asks for LZ4, then its codec order.
    let init = next_message(&mut stream, &mut buffer).await.unwrap();
    assert_eq!(init.header.message_type, display_client::INIT);
    DisplayInit::decode(init.payload()).expect("the renderer's INIT parses");
    let preferred = next_message(&mut stream, &mut buffer).await.unwrap();
    assert_eq!(
        preferred.header.message_type,
        display_client::PREFERRED_COMPRESSION
    );
    assert_eq!(
        PreferredCompression::decode(preferred.payload())
            .unwrap()
            .image_compression,
        image_compression::LZ4,
        "the backend is asked for LZ4"
    );

    let mut out = surface_create(desktop.size);
    let (mut encoder, _) = started(&desktop);
    let mut first = UpdateEncoder::new();
    for draw in first.update(&desktop.capture_all(), LZ4).unwrap().draws {
        out.extend(make_message(display_server::DRAW_COPY, &draw.body));
    }
    if rop3 {
        // A draw the renderer cannot draw: counted, and otherwise ignored.
        out.extend(make_message(display_server::DRAW_ROP3, &[0; 40]));
    }
    out.extend(make_message(display_server::MARK, &[]));
    stream.write_all(&out).await.unwrap();

    // The client has seen the first picture before it changes.
    if go.await.is_err() {
        return;
    }
    let mut out = Vec::new();
    match next {
        Next::Change(changed) => {
            for draw in encoder.update(&changed.capture_all(), LZ4).unwrap().draws {
                out.extend(make_message(display_server::DRAW_COPY, &draw.body));
            }
        }
        Next::Resize(resized) => {
            out.extend(message(
                display_server::SURFACE_DESTROY,
                &SurfaceDestroy { surface_id: 0 },
            ));
            out.extend(surface_create(resized.size));
            let mut fresh = UpdateEncoder::new();
            for draw in fresh.update(&resized.capture_all(), LZ4).unwrap().draws {
                out.extend(make_message(display_server::DRAW_COPY, &draw.body));
            }
        }
    }
    out.extend(make_message(display_server::MARK, &[]));
    stream.write_all(&out).await.unwrap();

    // Hold the channel open until the test is done with it.
    let mut sink = Vec::new();
    let _ = stream.read_to_end(&mut sink).await;
}

/// A `DRAW_COPY` body the transcoder sent, as the pipeline's `Draw`, so that
/// the shared test client can check and apply it.
fn draw_of(body: &[u8]) -> Draw {
    let decoded = DrawCopy::decode(body).expect("a DRAW_COPY that ryll's reader parses");
    let bbox = decoded.base.bbox;
    let image = decoded.src_bitmap.expect("the draw has an image");
    let encoding = match ImageType::from_u8(image.descriptor.image_type) {
        Some(ImageType::Lz4) => Encoding::Lz4,
        Some(ImageType::Jpeg) => Encoding::Jpeg,
        Some(ImageType::Pixmap) => Encoding::Bitmap,
        other => panic!("unexpected image type {other:?}"),
    };
    Draw {
        rect: Rectangle::new(
            bbox.left as u32,
            bbox.top as u32,
            (bbox.right - bbox.left) as u32,
            (bbox.bottom - bbox.top) as u32,
        ),
        encoding,
        body: body.to_vec(),
    }
}

/// What the fake client has seen.
#[derive(Default)]
struct Seen {
    surface_creates: usize,
    monitors_configs: usize,
    marks: usize,
    /// The rectangles of the draws after the first picture was complete.
    later_draws: Vec<Rectangle>,
}

/// Read the transcoder's messages, checking each with ryll's readers and
/// applying its draws to `client`, until `client` shows `want` at a `MARK`.
async fn read_until_shows(
    stream: &mut TcpStream,
    buffer: &mut ReceiveBuffer,
    client: &mut Client,
    want: &Desktop,
    seen: &mut Seen,
    record_draws: bool,
) {
    loop {
        let message = next_message(stream, buffer)
            .await
            .expect("the transcoder closed the client leg early");
        match message.header.message_type {
            display_server::SURFACE_CREATE => {
                let create = SurfaceCreate::decode(message.payload()).unwrap();
                assert_eq!(
                    (create.width, create.height),
                    (want.size.width, want.size.height)
                );
                assert_eq!(create.surface_id, 0);
                assert_eq!(create.flags & SURFACE_FLAGS_PRIMARY, SURFACE_FLAGS_PRIMARY);
                seen.surface_creates += 1;
            }
            display_server::DRAW_COPY => {
                let draw = draw_of(message.payload());
                if record_draws {
                    seen.later_draws.push(draw.rect);
                }
                client.apply(&draw);
            }
            display_server::MONITORS_CONFIG => {
                let config = DisplayMonitorsConfig::decode(message.payload()).unwrap();
                assert_eq!(config.heads.len(), 1);
                assert_eq!(
                    (config.heads[0].width, config.heads[0].height),
                    (want.size.width, want.size.height)
                );
                seen.monitors_configs += 1;
            }
            display_server::MARK => {
                seen.marks += 1;
                if client.worst_difference(want) == 0 {
                    return;
                }
            }
            other => panic!("unexpected display message {other}"),
        }
    }
}

#[tokio::test]
async fn the_client_is_sent_the_backend_s_surface_and_then_only_what_changed() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let desktop = Desktop::pattern(SIZE);
        let mut changed = desktop.clone();
        changed.flip(70, 70);

        let (backend_far, backend_near) = pair().await;
        let (client_far, mut client_near) = pair().await;
        let (go, ready) = oneshot::channel();
        let backend = tokio::spawn(fake_backend(
            backend_far,
            desktop.clone(),
            Next::Change(changed.clone()),
            true,
            ready,
        ));
        let rop3_before = crate::metrics::transcode_unsupported("draw_rop3");

        let state = state(None);
        let options = options(PacingMode::Socket);
        let caps = client_caps();
        let transcoder = async {
            run(
                &state,
                Arc::new(FirewallPolicy::default()),
                SpiceStream::Plain(client_far),
                SpiceStream::Plain(backend_near),
                &caps,
                "test-transcode",
                &pb::Target::default(),
                CancellationToken::new(),
                &options,
            )
            .await
        };

        let client = async {
            let mut init = Vec::new();
            DisplayInit {
                cache_id: 1,
                cache_size: 20 * 1024 * 1024,
                glz_dict_id: 1,
                glz_dict_window: 3 * 1024 * 1024,
            }
            .write(&mut init);
            client_near
                .write_all(&make_message(display_client::INIT, &init))
                .await
                .unwrap();

            let mut buffer = ReceiveBuffer::new();
            let mut client = Client::new(SIZE);
            let mut seen = Seen::default();
            read_until_shows(
                &mut client_near,
                &mut buffer,
                &mut client,
                &desktop,
                &mut seen,
                false,
            )
            .await;
            assert_eq!(seen.surface_creates, 1, "one surface");
            assert_eq!(seen.monitors_configs, 1, "the client has MONITORS_CONFIG");
            go.send(()).unwrap();

            read_until_shows(
                &mut client_near,
                &mut buffer,
                &mut client,
                &changed,
                &mut seen,
                true,
            )
            .await;
            assert_eq!(
                seen.later_draws,
                vec![Rectangle::new(64, 64, 64, 64)],
                "only the changed tile is sent again"
            );
            assert_eq!(seen.surface_creates, 1, "no new surface for a change");
            // Closing the client ends the transcoder.
            drop(client_near);
        };

        let (result, ()) = tokio::join!(transcoder, client);
        result.expect("the transcoder returns Ok however it ends");
        backend.abort();
        assert_eq!(
            crate::metrics::transcode_unsupported("draw_rop3"),
            rop3_before + 1,
            "the ROP3 draw was counted"
        );
    })
    .await
    .expect("the test timed out");
}

/// Send the client's `DISPLAY_INIT` on `stream`.
async fn send_init(stream: &mut TcpStream) {
    let mut init = Vec::new();
    DisplayInit {
        cache_id: 1,
        cache_size: 20 * 1024 * 1024,
        glz_dict_id: 1,
        glz_dict_window: 3 * 1024 * 1024,
    }
    .write(&mut init);
    stream
        .write_all(&make_message(display_client::INIT, &init))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_backend_resize_replaces_the_client_s_surface() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let desktop = Desktop::pattern(SIZE);
        // Not a whole number of tiles either way, and larger than before.
        let resized_size = Size {
            width: 300,
            height: 200,
        };
        let resized = Desktop::pattern(resized_size);

        let (backend_far, backend_near) = pair().await;
        let (client_far, mut client_near) = pair().await;
        let (go, ready) = oneshot::channel();
        let backend = tokio::spawn(fake_backend(
            backend_far,
            desktop.clone(),
            Next::Resize(resized.clone()),
            false,
            ready,
        ));

        let state = state(None);
        let options = options(PacingMode::Socket);
        let caps = client_caps();
        let target = pb::Target::default();
        let transcoder = run(
            &state,
            Arc::new(FirewallPolicy::default()),
            SpiceStream::Plain(client_far),
            SpiceStream::Plain(backend_near),
            &caps,
            "test-transcode-resize",
            &target,
            CancellationToken::new(),
            &options,
        );

        let client = async {
            send_init(&mut client_near).await;
            let mut buffer = ReceiveBuffer::new();
            let mut first = Client::new(SIZE);
            let mut seen = Seen::default();
            read_until_shows(
                &mut client_near,
                &mut buffer,
                &mut first,
                &desktop,
                &mut seen,
                false,
            )
            .await;
            go.send(()).unwrap();

            // The old surface goes, then the new one comes at the new size.
            let destroy = next_message(&mut client_near, &mut buffer).await.unwrap();
            assert_eq!(
                destroy.header.message_type,
                display_server::SURFACE_DESTROY,
                "a resize first destroys the client's surface"
            );
            assert_eq!(
                SurfaceDestroy::decode(destroy.payload())
                    .unwrap()
                    .surface_id,
                0
            );
            let create = next_message(&mut client_near, &mut buffer).await.unwrap();
            assert_eq!(create.header.message_type, display_server::SURFACE_CREATE);
            let create = SurfaceCreate::decode(create.payload()).unwrap();
            assert_eq!(
                (create.surface_id, create.width, create.height),
                (0, resized_size.width, resized_size.height)
            );
            assert_eq!(create.flags & SURFACE_FLAGS_PRIMARY, SURFACE_FLAGS_PRIMARY);

            // Then the start sequence: all of it drawn losslessly, then
            // MONITORS_CONFIG at the new size, then MARK.
            let mut client = Client::new(resized_size);
            let mut covered = 0u64;
            let mut monitors_configs = 0;
            let mut before_mark = None;
            loop {
                let message = next_message(&mut client_near, &mut buffer)
                    .await
                    .expect("the transcoder closed the client leg early");
                match message.header.message_type {
                    display_server::DRAW_COPY => {
                        let draw = draw_of(message.payload());
                        assert!(!draw.is_lossy(), "the start sequence is lossless");
                        covered += u64::from(draw.rect.width) * u64::from(draw.rect.height);
                        client.apply(&draw);
                    }
                    display_server::MONITORS_CONFIG => {
                        let config = DisplayMonitorsConfig::decode(message.payload()).unwrap();
                        assert_eq!(config.heads.len(), 1);
                        assert_eq!(
                            (config.heads[0].width, config.heads[0].height),
                            (resized_size.width, resized_size.height)
                        );
                        monitors_configs += 1;
                    }
                    display_server::MARK => break,
                    other => panic!("unexpected display message {other}"),
                }
                before_mark = Some(message.header.message_type);
            }
            assert_eq!(
                covered,
                u64::from(resized_size.width) * u64::from(resized_size.height),
                "the start sequence draws the whole new surface"
            );
            assert_eq!(monitors_configs, 1, "the client has MONITORS_CONFIG");
            assert_eq!(
                before_mark,
                Some(display_server::MONITORS_CONFIG),
                "MONITORS_CONFIG comes last before MARK"
            );
            client.assert_shows(&resized);
            drop(client_near);
        };

        let (result, ()) = tokio::join!(transcoder, client);
        result.expect("the transcoder returns Ok however it ends");
        backend.abort();
    })
    .await
    .expect("the test timed out");
}

#[tokio::test]
async fn ack_pacing_sends_set_ack_and_waits_for_acks() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let desktop = Desktop::pattern(SIZE);
        let (backend_far, backend_near) = pair().await;
        let (client_far, mut client_near) = pair().await;
        let (_go, ready) = oneshot::channel();
        let backend = tokio::spawn(fake_backend(
            backend_far,
            desktop.clone(),
            Next::Change(desktop.clone()),
            false,
            ready,
        ));

        let state = state(None);
        let options = options(PacingMode::AckWindow(1));
        let caps = client_caps();
        let cancel = CancellationToken::new();
        let target = pb::Target::default();
        let transcoder = run(
            &state,
            Arc::new(FirewallPolicy::default()),
            SpiceStream::Plain(client_far),
            SpiceStream::Plain(backend_near),
            &caps,
            "test-transcode-ack",
            &target,
            cancel.clone(),
            &options,
        );

        let client = async {
            let mut buffer = ReceiveBuffer::new();
            let first = next_message(&mut client_near, &mut buffer).await.unwrap();
            assert_eq!(first.header.message_type, display_server::SET_ACK);
            let set_ack = SetAck::decode(first.payload()).unwrap();
            assert_eq!(set_ack.window, 1);

            let mut init = Vec::new();
            DisplayInit {
                cache_id: 1,
                cache_size: 0,
                glz_dict_id: 1,
                glz_dict_window: 0,
            }
            .write(&mut init);
            client_near
                .write_all(&make_message(display_client::INIT, &init))
                .await
                .unwrap();

            // A window of 1 lets 2W + 1 = 3 messages out before an ACK, and
            // SET_ACK was the first of them.
            for _ in 0..2 {
                next_message(&mut client_near, &mut buffer).await.unwrap();
            }
            let stalled = tokio::time::timeout(
                Duration::from_millis(500),
                next_message(&mut client_near, &mut buffer),
            )
            .await;
            assert!(stalled.is_err(), "nothing more is sent before an ACK");

            client_near
                .write_all(&make_message(display_client::ACK, &[]))
                .await
                .unwrap();
            let resumed = tokio::time::timeout(
                Duration::from_secs(5),
                next_message(&mut client_near, &mut buffer),
            )
            .await
            .expect("an ACK lets the transcoder send again");
            assert!(resumed.is_some());
            cancel.cancel();
        };

        let (result, ()) = tokio::join!(transcoder, client);
        result.expect("the transcoder returns Ok however it ends");
        backend.abort();
    })
    .await
    .expect("the test timed out");
}

#[tokio::test]
async fn only_the_first_display_channel_is_transcoded() {
    let off = state(None);
    assert!(choose(&off, ChannelType::Display, 0, "test").is_none());

    let on = state(Some(options(PacingMode::Socket)));
    assert!(choose(&on, ChannelType::Display, 0, "test").is_some());
    assert!(
        choose(&on, ChannelType::Display, 1, "test").is_none(),
        "a second display is relayed"
    );
    assert!(choose(&on, ChannelType::Main, 0, "test").is_none());
    assert!(choose(&on, ChannelType::Cursor, 0, "test").is_none());
}

#[test]
fn the_backend_is_dialled_for_the_renderer_not_the_client() {
    let caps = BACKEND_DISPLAY_CAPS[0];
    // Lossless draws, no streams.
    assert_ne!(caps & capabilities::DISPLAY_LZ4_COMPRESSION, 0);
    assert_ne!(caps & capabilities::DISPLAY_PREF_COMPRESSION, 0);
    assert_ne!(caps & capabilities::DISPLAY_MULTI_CODEC, 0);
    for absent in [
        capabilities::DISPLAY_CODEC_MJPEG,
        capabilities::DISPLAY_CODEC_H264,
        capabilities::DISPLAY_STREAM_REPORT,
        capabilities::DISPLAY_SIZED_STREAM,
        capabilities::DISPLAY_COMPOSITE,
        capabilities::DISPLAY_A8_SURFACE,
    ] {
        assert_eq!(caps & absent, 0, "{absent:#x} must not be advertised");
    }
    // No bit outside the first word's known ones: CODEC_VP8 (10), CODEC_VP9
    // (13), CODEC_H265 (14) and GL_SCANOUT (7) are all absent.
    for bit in [7, 10, 13, 14] {
        assert_eq!(caps & (1 << bit), 0);
    }
}

/// A policy that gives `verdict` for messages of type `msg_type` and
/// forwards the rest.
struct VerdictFor {
    msg_type: u16,
    verdict: Verdict,
}

impl Policy for VerdictFor {
    fn inspect(
        &mut self,
        _: Direction,
        _: ChannelType,
        header: &MessageHeader,
        _: &[u8],
    ) -> Verdict {
        if header.message_type == self.msg_type {
            self.verdict
        } else {
            Verdict::Forward
        }
    }
}

/// The message types `read_client` passed on, once it has ended.
async fn forwarded(mut messages: mpsc::Receiver<ClientMessage>) -> Vec<u16> {
    let mut types = Vec::new();
    while let Some(message) = messages.recv().await {
        types.push(message.msg_type);
    }
    types
}

#[tokio::test]
async fn the_client_reader_swallows_what_the_policy_drops() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let (mut far, near) = tokio::io::duplex(64 * 1024);
        let mut wire = make_message(display_client::ACK, &[]);
        wire.extend(make_message(display_client::INIT, &[0; 14]));
        wire.extend(make_message(display_client::ACK, &[]));
        far.write_all(&wire).await.unwrap();
        drop(far);

        let (tx, rx) = mpsc::channel(8);
        let policy = VerdictFor {
            msg_type: display_client::ACK,
            verdict: Verdict::Drop,
        };
        read_client(near, policy, tx, "test-drop")
            .await
            .expect("the client closing ends the reader with Ok");
        assert_eq!(
            forwarded(rx).await,
            vec![display_client::INIT],
            "dropped messages are swallowed and the rest pass"
        );
    })
    .await
    .expect("the test timed out");
}

#[tokio::test]
async fn a_terminate_verdict_ends_the_client_reader() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        // The client stays connected: only the verdict can end the reader.
        let (mut far, near) = tokio::io::duplex(64 * 1024);
        let mut wire = make_message(display_client::INIT, &[0; 14]);
        wire.extend(make_message(display_client::PREFERRED_COMPRESSION, &[1]));
        wire.extend(make_message(display_client::INIT, &[0; 14]));
        far.write_all(&wire).await.unwrap();

        let (tx, rx) = mpsc::channel(8);
        let policy = VerdictFor {
            msg_type: display_client::PREFERRED_COMPRESSION,
            verdict: Verdict::Terminate,
        };
        read_client(near, policy, tx, "test-terminate")
            .await
            .expect("a Terminate verdict ends the reader with Ok");
        assert_eq!(
            forwarded(rx).await,
            vec![display_client::INIT],
            "nothing after the terminating message is passed on"
        );
        drop(far);
    })
    .await
    .expect("the test timed out");
}

/// A client that has stopped reading: no write ever completes.
struct StalledWriter;

impl AsyncWrite for StalledWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        _: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A client on a very slow link: it takes one byte each `gap`.
struct TrickleWriter {
    gap: Duration,
    sleep: Pin<Box<Sleep>>,
    written: Vec<u8>,
}

impl TrickleWriter {
    fn new(gap: Duration) -> Self {
        Self {
            gap,
            sleep: Box::pin(tokio::time::sleep(gap)),
            written: Vec::new(),
        }
    }
}

impl AsyncWrite for TrickleWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.sleep.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        let next = Instant::now() + self.gap;
        self.sleep.as_mut().reset(next);
        self.written.push(buf[0]);
        Poll::Ready(Ok(1))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_that_stops_reading_ends_the_channel() {
    // With the clock paused, tokio jumps to the stall deadline once the
    // writer is the only thing left waiting, so this takes no real time. The
    // outer bound is what a missing stall timeout would hit.
    let (frame_tx, frame_rx) = mpsc::channel(1);
    let (done_tx, mut done_rx) = mpsc::channel(1);
    frame_tx
        .send(vec![make_message(display_server::MARK, &[])])
        .await
        .unwrap();
    let started = Instant::now();
    let writer = write_client(
        StalledWriter,
        frame_rx,
        done_tx,
        Arc::new(Pacer::new(PacingMode::Socket)),
        "test-stalled",
    );
    tokio::time::timeout(STALLED_WRITE_TIMEOUT * 2, writer)
        .await
        .expect("a stalled write must end the writer, not hang it")
        .expect("a stalled client ends the writer with Ok");
    assert!(started.elapsed() >= STALLED_WRITE_TIMEOUT);
    assert!(done_rx.try_recv().is_err(), "the frame was never finished");
    // Held until now, so that only the stall could have ended the writer.
    drop(frame_tx);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_stops_acking_ends_the_channel() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    let (done_tx, _done_rx) = mpsc::channel(1);
    let pacer = Arc::new(Pacer::new(PacingMode::AckWindow(1)));
    for _ in 0..3 {
        pacer.sent();
    }
    frame_tx
        .send(vec![make_message(display_server::MARK, &[])])
        .await
        .unwrap();
    let writer = write_client(tokio::io::sink(), frame_rx, done_tx, pacer, "test-no-acks");
    tokio::time::timeout(STALLED_WRITE_TIMEOUT * 2, writer)
        .await
        .expect("waiting for an ACK that never comes must end the writer")
        .expect("a client that stops ACKing ends the writer with Ok");
    drop(frame_tx);
}

#[tokio::test(start_paused = true)]
async fn a_slow_client_that_keeps_reading_is_not_a_stall() {
    // Each byte takes half the stall timeout, so the frame takes several
    // times the timeout in all, but every write makes progress.
    let (frame_tx, frame_rx) = mpsc::channel(1);
    let (done_tx, mut done_rx) = mpsc::channel(1);
    let mark = make_message(display_server::MARK, &[]);
    frame_tx.send(vec![mark.clone()]).await.unwrap();
    let mut trickle = TrickleWriter::new(STALLED_WRITE_TIMEOUT / 2);
    let writer = write_client(
        &mut trickle,
        frame_rx,
        done_tx,
        Arc::new(Pacer::new(PacingMode::Socket)),
        "test-slow",
    );
    let check = async {
        done_rx.recv().await.expect("the frame is finished");
        drop(frame_tx);
    };
    let (result, ()) = tokio::time::timeout(STALLED_WRITE_TIMEOUT * 10, async {
        tokio::join!(writer, check)
    })
    .await
    .expect("the slow writer finishes");
    result.expect("the writer ends with Ok once the display stops");
    assert_eq!(trickle.written, mark);
}

/// What a fake spice-server does with one dial of a switching channel.
enum Dialled {
    /// Close at once, as spice-server does to a display channel it refuses
    /// because the session's previous one is still closing.
    Refuse,
    /// Send the primary surface with all of the desktop drawn on it in LZ4,
    /// then report every message received until the proxy closes the
    /// channel.
    Serve(Desktop),
}

/// The messages one served dial received, as (type, body).
type Received = Vec<(u16, Vec<u8>)>;

/// The primary surface of `desktop`, all of it drawn in LZ4, and `MARK`: what
/// spice-server sends a display channel when it starts.
fn picture(desktop: &Desktop) -> Vec<u8> {
    let mut out = surface_create(desktop.size);
    let mut encoder = UpdateEncoder::new();
    for draw in encoder.update(&desktop.capture_all(), LZ4).unwrap().draws {
        out.extend(make_message(display_server::DRAW_COPY, &draw.body));
    }
    out.extend(make_message(display_server::MARK, &[]));
    out
}

/// A fake spice-server that answers each dial with the next step of
/// `script`, and reports what each served dial received on `received`, in
/// the order the dials were served.
async fn fake_server(
    listener: TcpListener,
    script: Vec<Dialled>,
    received: mpsc::UnboundedSender<(usize, Received)>,
) {
    for (dial, step) in script.into_iter().enumerate() {
        let (mut stream, _) = listener.accept().await.unwrap();
        let Dialled::Serve(desktop) = step else {
            drop(stream);
            continue;
        };
        let received = received.clone();
        tokio::spawn(async move {
            stream.write_all(&picture(&desktop)).await.unwrap();
            let mut buffer = ReceiveBuffer::new();
            let mut messages = Vec::new();
            while let Some(message) = next_message(&mut stream, &mut buffer).await {
                messages.push((message.header.message_type, message.payload().to_vec()));
            }
            let _ = received.send((dial, messages));
        });
    }
}

/// Read display messages from `stream`, applying draws to `client`, until
/// `client` shows `want` at a `MARK`. Returns the types of the messages
/// read, after checking each body that has a reader.
async fn read_types_until_shows(
    stream: &mut TcpStream,
    buffer: &mut ReceiveBuffer,
    client: &mut Client,
    want: &Desktop,
) -> Vec<u16> {
    let mut types = Vec::new();
    loop {
        let message = next_message(stream, buffer)
            .await
            .expect("the proxy closed the client leg early");
        let msg_type = message.header.message_type;
        types.push(msg_type);
        match msg_type {
            display_server::SURFACE_CREATE => {
                SurfaceCreate::decode(message.payload()).unwrap();
            }
            display_server::DRAW_COPY => client.apply(&draw_of(message.payload())),
            display_server::MONITORS_CONFIG => {
                DisplayMonitorsConfig::decode(message.payload()).unwrap();
            }
            // An INVAL_ALL_PIXMAPS waiting for no other channel.
            display_server::INVAL_ALL_PIXMAPS => assert_eq!(message.payload(), [0]),
            display_server::STREAM_DESTROY_ALL | display_server::INVAL_ALL_PALETTES => {
                assert!(message.payload().is_empty());
            }
            display_server::MARK => {
                if client.worst_difference(want) == 0 {
                    return types;
                }
            }
            other => panic!("unexpected display message {other}"),
        }
    }
}

#[tokio::test]
async fn a_switching_channel_moves_between_relaying_and_transcoding() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let first = Desktop::pattern(SIZE);
        let mut second = first.clone();
        second.flip(70, 70);
        let mut third = second.clone();
        third.flip(150, 10);

        // Each switch's first dial is refused, as spice-server refuses a
        // display channel while the previous one is still closing.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (received_tx, mut received_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(fake_server(
            listener,
            vec![
                Dialled::Serve(first.clone()),
                Dialled::Refuse,
                Dialled::Serve(second.clone()),
                Dialled::Refuse,
                Dialled::Serve(third.clone()),
            ],
            received_tx,
        ));

        let (client_far, mut client_near) = pair().await;
        // The listener's TCP_NOTSENT_LOWAT, which the transcoder changes and
        // a relay after it must put back; read through a second handle on
        // the same socket.
        const LISTENER_LOWAT: u32 = 12_345;
        let probe = socket2::Socket::from(
            std::os::fd::AsFd::as_fd(&client_far)
                .try_clone_to_owned()
                .unwrap(),
        );
        probe.set_tcp_notsent_lowat(LISTENER_LOWAT).unwrap();
        let state = state(None);
        let mut options = options(PacingMode::Socket);
        options.start_transcoded = false;
        let caps = client_caps();
        let switching = async {
            switch::run(
                &state,
                Arc::new(FirewallPolicy::default()),
                SpiceStream::Plain(client_far),
                &caps,
                "test-switch",
                &pb::Target::default(),
                CancellationToken::new(),
                &options,
                Duration::from_millis(500),
                || async move {
                    Ok::<_, anyhow::Error>(SpiceStream::Plain(TcpStream::connect(addr).await?))
                },
            )
            .await
        };

        let mut init = Vec::new();
        DisplayInit {
            cache_id: 1,
            cache_size: 20 * 1024 * 1024,
            glz_dict_id: 1,
            glz_dict_window: 3 * 1024 * 1024,
        }
        .write(&mut init);
        let preferred = [image_compression::AUTO_GLZ];
        let client = async {
            // The client initialises once, as it would with spice-server.
            let mut hello = make_message(display_client::INIT, &init);
            hello.extend(make_message(
                display_client::PREFERRED_COMPRESSION,
                &preferred,
            ));
            client_near.write_all(&hello).await.unwrap();
            let mut buffer = ReceiveBuffer::new();
            let mut client = Client::new(SIZE);

            // Relayed: spice-server's own messages, unchanged.
            let relayed =
                read_types_until_shows(&mut client_near, &mut buffer, &mut client, &first).await;
            assert_eq!(relayed[0], display_server::SURFACE_CREATE);

            // Transcoded: what spice-server left is cleared first, then the
            // whole picture is drawn over the client's surface, which is
            // already the right size, with no new DISPLAY_INIT asked for.
            let transcoded =
                read_types_until_shows(&mut client_near, &mut buffer, &mut client, &second).await;
            assert_eq!(
                transcoded[..4],
                [
                    display_server::STREAM_DESTROY_ALL,
                    display_server::INVAL_ALL_PIXMAPS,
                    display_server::INVAL_ALL_PALETTES,
                    display_server::DRAW_COPY,
                ]
            );
            // The client keeps spice-server's surface and MONITORS_CONFIG.
            assert!(!transcoded.contains(&display_server::SURFACE_CREATE));
            assert!(!transcoded.contains(&display_server::MONITORS_CONFIG));
            assert_eq!(probe.tcp_notsent_lowat().unwrap(), options.notsent_lowat);

            // Relayed again: the new channel's start sequence.
            let resumed =
                read_types_until_shows(&mut client_near, &mut buffer, &mut client, &third).await;
            assert_eq!(resumed[0], display_server::SURFACE_CREATE);
            assert_eq!(probe.tcp_notsent_lowat().unwrap(), LISTENER_LOWAT);
            // Closing the client ends the channel.
            drop(client_near);
        };

        let (result, ()) = tokio::join!(switching, client);
        result.expect("the switching channel ends cleanly when the client closes");

        let mut reports = Vec::new();
        for _ in 0..3 {
            reports.push(received_rx.recv().await.expect("each served dial reports"));
        }
        reports.sort_by_key(|(dial, _)| *dial);
        let types = |messages: &Received| messages.iter().map(|m| m.0).collect::<Vec<_>>();

        // The first relay asked for compression without GLZ, then forwarded
        // the client's own messages, with GLZ taken out of its preference.
        let no_glz = (
            display_client::PREFERRED_COMPRESSION,
            vec![image_compression::AUTO_LZ],
        );
        assert_eq!(reports[0].0, 0);
        assert_eq!(
            reports[0].1[..3],
            [
                no_glz.clone(),
                (display_client::INIT, init.clone()),
                no_glz.clone()
            ]
        );
        // The transcoder's renderer initialised its own channel, asking for
        // LZ4.
        assert_eq!(reports[1].0, 2);
        assert_eq!(
            types(&reports[1].1)[..2],
            [display_client::INIT, display_client::PREFERRED_COMPRESSION]
        );
        assert_eq!(reports[1].1[1].1, [image_compression::LZ4]);
        // The resumed relay was given the client's DISPLAY_INIT byte for
        // byte, and its preference without GLZ.
        assert_eq!(reports[2].0, 4);
        assert_eq!(
            reports[2].1[..2],
            [(display_client::INIT, init.clone()), no_glz]
        );
        server.abort();
    })
    .await
    .expect("the test timed out");
}

/// A relay after a transcoder that cannot start for a reason a redial would
/// not cure (here, no DISPLAY_INIT to replay) ends the channel, rather than
/// being dialled again as if spice-server had refused it.
#[tokio::test]
async fn a_relay_that_cannot_resume_ends_the_channel_without_redialling() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let desktop = Desktop::pattern(SIZE);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (received_tx, mut received_rx) = mpsc::unbounded_channel();
        // More dials served than the channel should use: a redial would be
        // accepted, and would show as a third report.
        let server = tokio::spawn(fake_server(
            listener,
            vec![
                Dialled::Serve(desktop.clone()),
                Dialled::Serve(desktop.clone()),
                Dialled::Serve(desktop),
            ],
            received_tx,
        ));

        // The client connects but never sends DISPLAY_INIT.
        let (client_far, client_near) = pair().await;
        let state = state(None);
        let options = options(PacingMode::Socket);
        assert!(options.start_transcoded);
        let caps = client_caps();
        let dials = std::sync::atomic::AtomicUsize::new(0);
        let result = switch::run(
            &state,
            Arc::new(FirewallPolicy::default()),
            SpiceStream::Plain(client_far),
            &caps,
            "test-switch",
            &pb::Target::default(),
            CancellationToken::new(),
            &options,
            Duration::from_millis(300),
            || {
                dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    Ok::<_, anyhow::Error>(SpiceStream::Plain(TcpStream::connect(addr).await?))
                }
            },
        )
        .await;
        result.expect("a relay that cannot resume ends the channel with Ok");
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "one dial to transcode, one to relay, and no redial"
        );
        drop(client_near);
        for _ in 0..2 {
            received_rx.recv().await.expect("each served dial reports");
        }
        server.abort();
    })
    .await
    .expect("the test timed out");
}

#[tokio::test]
async fn a_relay_stopped_for_a_switch_leaves_the_client_only_whole_messages() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let (mut backend_far, backend_near) = tokio::io::duplex(64 * 1024);
        let (mut client_near, client_far) = tokio::io::duplex(64 * 1024);
        let whole = surface_create(SIZE);
        let partial = make_message(display_server::MARK, &[]);

        let stop = CancellationToken::new();
        let state = state(None);
        let mut leg = switch::ClientLeg::new(client_far);
        let target = pb::Target::default();
        let relay = crate::relay::run(
            &state,
            Arc::new(FirewallPolicy::default()),
            &mut leg,
            switch::BackendLeg::new(backend_near, Vec::new(), &stop),
            ChannelType::Display,
            "test-relay-stop",
            &target,
            CancellationToken::new(),
        );
        let backend_and_client = async {
            // One whole message, and the start of the next.
            backend_far.write_all(&whole).await.unwrap();
            backend_far.write_all(&partial[..3]).await.unwrap();
            let mut got = vec![0; whole.len()];
            client_near.read_exact(&mut got).await.unwrap();
            assert_eq!(got, whole);
            stop.cancel();
        };
        let (result, ()) = tokio::join!(relay, backend_and_client);
        result.expect("the relay returns Ok");

        // The relay has ended, the client leg is still open, and it was never
        // sent the part of the message that had arrived.
        assert!(!leg.closed_for_test());
        let mut more = [0; 16];
        let late = tokio::time::timeout(Duration::from_millis(100), client_near.read(&mut more));
        assert!(late.await.is_err(), "nothing more reaches the client");
        drop(backend_far);
    })
    .await
    .expect("the test timed out");
}

/// The low-water parser itself, not the command line: clap refuses a
/// hyphen-led value for a long option before `lowat_bytes` sees it, so the
/// flag-level assertions in `main.rs` cannot tell whether the parser still
/// rejects a negative or an over-large value. This pins the parser.
#[test]
fn lowat_bytes_keeps_its_floor_and_the_shared_ceiling() {
    use super::lowat_bytes;

    assert_eq!(lowat_bytes("1"), Ok(1));
    assert_eq!(lowat_bytes("65536"), Ok(65536));
    assert_eq!(lowat_bytes("2147483647"), Ok(2_147_483_647));
    assert!(
        lowat_bytes("0").is_err(),
        "0 parsed, but it means no pacing"
    );
    assert!(lowat_bytes("-1").is_err(), "a negative value parsed");
    assert!(
        lowat_bytes("2147483648").is_err(),
        "i32::MAX + 1 parsed, but setsockopt takes a signed int"
    );
    assert!(lowat_bytes("").is_err());
}
