//! A size limit on HTTP/3 frames before h3 buffers them.
//!
//! h3 reads a frame other than `DATA` (`HEADERS`, `SETTINGS`, frames of
//! unknown types) into memory in full before it looks at it, however long
//! the frame says it is; `max_header_bytes` is checked only on the complete
//! frame. A client could declare a 1 GiB `HEADERS` frame and send filler:
//! the server held all of it until `http.header_read_timeout_secs`.
//!
//! [`Limited`] wraps the QUIC connection under h3 and follows the frame
//! headers of every request stream and of the client's control stream as
//! the bytes pass: a frame other than `DATA` that declares more than the
//! limit stops the stream (`STOP_SENDING`, on a request stream also
//! `RESET_STREAM`, both `H3_EXCESSIVE_LOAD`) before its payload reaches h3.
//! `DATA` frames are streamed by h3 and not limited here. WebTransport
//! streams (a bidirectional stream that starts with frame type `0x41`, or a
//! unidirectional one of another type than control) carry raw bytes after
//! their header and are passed on unchanged.

use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::quic::{self, StreamErrorIncoming, StreamId, WriteBuf};

/// `H3_EXCESSIVE_LOAD`: a frame larger than the limit.
const EXCESSIVE_LOAD: u64 = 0x0107;

/// Frame type `DATA`: streamed by h3, any length.
const DATA: u64 = 0x00;

/// Frame type of a WebTransport bidirectional stream: raw bytes follow.
const WEBTRANSPORT_STREAM: u64 = 0x41;

/// Stream type of the control stream (unidirectional).
const CONTROL: u64 = 0x00;

/// A QUIC variable-length integer read byte by byte.
#[derive(Clone, Copy, Debug, Default)]
struct VarInt {
    value: u64,
    have: u8,
    need: u8,
}

impl VarInt {
    /// Adds `b`; the value once complete.
    fn push(&mut self, b: u8) -> Option<u64> {
        if self.have == 0 {
            self.need = 1 << (b >> 6);
            self.value = u64::from(b & 0x3f);
        } else {
            self.value = (self.value << 8) | u64::from(b);
        }
        self.have += 1;
        (self.have == self.need).then_some(self.value)
    }
}

#[derive(Clone, Copy, Debug)]
enum State {
    /// The type of a unidirectional stream.
    StreamType(VarInt),
    /// A frame's type.
    Type(VarInt),
    /// A frame's length.
    Length(u64, VarInt),
    /// So many payload bytes of the current frame are still to come.
    Payload(u64),
    /// Raw bytes (WebTransport, QPACK and unknown unidirectional streams).
    Raw,
    /// A frame over the limit was refused.
    Refused,
}

/// The frame headers of one stream, followed as its bytes pass.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Frames {
    limit: u64,
    state: State,
}

/// A frame other than `DATA` that declares more than the limit.
#[derive(Debug)]
pub(crate) struct TooLarge {
    pub(crate) frame_type: u64,
    pub(crate) length: u64,
    pub(crate) limit: u64,
}

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HTTP/3 frame of type {:#x} declares {} bytes, more than max_header_bytes ({})",
            self.frame_type, self.length, self.limit
        )
    }
}

impl std::error::Error for TooLarge {}

impl Frames {
    /// A client-initiated bidirectional (request) stream.
    pub(crate) fn request(limit: u64) -> Self {
        Self {
            limit,
            state: State::Type(VarInt::default()),
        }
    }

    /// A client-initiated unidirectional stream: frames only on the control
    /// stream.
    pub(crate) fn unidirectional(limit: u64) -> Self {
        Self {
            limit,
            state: State::StreamType(VarInt::default()),
        }
    }

    /// A stream the server opened: the client sends raw bytes on it.
    pub(crate) fn raw() -> Self {
        Self {
            limit: 0,
            state: State::Raw,
        }
    }

    /// Follows `data`; an error once a frame other than `DATA` declares
    /// more than the limit (and on every call after that).
    pub(crate) fn feed(&mut self, mut data: &[u8]) -> Result<(), TooLarge> {
        while let Some((&b, rest)) = data.split_first() {
            match &mut self.state {
                State::Raw => return Ok(()),
                State::Refused => break,
                State::Payload(left) => {
                    let n = data.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                    *left -= n as u64;
                    if *left == 0 {
                        self.state = State::Type(VarInt::default());
                    }
                    data = &data[n..];
                    continue;
                }
                State::StreamType(v) => {
                    if let Some(ty) = v.push(b) {
                        self.state = if ty == CONTROL {
                            State::Type(VarInt::default())
                        } else {
                            State::Raw
                        };
                    }
                }
                State::Type(v) => {
                    if let Some(ty) = v.push(b) {
                        self.state = if ty == WEBTRANSPORT_STREAM {
                            State::Raw
                        } else {
                            State::Length(ty, VarInt::default())
                        };
                    }
                }
                State::Length(ty, v) => {
                    if let Some(len) = v.push(b) {
                        let ty = *ty;
                        if ty != DATA && len > self.limit {
                            self.state = State::Refused;
                            return Err(TooLarge {
                                frame_type: ty,
                                length: len,
                                limit: self.limit,
                            });
                        }
                        self.state = if len == 0 {
                            State::Type(VarInt::default())
                        } else {
                            State::Payload(len)
                        };
                    }
                }
            }
            data = rest;
        }
        match self.state {
            State::Refused => Err(TooLarge {
                frame_type: 0,
                length: 0,
                limit: self.limit,
            }),
            _ => Ok(()),
        }
    }
}

/// A QUIC connection whose incoming streams are checked by [`Frames`].
pub(crate) struct Limited {
    inner: h3_quinn::Connection,
    limit: u64,
}

impl Limited {
    /// Frames other than `DATA` of at most `limit` bytes.
    pub(crate) fn new(conn: quinn::Connection, limit: u64) -> Self {
        Self {
            inner: h3_quinn::Connection::new(conn),
            limit,
        }
    }
}

/// The receiving side of a stream, checked by [`Frames`].
pub(crate) struct RecvStream<S> {
    inner: S,
    frames: Frames,
}

/// A bidirectional stream whose receiving side is checked by [`Frames`].
pub(crate) struct BidiStream<S> {
    inner: S,
    frames: Frames,
}

/// Passes `chunk` on if `frames` allows it; otherwise stops the stream.
fn check(
    frames: &mut Frames,
    chunk: Option<Bytes>,
    refuse: impl FnOnce(),
) -> Result<Option<Bytes>, StreamErrorIncoming> {
    if let Some(chunk) = &chunk
        && let Err(e) = frames.feed(chunk.chunk())
    {
        tracing::debug!(error = %e, "HTTP/3 stream refused");
        refuse();
        return Err(StreamErrorIncoming::Unknown(Box::new(e)));
    }
    Ok(chunk)
}

impl<S: quic::RecvStream<Buf = Bytes>> quic::RecvStream for RecvStream<S> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let chunk = ready!(self.inner.poll_data(cx))?;
        let inner = &mut self.inner;
        Poll::Ready(check(&mut self.frames, chunk, || {
            inner.stop_sending(EXCESSIVE_LOAD);
        }))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<h3_quinn::BidiStream<B>> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let chunk = ready!(quic::RecvStream::poll_data(&mut self.inner, cx))?;
        let inner = &mut self.inner;
        Poll::Ready(check(&mut self.frames, chunk, || {
            quic::RecvStream::stop_sending(inner, EXCESSIVE_LOAD);
            quic::SendStream::<B>::reset(inner, EXCESSIVE_LOAD);
        }))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl<S: quic::SendStream<B>, B: Buf> quic::SendStream<B> for BidiStream<S> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.inner.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.inner.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.inner.send_id()
    }
}

impl<S: quic::SendStreamUnframed<B>, B: Buf> quic::SendStreamUnframed<B> for BidiStream<S> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.inner.poll_send(cx, buf)
    }
}

impl<B: Buf> quic::BidiStream<B> for BidiStream<h3_quinn::BidiStream<B>> {
    type SendStream = h3_quinn::SendStream<B>;
    type RecvStream = RecvStream<h3_quinn::RecvStream>;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        let (send, recv) = self.inner.split();
        (
            send,
            RecvStream {
                inner: recv,
                frames: self.frames,
            },
        )
    }
}

impl<B: Buf> quic::Connection<B> for Limited {
    type RecvStream = RecvStream<h3_quinn::RecvStream>;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, quic::ConnectionErrorIncoming>> {
        let inner = ready!(quic::Connection::<B>::poll_accept_recv(&mut self.inner, cx))?;
        Poll::Ready(Ok(RecvStream {
            inner,
            frames: Frames::unidirectional(self.limit),
        }))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, quic::ConnectionErrorIncoming>> {
        let inner = ready!(quic::Connection::<B>::poll_accept_bidi(&mut self.inner, cx))?;
        Poll::Ready(Ok(BidiStream {
            inner,
            frames: Frames::request(self.limit),
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        Opener(quic::Connection::<B>::opener(&self.inner))
    }
}

impl<B: Buf> quic::OpenStreams<B> for Limited {
    type BidiStream = BidiStream<h3_quinn::BidiStream<B>>;
    type SendStream = h3_quinn::SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let inner = ready!(quic::OpenStreams::<B>::poll_open_bidi(&mut self.inner, cx))?;
        Poll::Ready(Ok(BidiStream {
            inner,
            frames: Frames::raw(),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.inner, code, reason);
    }
}

/// Opens streams for [`Limited`]: the client sends raw bytes on them.
pub(crate) struct Opener(h3_quinn::OpenStreams);

impl Clone for Opener {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<B: Buf> quic::OpenStreams<B> for Opener {
    type BidiStream = BidiStream<h3_quinn::BidiStream<B>>;
    type SendStream = h3_quinn::SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let inner = ready!(quic::OpenStreams::<B>::poll_open_bidi(&mut self.0, cx))?;
        Poll::Ready(Ok(BidiStream {
            inner,
            frames: Frames::raw(),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_send(&mut self.0, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.0, code, reason);
    }
}

#[cfg(feature = "webtransport")]
impl<B: Buf> h3_datagram::quic_traits::DatagramConnectionExt<B> for Limited {
    type SendDatagramHandler = h3_quinn::datagram::SendDatagramHandler;
    type RecvDatagramHandler = h3_quinn::datagram::RecvDatagramHandler;

    fn send_datagram_handler(&self) -> Self::SendDatagramHandler {
        h3_datagram::quic_traits::DatagramConnectionExt::<B>::send_datagram_handler(&self.inner)
    }

    fn recv_datagram_handler(&self) -> Self::RecvDatagramHandler {
        h3_datagram::quic_traits::DatagramConnectionExt::<B>::recv_datagram_handler(&self.inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ty: u8, len_varint: &[u8], payload: usize) -> Vec<u8> {
        let mut v = vec![ty];
        v.extend_from_slice(len_varint);
        v.extend(std::iter::repeat_n(b'a', payload));
        v
    }

    /// A frame other than `DATA` over the limit is refused as soon as its
    /// length is known, also when the header is split across chunks;
    /// frames within it, and `DATA` frames of any length, pass.
    #[test]
    fn frames_over_the_limit_are_refused_from_their_header() {
        let limit = 1024;
        // HEADERS of 1 GiB (8-byte varint), split byte by byte.
        let mut f = Frames::request(limit);
        let head = frame(0x01, &0xC000_0000_4000_0000u64.to_be_bytes(), 0);
        let (last, rest) = head.split_last().unwrap();
        for b in rest {
            f.feed(std::slice::from_ref(b)).unwrap();
        }
        let e = f.feed(std::slice::from_ref(last)).unwrap_err();
        assert_eq!((e.frame_type, e.length), (0x01, 1 << 30));
        assert!(f.feed(b"more").is_err(), "stays refused");

        // An unknown (reserved) frame type and SETTINGS-like types too.
        for ty in [0x21u8, 0x04, 0x07] {
            let mut f = Frames::request(limit);
            assert!(f.feed(&frame(ty, &[0x44, 0x01], 0)).is_err(), "{ty:#x}"); // 1025
        }

        // Exactly the limit passes, then DATA of any length, then trailers.
        let mut f = Frames::request(limit);
        let mut s = frame(0x01, &[0x44, 0x00], 1024);
        s.extend(frame(0x00, &0xC000_0000_4000_0000u64.to_be_bytes(), 0));
        f.feed(&s).unwrap();
        for _ in 0..(1 << 14) {
            f.feed(&[b'd'; 1 << 16]).unwrap();
        }
        f.feed(&frame(0x01, &[0x10], 0x10)).unwrap();
        // Oversized trailers are refused too.
        assert!(f.feed(&frame(0x01, &[0x80, 0x01, 0x00, 0x00], 0)).is_err());
    }

    /// Only the control stream carries frames among the unidirectional
    /// streams; WebTransport streams carry raw bytes after their header.
    #[test]
    fn raw_streams_pass_unchanged() {
        let limit = 1024;
        let big = frame(0x01, &0xC000_0000_4000_0000u64.to_be_bytes(), 0);
        // Control stream (type 0): frames are checked.
        let mut control = Frames::unidirectional(limit);
        let mut s = vec![0x00];
        s.extend(&big);
        assert!(control.feed(&s).is_err());
        // QPACK encoder (2) and WebTransport (0x54, two-byte varint) streams.
        for ty in [&[0x02u8][..], &[0x40, 0x54]] {
            let mut u = Frames::unidirectional(limit);
            let mut s = ty.to_vec();
            s.extend(&big);
            u.feed(&s).unwrap();
        }
        // A WebTransport bidirectional stream (0x41, two-byte varint).
        let mut wt = Frames::request(limit);
        let mut s = vec![0x40, 0x41, 0x00];
        s.extend(&big);
        wt.feed(&s).unwrap();
        Frames::raw().feed(&big).unwrap();
    }
}
