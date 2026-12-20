// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The channel between the framer's synchronous calls and `hyper`'s tasks: the frames core emits for
//! one stream wait here until `hyper`'s connection takes them, and the stream's backpressure is read
//! off how many payload bytes are waiting.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use busbar_plugin_sdk::secure::SecureVec;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use http_body::{Body, Frame};

use crate::engine::Shared;

/// A STREAM'S OWN BACKPRESSURE (IF §8.7 STREAM_FULL): the payload bytes one stream may queue for the
/// far end, framer-side, before the `emit` that reaches it is answered STREAM_FULL. An h2 stream whose
/// flow window is exhausted stops `hyper` taking its frames, so its queue climbs to this mark.
pub(crate) const STREAM_HIGH_WATER: usize = 1 << 20;

/// A stream answered full that has drained to this many queued bytes is writable again
/// (STREAM_WRITABLE).
pub(crate) const STREAM_LOW_WATER: usize = 256 * 1024;

/// Per-frame accounting overhead charged against the outbound queue bound alongside payload bytes
/// (mirrors `EVENT_COST` on the inbound queue so many tiny frames cannot exceed the memory budget).
const FRAME_COST: usize = 64;

fn frame_cost(frame: &Frame<Bytes>) -> usize {
    FRAME_COST + frame.data_ref().map_or(0, Bytes::len)
}

#[derive(Default)]
struct State {
    frames: VecDeque<Frame<Bytes>>,
    ended: bool,
    /// The connection let go of the body before its end: the far end reset the stream. Nothing is
    /// queued for it again.
    gone: bool,
    /// On an accepted reply, notify the session when the reader abandons this channel.
    session: Weak<Shared>,
    /// The stream was failed: the connection resets it rather than end it, so a far end never takes
    /// a cut-short body for a whole one.
    reset: bool,
    /// The payload bytes queued and not yet taken by the connection.
    queued: usize,
    /// The payload bytes of the last data frame the connection took, until it asks for the next one.
    /// `hyper` takes a frame before it holds the flow window to send it and asks again only once it
    /// has handed that frame to h2, so these bytes are still waiting framer-side, and the stream's
    /// backpressure counts them with the queue.
    in_hand: usize,
    /// An `emit` was answered STREAM_FULL for this stream, and no STREAM_WRITABLE has followed yet.
    announced: bool,
    waker: Option<Waker>,
    /// An accepted call's answer head, once core states it, and the service future waiting on it.
    head: Option<(StatusCode, HeaderMap)>,
    head_waker: Option<Waker>,
}

impl State {
    /// The payload bytes waiting framer-side: queued, and the frame the connection holds.
    fn waiting(&self) -> usize {
        self.queued.saturating_add(self.in_hand)
    }
}

impl Drop for State {
    fn drop(&mut self) {
        wipe_frames(&mut self.frames);
    }
}

/// Wrap plugin-owned outbound payload bytes in a wiping [`SecureVec`] owner (`Bytes::from_owner`)
/// so zeroization survives handoff through [`ChanBody::poll_frame`] to `hyper`/`h2` (including
/// clones and slices) and runs on final drop regardless of whether the frame is sent normally,
/// reset, or abandoned.
///
/// Boundary: this covers every outbound payload allocation created by this plugin. Buffers owned
/// and allocated internally by `hyper`/`h2` (such as wire framing/write buffers and shared inbound
/// chunks still referenced by `h2`) remain outside plugin custody; inbound buffers can only be
/// wiped on a best-effort basis when this plugin holds the sole reference ([`wipe_shared_bytes`]).
pub(crate) fn secure_bytes(bytes: &[u8]) -> Bytes {
    Bytes::from_owner(SecureVec::from(bytes))
}

/// Zero `buf` with an optimization barrier so freed payload buffers do not linger in heap memory.
fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Best-effort zero of `hyper`/`h2`-owned payload bytes when this handle is the sole owner of its
/// allocation. Plugin-owned outbound buffers created via [`secure_bytes`] wipe automatically when
/// their final `Bytes` reference drops (their [`SecureVec`] owner does not convert via
/// `try_into_mut`).
pub(crate) fn wipe_shared_bytes(bytes: Bytes) {
    if let Ok(mut owned) = bytes.try_into_mut() {
        wipe_bytes(&mut owned);
    }
}

/// Zero a single frame's payload bytes when solely owned.
pub(crate) fn wipe_frame(frame: Frame<Bytes>) {
    if let Ok(data) = frame.into_data() {
        wipe_shared_bytes(data);
    }
}

/// Drain and wipe every queued data frame.
fn wipe_frames(frames: &mut VecDeque<Frame<Bytes>>) {
    for frame in frames.drain(..) {
        wipe_frame(frame);
    }
}

/// The feeding end of a [`ChanBody`] (and, on an accepted call, the slot its answer head waits in).
#[derive(Clone, Default)]
pub(crate) struct Chan(Arc<Mutex<State>>);

impl Chan {
    pub(crate) fn accepted(session: &Arc<Shared>) -> Self {
        let mut state = State::default();
        state.session = Arc::downgrade(session);
        Self(Arc::new(Mutex::new(state)))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `frame` for the connection (dropped once the body ended or was let go of).
    pub(crate) fn push(&self, frame: Frame<Bytes>) {
        let mut s = self.state();
        if s.ended || s.gone || s.reset {
            wipe_frame(frame);
            return;
        }
        s.queued += frame_cost(&frame);
        s.frames.push_back(frame);
        if let Some(waker) = s.waker.take() {
            waker.wake();
        }
    }

    /// The payload bytes waiting framer-side: queued and not yet taken, and the frame the connection
    /// took but has not yet handed on (`State::in_hand`).
    pub(crate) fn queued(&self) -> usize {
        self.state().waiting()
    }

    /// Drop every frame queued and not yet taken.
    pub(crate) fn drop_queued(&self) {
        let mut s = self.state();
        wipe_frames(&mut s.frames);
        s.queued = 0;
    }

    /// Fail the stream: drop what is queued, and have the connection reset it.
    pub(crate) fn reset(&self) {
        let mut s = self.state();
        s.reset = true;
        s.head = None;
        wipe_frames(&mut s.frames);
        s.queued = 0;
        s.in_hand = 0;
        if let Some(waker) = s.waker.take() {
            waker.wake();
        }
        // An accepted reply whose head never went out: its answer fails, and the stream is reset.
        if let Some(waker) = s.head_waker.take() {
            waker.wake();
        }
    }

    /// Reset the stream unless its body was already ended and fully taken by `hyper` (no queued
    /// frames and no frame still held in hand): a request already handed on is left to go out whole.
    pub(crate) fn cancel_if_open(&self) {
        let drained = {
            let s = self.state();
            s.ended && s.frames.is_empty() && s.in_hand == 0
        };
        if !drained {
            self.reset();
        }
    }

    /// Whether the queued and in-hand bytes reach the high-water mark; if so, core is
    /// being told (the stream is answered full) and hears when the queue drains
    /// ([`Chan::writable_ready`], [`Chan::writable_told`]).
    pub(crate) fn announce_full(&self) -> bool {
        let mut s = self.state();
        let full = s.waiting() >= STREAM_HIGH_WATER;
        s.announced |= full;
        full
    }

    /// Whether an outstanding STREAM_FULL has drained to the low-water mark, without consuming it:
    /// the announcement stands until a STREAM_WRITABLE for it is written ([`Chan::writable_told`]).
    pub(crate) fn writable_ready(&self) -> bool {
        let s = self.state();
        s.announced && s.waiting() <= STREAM_LOW_WATER
    }

    /// Core was told the stream is writable again: its STREAM_FULL is consumed.
    pub(crate) fn writable_told(&self) {
        self.state().announced = false;
    }

    /// The body ends after the frames queued.
    pub(crate) fn end(&self) {
        let mut s = self.state();
        s.ended = true;
        if let Some(waker) = s.waker.take() {
            waker.wake();
        }
    }

    /// Whether the producer has already closed the body to further frames.
    pub(crate) fn ended(&self) -> bool {
        self.state().ended
    }

    /// The body was let go of before its end (see [`State::gone`]).
    pub(crate) fn gone(&self) -> bool {
        self.state().gone
    }

    /// Nobody will read this body again: drop what is queued and take no more.
    pub(crate) fn let_go(&self) {
        let mut s = self.state();
        // The connection dropped the body, and with it any frame it held.
        s.in_hand = 0;
        if !(s.gone || (!s.reset && s.ended && s.frames.is_empty())) {
            s.gone = true;
            if let Some(session) = s.session.upgrade() {
                session.reply_dropped();
            }
            wipe_frames(&mut s.frames);
            s.queued = 0;
        }
    }

    pub(crate) fn body(&self) -> ChanBody {
        ChanBody(self.clone())
    }

    /// State an accepted call's answer head.
    pub(crate) fn head(&self, status: StatusCode, fields: HeaderMap) {
        let mut s = self.state();
        if s.reset || s.gone {
            return;
        }
        s.head = Some((status, fields));
        if let Some(waker) = s.head_waker.take() {
            waker.wake();
        }
    }
}

/// A body whose frames core hands in: data, then (on an answer) the trailers.
pub(crate) struct ChanBody(Chan);

impl Body for ChanBody {
    type Data = Bytes;
    // `hyper` reads a reset's reason from an `h2::Error` in the error's source chain, which an
    // `io::Error` hides.
    type Error = h2::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        let mut s = self.0.state();
        // Asked again: the frame it took last went on to h2.
        s.in_hand = 0;
        if s.reset {
            return Poll::Ready(Some(Err(h2::Error::from(h2::Reason::CANCEL))));
        }
        if let Some(frame) = s.frames.pop_front() {
            let cost = frame_cost(&frame);
            s.queued -= cost;
            s.in_hand = cost;
            if s.waker.as_ref().is_none_or(|w| !w.will_wake(cx.waker())) {
                s.waker = Some(cx.waker().clone());
            }
            return Poll::Ready(Some(Ok(frame)));
        }
        if s.ended {
            return Poll::Ready(None);
        }
        s.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        let s = self.0.state();
        // A reset body is never at its end: it fails when polled, so the stream is reset, not ended.
        !s.reset && s.ended && s.frames.is_empty()
    }
}

impl Drop for ChanBody {
    /// The connection drops a body it read to its end, or one whose stream the far end reset; the
    /// second is the one core has to hear about.
    fn drop(&mut self) {
        self.0.let_go();
    }
}

/// The service's answer: ready once core has stated the head.
pub(crate) struct ReplyFut {
    pub(crate) chan: Chan,
    /// The head went out, and the body with it: from here the body says when it is let go of.
    pub(crate) answered: bool,
}

impl std::future::Future for ReplyFut {
    // A reply reset before its head went out fails here: `hyper` resets the stream with the reason
    // it finds in the error (CANCEL), as it does a failed body's.
    type Output = Result<http::Response<ChanBody>, h2::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut s = self.chan.state();
        if s.reset {
            s.head = None;
            return Poll::Ready(Err(h2::Error::from(h2::Reason::CANCEL)));
        }
        let Some((status, fields)) = s.head.take() else {
            s.head_waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        drop(s);
        let mut response = http::Response::new(self.chan.body());
        *response.status_mut() = status;
        *response.headers_mut() = fields;
        self.answered = true;
        Poll::Ready(Ok(response))
    }
}

impl Drop for ReplyFut {
    /// Dropped before the head went out: the far end reset the call while core was still working on
    /// it.
    fn drop(&mut self) {
        if !self.answered {
            self.chan.let_go();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct TrackedOwner {
        inner: SecureVec,
        dropped: Arc<AtomicBool>,
    }

    impl AsRef<[u8]> for TrackedOwner {
        fn as_ref(&self) -> &[u8] {
            self.inner.as_ref()
        }
    }

    impl Drop for TrackedOwner {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn outbound_body_owner_survives_handoff_and_drops_on_last_reference() {
        let chan = Chan::default();
        let dropped = Arc::new(AtomicBool::new(false));
        let owner = TrackedOwner {
            inner: SecureVec::from(b"secret-grpc-payload".as_slice()),
            dropped: Arc::clone(&dropped),
        };
        chan.push(Frame::data(Bytes::from_owner(owner)));
        chan.end();

        let mut body = chan.body();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("expected queued data frame");
        };
        let data = frame.into_data().expect("data frame");
        let slice = data.slice(0..6);
        drop(data);
        drop(body);
        drop(chan);
        assert!(
            !dropped.load(Ordering::SeqCst),
            "owner must stay alive while hyper/h2 holds a slice"
        );
        assert_eq!(slice.as_ref(), b"secret");
        drop(slice);
        assert!(
            dropped.load(Ordering::SeqCst),
            "owner (and its wiping SecureVec) must drop once the final Bytes reference is released"
        );
    }

    #[test]
    fn secure_bytes_preserves_payload_across_chan_handoff() {
        let chan = Chan::default();
        let payload = b"outbound-grpc-body";
        chan.push(Frame::data(secure_bytes(payload)));
        chan.end();

        let mut body = chan.body();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("expected queued data frame");
        };
        let data = frame.into_data().expect("data frame");
        assert_eq!(data.as_ref(), payload);
        assert_eq!(data.slice(9..13).as_ref(), b"grpc");
        assert!(
            secure_bytes(payload).try_into_mut().is_err(),
            "secure_bytes must remain owner-backed so drop wipes the allocation"
        );
    }

    #[test]
    fn small_frames_charge_per_frame_cost_toward_high_water() {
        let chan = Chan::default();
        let tiny = [0_u8, 0, 0, 0, 0];
        let mut pushed = 0_usize;
        while !chan.announce_full() {
            chan.push(Frame::data(secure_bytes(&tiny)));
            pushed += 1;
            assert!(
                pushed <= STREAM_HIGH_WATER / FRAME_COST + 1,
                "many tiny frames bypassed STREAM_HIGH_WATER"
            );
        }
        assert!(pushed * tiny.len() < STREAM_HIGH_WATER / 8);

        let mut body = chan.body();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        while let Poll::Ready(Some(Ok(_))) = Pin::new(&mut body).poll_frame(&mut cx) {}
        assert!(chan.writable_ready());
    }

    #[test]
    fn reset_before_poll_cancels_a_staged_head_and_discards_late_data() {
        use std::future::Future as _;

        let chan = Chan::default();
        let mut reply = ReplyFut {
            chan: chan.clone(),
            answered: false,
        };
        chan.head(StatusCode::OK, HeaderMap::new());
        chan.reset();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut reply).poll(&mut cx),
            Poll::Ready(Err(_))
        ));
        chan.push(Frame::data(Bytes::from_static(b"late")));
        assert_eq!(chan.queued(), 0);
    }

    #[test]
    fn cancel_if_open_resets_ended_channel_unless_drained_and_taken() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Ended with queued frame still waiting: reset drops the queued frame.
        let chan = Chan::default();
        chan.push(Frame::data(Bytes::from_static(b"queued")));
        chan.end();
        chan.cancel_if_open();
        assert_eq!(chan.queued(), 0);
        let mut body = chan.body();
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(Some(Err(_)))
        ));

        // Ended with one frame held in hand by hyper: reset marks the channel reset.
        let chan = Chan::default();
        chan.push(Frame::data(Bytes::from_static(b"in-hand")));
        chan.end();
        let mut body = chan.body();
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        chan.cancel_if_open();
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(Some(Err(_)))
        ));

        // Ended and fully polled to None: cancel_if_open leaves the body clean.
        let chan = Chan::default();
        chan.end();
        let mut body = chan.body();
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        chan.cancel_if_open();
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }
}
