// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound frame queue bridging synchronous framer calls and `hyper` body polling,
//! tracking per-stream backpressure across queued and in-flight frames.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use busbar_plugin_sdk::secure::SecureVec;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use http_body::{Body, Frame};

use crate::engine::Shared;

/// Per-stream outbound backpressure high-water mark (bytes) before emitting `STREAM_FULL`.
pub(crate) const STREAM_HIGH_WATER: usize = 1 << 20;

/// Per-stream outbound low-water mark (bytes) at which `STREAM_WRITABLE` is emitted.
pub(crate) const STREAM_LOW_WATER: usize = 256 * 1024;

/// Per-frame overhead charged against the outbound queue bound so many tiny frames cannot bypass memory limits.
const FRAME_COST: usize = 64;

fn frame_cost(frame: &Frame<Bytes>) -> usize {
    FRAME_COST + frame.data_ref().map_or(0, Bytes::len)
}

#[derive(Default)]
struct State {
    frames: VecDeque<Frame<Bytes>>,
    ended: bool,
    /// Reader dropped the body early (peer reset); ignore further pushes.
    gone: bool,
    /// Notifies the session on early drop of an accepted reply body.
    session: Weak<Shared>,
    /// Stream failed; `poll_frame` yields `CANCEL` so the peer sees a reset instead of clean EOF.
    reset: bool,
    queued: usize,
    /// Cost of the last frame yielded to `hyper` before its next poll.
    /// `hyper` takes a frame before acquiring h2 flow window, so these bytes still count toward backpressure.
    in_hand: usize,
    /// `STREAM_FULL` emitted; waiting for drain to `STREAM_LOW_WATER` to emit `STREAM_WRITABLE`.
    announced: bool,
    waker: Option<Waker>,
    head: Option<(StatusCode, HeaderMap)>,
    head_waker: Option<Waker>,
}

impl State {
    fn waiting(&self) -> usize {
        self.queued.saturating_add(self.in_hand)
    }
}

impl Drop for State {
    fn drop(&mut self) {
        wipe_frames(&mut self.frames);
    }
}

/// Wraps outbound payload bytes in a zeroizing [`SecureVec`] owner so wiping survives `Bytes` clones/slices through `hyper`/`h2`.
/// Covers plugin-owned outbound payloads only; `hyper`/`h2` internal buffers are outside plugin custody (see [`wipe_shared_bytes`]).
pub(crate) fn secure_bytes(bytes: &[u8]) -> Bytes {
    Bytes::from_owner(SecureVec::from(bytes))
}

/// Zeroes `buf` with an optimization barrier so freed payload bytes do not linger in heap memory.
fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Best-effort zero of `hyper`/`h2`-owned bytes when solely owned.
/// [`secure_bytes`] buffers wipe via their [`SecureVec`] owner on final drop (`try_into_mut` always fails for them).
pub(crate) fn wipe_shared_bytes(bytes: Bytes) {
    if let Ok(mut owned) = bytes.try_into_mut() {
        wipe_bytes(&mut owned);
    }
}

pub(crate) fn wipe_frame(frame: Frame<Bytes>) {
    if let Ok(data) = frame.into_data() {
        wipe_shared_bytes(data);
    }
}

fn wipe_frames(frames: &mut VecDeque<Frame<Bytes>>) {
    for frame in frames.drain(..) {
        wipe_frame(frame);
    }
}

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

    pub(crate) fn queued(&self) -> usize {
        self.state().waiting()
    }

    pub(crate) fn drop_queued(&self) {
        let mut s = self.state();
        wipe_frames(&mut s.frames);
        s.queued = 0;
    }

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
        if let Some(waker) = s.head_waker.take() {
            waker.wake();
        }
    }

    /// Resets the stream unless already ended and fully handed off to `hyper` (including `in_hand`).
    pub(crate) fn cancel_if_open(&self) {
        let drained = {
            let s = self.state();
            s.ended && s.frames.is_empty() && s.in_hand == 0
        };
        if !drained {
            self.reset();
        }
    }

    pub(crate) fn announce_full(&self) -> bool {
        let mut s = self.state();
        let full = s.waiting() >= STREAM_HIGH_WATER;
        s.announced |= full;
        full
    }

    /// True when `STREAM_FULL` is pending and waiting bytes drained to low-water; stays set until `writable_told`.
    pub(crate) fn writable_ready(&self) -> bool {
        let s = self.state();
        s.announced && s.waiting() <= STREAM_LOW_WATER
    }

    pub(crate) fn writable_told(&self) {
        self.state().announced = false;
    }

    pub(crate) fn end(&self) {
        let mut s = self.state();
        s.ended = true;
        if let Some(waker) = s.waker.take() {
            waker.wake();
        }
    }

    pub(crate) fn ended(&self) -> bool {
        self.state().ended
    }

    pub(crate) fn gone(&self) -> bool {
        self.state().gone
    }

    pub(crate) fn let_go(&self) {
        let mut s = self.state();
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

pub(crate) struct ChanBody(Chan);

impl Body for ChanBody {
    type Data = Bytes;
    // hyper extracts the HTTP/2 reset code from an h2::Error source; io::Error hides it.
    type Error = h2::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        let mut s = self.0.state();
        // Next poll means hyper handed the previous frame to h2.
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
        // Reset bodies must not report end-of-stream so poll_frame can yield CANCEL.
        !s.reset && s.ended && s.frames.is_empty()
    }
}

impl Drop for ChanBody {
    fn drop(&mut self) {
        self.0.let_go();
    }
}

pub(crate) struct ReplyFut {
    pub(crate) chan: Chan,
    /// Once true, `ChanBody::drop` owns abandonment notification.
    pub(crate) answered: bool,
}

impl std::future::Future for ReplyFut {
    // Resetting before the head goes out yields h2::Reason::CANCEL so hyper resets the stream.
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
