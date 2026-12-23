// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound frame queue bridging synchronous framer calls and `hyper` body polling,
//! tracking per-stream backpressure across queued and in-flight frames.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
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
    /// The session of a dialled request, until `hyper` first polls the body (just before it spawns the task sending it).
    dial: Option<Weak<Shared>>,
    /// Stream failed; `poll_frame` yields `CANCEL` so the peer sees a reset instead of clean EOF.
    reset: bool,
    queued: usize,
    /// Cost of the last frame yielded to `hyper` before its next poll.
    /// `hyper` takes a frame before acquiring h2 flow window, so these bytes still count toward backpressure.
    in_hand: usize,
    /// `STREAM_FULL` emitted; waiting for drain to `STREAM_LOW_WATER` to emit `STREAM_WRITABLE`.
    announced: bool,
    /// Shared session-level hint flipped when an announced stream drains to `STREAM_LOW_WATER`.
    writable_hint: Option<Arc<AtomicBool>>,
    waker: Option<Waker>,
    /// The `hyper` task sending this stream, woken by a reset even when it waits on the far end's window.
    task: Option<Waker>,
    head: Option<(StatusCode, HeaderMap)>,
    head_waker: Option<Waker>,
}

impl State {
    fn waiting(&self) -> usize {
        self.queued.saturating_add(self.in_hand)
    }

    fn notify_writable(&self) {
        if self.announced && self.waiting() <= STREAM_LOW_WATER {
            if let Some(hint) = &self.writable_hint {
                hint.store(true, Ordering::Release);
            }
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        wipe_frames(&mut self.frames);
    }
}

const RECYCLE_MAX_SLOTS: usize = 8;
const RECYCLE_MAX_CAP: usize = 64 * 1024;

thread_local! {
    static OUTBOUND_POOL: RefCell<Vec<SecureVec>> = const { RefCell::new(Vec::new()) };
}

/// Zeroizing `SecureVec` owner that wipes on final `Bytes` drop and recycles bounded buffers.
struct RecycledSecureVec(SecureVec);

impl AsRef<[u8]> for RecycledSecureVec {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Drop for RecycledSecureVec {
    fn drop(&mut self) {
        self.0.clear();
        if self.0.capacity() <= RECYCLE_MAX_CAP {
            let buf = std::mem::take(&mut self.0);
            let _ = OUTBOUND_POOL.try_with(|pool| {
                if let Ok(mut pool) = pool.try_borrow_mut() {
                    if pool.len() < RECYCLE_MAX_SLOTS {
                        pool.push(buf);
                    } else if let Some(smallest) = pool
                        .iter_mut()
                        .min_by_key(|kept| kept.capacity())
                        .filter(|kept| kept.capacity() < buf.capacity())
                    {
                        *smallest = buf;
                    }
                }
            });
        }
    }
}

/// Wraps outbound payload bytes in a zeroizing [`SecureVec`] owner so wiping survives `Bytes` clones/slices through `hyper`/`h2`.
/// Covers plugin-owned outbound payloads only; `hyper`/`h2` internal buffers are outside plugin custody (see [`wipe_shared_bytes`]).
pub(crate) fn secure_bytes(bytes: &[u8]) -> Bytes {
    if bytes.len() > RECYCLE_MAX_CAP {
        return Bytes::from_owner(SecureVec::from(bytes));
    }
    let recycled = OUTBOUND_POOL
        .try_with(|pool| {
            let mut pool = pool.try_borrow_mut().ok()?;
            let pos = pool.iter().position(|v| v.capacity() >= bytes.len())?;
            Some(pool.swap_remove(pos))
        })
        .ok()
        .flatten();
    let buf = match recycled {
        Some(mut buf) => {
            if buf.extend(bytes).is_ok() {
                buf
            } else {
                SecureVec::from(bytes)
            }
        }
        None => SecureVec::from(bytes),
    };
    Bytes::from_owner(RecycledSecureVec(buf))
}

/// Zeroes `buf` with an optimization barrier so freed payload bytes do not linger in heap memory.
pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

fn keep_waker(slot: &mut Option<Waker>, waker: &Waker) {
    if slot.as_ref().is_none_or(|kept| !kept.will_wake(waker)) {
        *slot = Some(waker.clone());
    }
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

    pub(crate) fn dialled(session: &Arc<Shared>) -> Self {
        let mut state = State::default();
        state.dial = Some(Arc::downgrade(session));
        Self(Arc::new(Mutex::new(state)))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn push(&self, frame: Frame<Bytes>) {
        let waker = {
            let mut s = self.state();
            if s.ended || s.gone || s.reset {
                drop(s);
                wipe_frame(frame);
                return;
            }
            s.queued += frame_cost(&frame);
            s.frames.push_back(frame);
            s.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn queued(&self) -> usize {
        self.state().waiting()
    }

    pub(crate) fn drop_queued(&self) {
        let mut frames = {
            let mut s = self.state();
            s.queued = 0;
            s.notify_writable();
            std::mem::take(&mut s.frames)
        };
        wipe_frames(&mut frames);
    }

    pub(crate) fn reset(&self) {
        Self::cancel(self.state());
    }

    /// Resets the stream unless already ended and fully handed off to `hyper` (including `in_hand`).
    /// True when it was reset.
    pub(crate) fn cancel_if_open(&self) -> bool {
        let s = self.state();
        let open = !(s.ended && s.frames.is_empty() && s.in_hand == 0);
        if open {
            Self::cancel(s);
        }
        open
    }

    fn cancel(mut s: MutexGuard<'_, State>) {
        s.reset = true;
        s.queued = 0;
        s.in_hand = 0;
        s.notify_writable();
        let mut frames = std::mem::take(&mut s.frames);
        let head = s.head.take();
        let wakers = [s.waker.take(), s.head_waker.take(), s.task.take()];
        drop(s);
        drop(head);
        wipe_frames(&mut frames);
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }

    /// Whether the stream was reset; until then `task` is woken by the reset.
    pub(crate) fn stopped(&self, task: &Waker) -> bool {
        let mut s = self.state();
        if !s.reset {
            keep_waker(&mut s.task, task);
        }
        s.reset
    }

    /// True while `hyper` holds a frame the far end's window has no room for.
    pub(crate) fn parked(&self) -> bool {
        self.state().in_hand > 0
    }

    pub(crate) fn announce_full(&self, hint: &Arc<AtomicBool>) -> bool {
        let mut s = self.state();
        let full = s.waiting() >= STREAM_HIGH_WATER;
        if full {
            s.announced = true;
            s.writable_hint = Some(Arc::clone(hint));
        }
        full
    }

    /// True when `STREAM_FULL` is pending and waiting bytes drained to low-water; stays set until `writable_told`.
    pub(crate) fn writable_ready(&self) -> bool {
        let s = self.state();
        s.announced && s.waiting() <= STREAM_LOW_WATER
    }

    pub(crate) fn writable_told(&self) {
        let mut s = self.state();
        s.announced = false;
        s.writable_hint = None;
    }

    pub(crate) fn end(&self) {
        let waker = {
            let mut s = self.state();
            s.ended = true;
            s.waker.take()
        };
        if let Some(waker) = waker {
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
        let (session, mut frames) = {
            let mut s = self.state();
            s.in_hand = 0;
            if s.gone || (!s.reset && s.ended && s.frames.is_empty()) {
                s.notify_writable();
                return;
            }
            s.gone = true;
            s.queued = 0;
            s.notify_writable();
            (s.session.upgrade(), std::mem::take(&mut s.frames))
        };
        if let Some(session) = session {
            session.reply_dropped();
        }
        wipe_frames(&mut frames);
    }

    pub(crate) fn body(&self) -> ChanBody {
        ChanBody(self.clone())
    }

    pub(crate) fn head(&self, status: StatusCode, fields: HeaderMap) {
        let waker = {
            let mut s = self.state();
            if s.reset || s.gone {
                return;
            }
            s.head = Some((status, fields));
            s.head_waker.take()
        };
        if let Some(waker) = waker {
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
        if let Some(session) = s.dial.take().and_then(|dial| dial.upgrade()) {
            session.spawns(self.0.clone());
        }
        // Next poll means hyper handed the previous frame to h2.
        s.in_hand = 0;
        s.notify_writable();
        if s.reset {
            return Poll::Ready(Some(Err(h2::Error::from(h2::Reason::CANCEL))));
        }
        if let Some(frame) = s.frames.pop_front() {
            let cost = frame_cost(&frame);
            s.queued -= cost;
            s.in_hand = cost;
            keep_waker(&mut s.waker, cx.waker());
            return Poll::Ready(Some(Ok(frame)));
        }
        if s.ended {
            return Poll::Ready(None);
        }
        keep_waker(&mut s.waker, cx.waker());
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
            keep_waker(&mut s.head_waker, cx.waker());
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
    fn secure_bytes_recycles_wiped_backing_within_cap_and_skips_oversize() {
        std::thread::spawn(|| {
            let first = secure_bytes(b"first-grpc-frame-payload");
            assert_eq!(first.as_ref(), b"first-grpc-frame-payload");
            drop(first);
            OUTBOUND_POOL.with(|pool| {
                let p = pool.borrow();
                assert_eq!(p.len(), 1);
                assert!(p[0].is_empty(), "pooled SecureVec must be wiped empty");
            });

            let second = secure_bytes(b"second-frame");
            assert_eq!(second.as_ref(), b"second-frame");
            OUTBOUND_POOL.with(|pool| {
                assert_eq!(
                    pool.borrow().len(),
                    0,
                    "matching pooled slot must be reused"
                );
            });
            drop(second);

            let huge = vec![0x41_u8; RECYCLE_MAX_CAP + 1];
            let big = secure_bytes(&huge);
            assert_eq!(big.len(), huge.len());
            drop(big);
            OUTBOUND_POOL.with(|pool| {
                assert_eq!(
                    pool.borrow().len(),
                    1,
                    "oversize payload must not be retained in the recycling pool"
                );
            });
        })
        .join()
        .expect("recycle thread");
    }

    #[test]
    fn a_full_pool_trades_its_smallest_buffer_for_a_larger_one() {
        std::thread::spawn(|| {
            let small: Vec<Bytes> = (0..RECYCLE_MAX_SLOTS)
                .map(|_| secure_bytes(&[0x41; 16]))
                .collect();
            drop(small);
            drop(secure_bytes(&vec![0x42; 16 * 1024]));
            OUTBOUND_POOL.with(|pool| {
                let pool = pool.borrow();
                assert_eq!(pool.len(), RECYCLE_MAX_SLOTS);
                assert!(
                    pool.iter().any(|buf| buf.capacity() >= 16 * 1024),
                    "the larger buffer was dropped"
                );
            });
        })
        .join()
        .expect("pool thread");
    }

    #[test]
    fn small_frames_charge_per_frame_cost_toward_high_water() {
        let chan = Chan::default();
        let hint = Arc::new(AtomicBool::new(false));
        let tiny = [0_u8, 0, 0, 0, 0];
        let mut pushed = 0_usize;
        while !chan.announce_full(&hint) {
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
        assert!(hint.load(Ordering::Acquire));
    }

    #[test]
    fn a_body_dropped_early_sets_the_writable_hint_of_an_announced_stream() {
        let chan = Chan::default();
        let hint = Arc::new(AtomicBool::new(false));
        chan.push(Frame::data(Bytes::from(vec![0_u8; STREAM_HIGH_WATER])));
        assert!(chan.announce_full(&hint));
        drop(chan.body());
        assert!(chan.gone());
        assert!(chan.writable_ready());
        assert!(
            hint.load(Ordering::Acquire),
            "the drain must set the shared hint"
        );
    }

    #[test]
    fn an_ended_body_dropped_with_its_last_frame_in_hand_sets_the_writable_hint() {
        let chan = Chan::default();
        let hint = Arc::new(AtomicBool::new(false));
        chan.push(Frame::data(Bytes::from(vec![0_u8; STREAM_HIGH_WATER])));
        chan.end();
        assert!(chan.announce_full(&hint));
        let mut body = chan.body();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(!chan.writable_ready(), "the frame in hand still counts");
        drop(body);
        assert!(!chan.gone(), "the body was taken whole");
        assert!(chan.writable_ready());
        assert!(
            hint.load(Ordering::Acquire),
            "the drain must set the shared hint"
        );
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
