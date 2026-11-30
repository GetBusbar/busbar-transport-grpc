// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The channel between the framer's synchronous calls and `hyper`'s tasks: the frames core emits for
//! one stream wait here until `hyper`'s connection takes them, and the stream's backpressure is read
//! off how many payload bytes are waiting.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body::{Body, Frame};

use crate::engine::Shared;

/// A STREAM'S OWN BACKPRESSURE (IF §8.7 STREAM_FULL): the payload bytes one stream may queue for the
/// far end, framer-side, before the `emit` that reaches it is answered STREAM_FULL. An h2 stream whose
/// flow window is exhausted stops `hyper` taking its frames, so its queue climbs to this mark.
pub(crate) const STREAM_HIGH_WATER: usize = 1 << 20;

/// A stream answered full that has drained to this many queued bytes is writable again
/// (STREAM_WRITABLE).
pub(crate) const STREAM_LOW_WATER: usize = 256 * 1024;

pub(crate) enum Writability {
    /// Core has not been told this stream is full.
    Unannounced,
    /// An announced stream is still above its low-water mark.
    Waiting,
    /// The stream drained and its announcement has been consumed.
    Ready,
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

/// The feeding end of a [`ChanBody`] (and, on an accepted call, the slot its answer head waits in).
#[derive(Clone, Default)]
pub(crate) struct Chan(Arc<Mutex<State>>);

impl Chan {
    pub(crate) fn accepted(session: &Arc<Shared>) -> Self {
        Self(Arc::new(Mutex::new(State {
            session: Arc::downgrade(session),
            ..State::default()
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `frame` for the connection (dropped once the body ended or was let go of).
    pub(crate) fn push(&self, frame: Frame<Bytes>) {
        let mut s = self.state();
        if s.ended || s.gone {
            return;
        }
        if let Some(data) = frame.data_ref() {
            s.queued += data.len();
        }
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
        s.frames.clear();
        s.queued = 0;
    }

    /// Fail the stream: drop what is queued, and have the connection reset it.
    pub(crate) fn reset(&self) {
        let mut s = self.state();
        s.reset = true;
        s.frames.clear();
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

    /// Reset the stream unless its body was already ended: a request core finished is left to go out
    /// whole.
    pub(crate) fn cancel_if_open(&self) {
        if !self.state().ended {
            self.reset();
        }
    }

    /// Whether the queued and in-hand bytes reach the high-water mark; if so, core is
    /// being told (the stream is answered full) and hears when the queue drains
    /// ([`Chan::take_writable`]).
    pub(crate) fn announce_full(&self) -> bool {
        let mut s = self.state();
        let full = s.waiting() >= STREAM_HIGH_WATER;
        s.announced |= full;
        full
    }

    /// Whether an outstanding STREAM_FULL has drained to the low-water mark ([`Chan::take_writable`]
    /// would answer Ready), without consuming it.
    pub(crate) fn writable_ready(&self) -> bool {
        let s = self.state();
        s.announced && s.waiting() <= STREAM_LOW_WATER
    }

    /// Check an outstanding STREAM_FULL and consume it once the stream drains.
    pub(crate) fn take_writable(&self) -> Writability {
        let mut s = self.state();
        if !s.announced {
            return Writability::Unannounced;
        }
        if s.waiting() > STREAM_LOW_WATER {
            return Writability::Waiting;
        }
        s.announced = false;
        Writability::Ready
    }

    /// The body ends after the frames queued.
    pub(crate) fn end(&self) {
        let mut s = self.state();
        s.ended = true;
        if let Some(waker) = s.waker.take() {
            waker.wake();
        }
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
        if !(s.gone || s.ended && s.frames.is_empty()) {
            s.gone = true;
            if let Some(session) = s.session.upgrade() {
                session.reply_dropped();
            }
            s.frames.clear();
            s.queued = 0;
        }
    }

    pub(crate) fn body(&self) -> ChanBody {
        ChanBody(self.clone())
    }

    /// State an accepted call's answer head.
    pub(crate) fn head(&self, status: StatusCode, fields: HeaderMap) {
        let mut s = self.state();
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
            if let Some(data) = frame.data_ref() {
                s.queued -= data.len();
                s.in_hand = data.len();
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

thread_local! {
    /// The `date` value of the second it was made for (one rendering per second, as hyper caches its own).
    static DATE: RefCell<(u64, HeaderValue)> =
        const { RefCell::new((u64::MAX, HeaderValue::from_static(""))) };
}

/// The `date` value of `second`, the host's wall clock in Unix seconds (`HostExt::now_s`, read once at the
/// entry of the call), as an IMF-fixdate (the SDK's calendar maths). No clock is read here.
fn date(second: u64) -> HeaderValue {
    DATE.with(|cached| {
        let mut cached = cached.borrow_mut();
        if cached.0 != second {
            let mut text = String::with_capacity(29);
            busbar_plugin_sdk::date::push_imf_fixdate(&mut text, second);
            let value =
                HeaderValue::from_str(&text).unwrap_or_else(|_| HeaderValue::from_static(""));
            *cached = (second, value);
        }
        cached.1.clone()
    })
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
        let Some((status, fields)) = s.head.take() else {
            if s.reset {
                return Poll::Ready(Err(h2::Error::from(h2::Reason::CANCEL)));
            }
            s.head_waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let wall = s.session.upgrade().map_or(0, |shared| shared.wall());
        drop(s);
        let mut response = http::Response::new(self.chan.body());
        *response.status_mut() = status;
        *response.headers_mut() = fields;
        // hyper's own `date` is off (it reads the OS clock): a head that states none gets the host's, as the
        // last line of the map, where hyper put its own.
        if !response.headers().contains_key(http::header::DATE) {
            response
                .headers_mut()
                .insert(http::header::DATE, date(wall));
        }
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
