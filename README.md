<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-transport-grpc

First-party signed kind:transport plugin cdylib: the grpc transport, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `transport` | `grpc` | `busbar-transport-grpc-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-transport-grpc` is the `grpc` framer of the MIN-3 transport kind (ABI-MIN3-INTERFACE §8.7). Busbar's
core owns listeners, sockets, TLS, ALPN, accept and dial, and decides every route, authentication and refusal;
this plugin turns the bytes of an accepted conn into gRPC calls (one stream each) and the streams core opens on
a dialled conn into bytes. It drives `hyper`'s HTTP/2 server and client over the SDK's in-plugin `MemIo`, and
opens no socket of its own.

* `offer`: ALPN `h2` on both sides, and on a dial the framer's default head lines `content-type:
  application/grpc` and `te: trailers` (core adds each one the call's head lacks before authentication signs).
* A stream carries gRPC's length-prefixed frames as a byte stream (`STREAM_BODY`, flags 0). Every frame is
  checked as it passes, in constant memory: a compressed or invalid flag, or a message over
  `limits.request_body_max_bytes`, fails the call (`INTERNAL`, `RESOURCE_EXHAUSTED`); a stream that ends inside a
  message fails it `INTERNAL`.
* `emit(E_HEAD)` on a dial: `grpc-timeout` is written from core's `H_BUDGET_NS` (finest unit within gRPC's
  eight digits, never above the budget); no budget, no line. A call with no answer by its deadline ends
  `DEADLINE_EXCEEDED`.
* `emit(E_REFUSE)`: a trailers-only `grpc-status` mapped from the HTTP-style status, `grpc-message` = core's
  text (after a head is out, trailers).
* `emit(E_TRAILERS)` before any message is one trailers-only frame; `emit(E_CLOSE)` is an h2 GOAWAY.
* STREAM_FULL / STREAM_WRITABLE follow each stream's flow window; past core's stall limit
  (`E_RESET(RESET_STALLED)`) a call whose head is unsent ends `RESOURCE_EXHAUSTED`.
* A call accepted while the events held for core are past their high-water mark (core is not taking
  them) is answered `UNAVAILABLE` here and never reaches core.
* A valid `grpc-timeout` on an accepted call bounds it on the host monotonic clock; expiry ends it
  `DEADLINE_EXCEEDED` and resets its stream for core.

## Config

Configured under the `grpc` module name (the former name of the plugin). The settings keep their 1.5.5 paths
(`transport-grpc/settings.schema.json`; unknown keys and `null` are refused):

| key | meaning | default |
|---|---|---|
| `limits.upstream_request_timeout_secs` | a dialled call's deadline when core states none, in seconds (above 0) | `300` |
| `limits.request_body_max_bytes` | the largest message payload, in bytes (above 0) | `33554432` |

The plugin has no data and no older settings shape (no 1.5.5 config can hold a transport instance), so `open`'s
own migration is a single read of the current shape and writes nothing back.

## Build

CI builds the release image with the `dropped-in` feature of `busbar-transport-grpc-plugin`.

## Tests

The plugin's plain unit tests cover the settings and the engine; `testing/conformance/cases.toml` (the transport and migrate cases) is run in CI by `busbar-plugin-conformance` against the built image. The engine's unit tests run against a real HTTP/2 peer (`hyper`'s own client and
server over a `MemIo` each).

## License

Apache-2.0. See [LICENSE](LICENSE).
