# busbar-transport-grpc

The `grpc` transport for Busbar 1.6.0. It carries gRPC calls over HTTP/2 on both accepted and dialled connections. It is not linked into the default Busbar 1.6.0 distribution. It ships as a signed drop-in plugin: put the signed tarball in the Busbar `plugins/` directory to load it.

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `transport` | `busbar-transport-grpc` / `grpc` | `busbar-transport-grpc-plugin` (cdylib), `busbar-transport-grpc` (logic) | 1.6.0 | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

## Overview

Busbar core owns these parts of every connection:

- listeners, sockets, TLS and ALPN
- accept and dial
- every routing, authentication and refusal decision

This plugin is a framer. On an accepted connection, it turns the connection's bytes into gRPC calls, one stream per call. On a dialled connection, it turns the streams core opens into bytes. It runs `hyper`'s HTTP/2 server and client over the plugin SDK's in-plugin `MemIo`. It opens no socket, dials nothing and does no TLS.

| Area | Behavior |
|---|---|
| Protocol negotiation | `offer` advertises ALPN `h2` on both sides. A connection with no ALPN agreement is treated as cleartext HTTP/2 by prior knowledge. Any other agreed protocol is refused. |
| Default dial headers | On the dialling side, `offer` also supplies `content-type: application/grpc` and `te: trailers`. Core adds each one that a call's head is missing, before authentication signs the head. |
| Dial encodings | A dialled call always states `grpc-accept-encoding: identity`, replacing any value in core's head, because the framer reads identity messages only. A head whose `grpc-encoding` is not `identity` is not sent, and the call fails with `INTERNAL`. |
| Message framing | A stream carries gRPC's length-prefixed frames as a byte stream: `STREAM_BODY` with flags `0`. Each frame is checked in constant memory as it passes:<br>- A compressed or invalid flag fails the call with `INTERNAL`.<br>- A message larger than `limits.request_body_max_bytes` fails the call with `RESOURCE_EXHAUSTED`.<br>- A stream that ends inside a message fails the call with `INTERNAL`. |
| Outbound deadline (`emit(E_HEAD)` on a dial) | When core states a budget (`H_BUDGET_NS`), `grpc-timeout` is written from it. The value uses the finest unit that fits in gRPC's eight digits and never exceeds the budget. The transport strips any `grpc-timeout` supplied on the head and sends none without a budget. A dialled call with no answer by its deadline ends with `DEADLINE_EXCEEDED`. |
| Inbound deadline | A valid `grpc-timeout` on an accepted call bounds the call on the host monotonic clock. When it expires, the call ends with `DEADLINE_EXCEEDED` and its stream is reset for core. |
| Refusals (`emit(E_REFUSE)`) | Produces a trailers-only response. `grpc-status` is mapped from the HTTP-style status and `grpc-message` carries core's text (percent-encoded). If a head was already sent, these go out as trailers instead. |
| Response headers (`emit(E_HEAD)`) | On an accepted call, response headers are staged until the first message, trailers, or end of stream so early refusals or errors produce a single trailers-only frame. Bidi clients that wait for initial response headers before sending their first message should account for this. |
| Trailers and close | `emit(E_TRAILERS)` before any message produces one trailers-only frame. `emit(E_CLOSE)` sends an HTTP/2 GOAWAY. |
| Flow control | `S_MULTIPLEX` is advertised with the configured HTTP/2 receive windows, and `emit(E_CONSUMED)` is accepted. A dialled answer reopens its receive window only by the bytes core states consumed, also after it ended; an accepted request reopens its window as it is read. `STREAM_FULL` and `STREAM_WRITABLE` follow each stream's HTTP/2 flow window. Core can reset a call that passes its stall limit with `E_RESET(RESET_STALLED)`. If that call's head was not yet sent, it ends with `RESOURCE_EXHAUSTED`. |
| Backpressure | While the events held for core are past their high-water mark (core is not taking them), a newly accepted call is answered `UNAVAILABLE` here and never reaches core. |
| Stream resets | A remote `RST_STREAM` code is mapped to the matching gRPC status (`REFUSED_STREAM` and remote `GOAWAY` before response headers emit `STREAM_RESET` with `RESET_NOT_PROCESSED` so core can retry safely). |

## Configuration (Busbar 1.6.0)

`busbar-transport-grpc` is a drop-in plugin. To use it:

1. Turn on plugin loading in the Busbar config.
2. Place the signed `busbar-transport-grpc` tarball in the plugins directory.

```yaml
plugins:
  enabled: true
  dir: plugins

limits:
  upstream_request_timeout_secs: 300
  request_body_max_bytes: 33554432
```

Busbar selects the transport under the module name `grpc` (its former name) and projects top-level `limits` into the plugin's settings object using literal dotted keys matching [`transport-grpc/settings.schema.json`](transport-grpc/settings.schema.json). Unknown keys and `null` values are refused. For the full plugin loading reference, see the [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md).

```json
{
  "limits.upstream_request_timeout_secs": 300,
  "limits.request_body_max_bytes": 33554432
}
```

| Key | Meaning | Default |
|---|---|---|
| `limits.upstream_request_timeout_secs` | Deadline for a dialled call when core states none, in seconds. Must be greater than 0. | `300` |
| `limits.request_body_max_bytes` | Largest allowed message payload, in bytes. Must be greater than 0. | `33554432` |

For production listeners, configure TLS in Busbar core. Core handles TLS and ALPN negotiation; the plugin advertises `h2` and checks the negotiated protocol when it receives the connection, with `https` as the call origin scheme. Cleartext HTTP/2 by prior knowledge is for local development only.

## Upgrading from 1.5.5

- **Settings:** the settings keep the paths they had in Busbar 1.5.5, under the same `grpc` module name.
- **Migration:** the plugin stores no data and has no older settings shape, because no 1.5.5 config could hold a transport instance. The plugin's migration, done in `open`, reads the current shape once and writes nothing back.

## Building & Testing

The workspace has two crates:

- `busbar-transport-grpc`: the logic crate, an rlib.
- `busbar-transport-grpc-plugin`: the cdylib packaged as the drop-in image.

To build the drop-in image, use the `dropped-in` feature. It is the only build that exports the `busbar_plugin` symbol:

```sh
cargo build --release -p busbar-transport-grpc-plugin --features dropped-in
```

The ordinary Rust tests exercise the linked plugin.

```sh
cargo test --workspace
```

The separate conformance suite exercises the built image. For `testing/conformance/grpc-interop.sh`, set `BUSBAR_PLUGIN_CDYLIB` to the library's absolute path (`libbusbar_transport_grpc_plugin.so` on Linux or `.dylib` on macOS).

### Test coverage

- **Unit tests:** settings parsing and the HTTP/2 engine. The engine tests run against a real HTTP/2 peer: `hyper`'s own client and server, each over a `MemIo`.
- **Wire golden recorder:** the plugin crate's dev-dependency turns on the test-only `golden` feature of `busbar-transport-grpc`. No shipped build includes that feature.
- **Conformance cases:** `testing/conformance/cases.toml` runs transport and migration conformance cases against the built plugin image.

More documentation:

- [CONTRIBUTING.md](CONTRIBUTING.md): development workflow
- [SECURITY.md](SECURITY.md): vulnerability reporting
- [docs/diagnostics.json](docs/diagnostics.json): the plugin's diagnostics catalogue

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
