#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The official gRPC-Go client grades each case by exit status. The same client
# runs directly against the official server (control) and through the admitted
# transport (subject). This row covers the local, single-RPC plaintext cases.
# Cloud credentials, load balancing, ORCA and soak cases require other fixtures.
set -euo pipefail

: "${CONFORMANCE_OUT:?}" "${BUSBAR_PLUGIN_CDYLIB:?}" "${BUSBAR_CONFORMANCE_INPUTS:?}"
out="$CONFORMANCE_OUT"
mkdir -p "$out/upstream"
version=v1.75.1
revision=b4dc263cb692d1951a1842cc877d913d30de0559

verdict() {
    jq -n --arg status "$1" --arg reason "$2" --arg version "$version" \
        '{suite:"grpc-interop",status:$status,reason:$reason,armed:true,
          standard:"gRPC interoperability over HTTP/2",
          plan:"Official gRPC-Go local single-RPC client cases through the admitted transport in both directions over plaintext HTTP/2",
          spec_version:$version}' > "$out/verdict.json"
}

# Keep a failure record even when staging, admission or fixture startup fails.
verdict fail "gRPC interop fixture did not complete"

bundle=$(jq -er '.bundles["grpc-interop"].path' "$BUSBAR_CONFORMANCE_INPUTS")
# The runner is the engine-green busbar-plugin-conformance (verified against the engine release SHA256SUMS);
# the conformance gate passes its path as BUSBAR_PLUGIN_CONFORMANCE_BIN.
runner=${BUSBAR_PLUGIN_CONFORMANCE_BIN:-busbar-plugin-conformance}

server_pid=
relay_pid=
scratch=
cleanup() {
    if [[ -n "$relay_pid" ]]; then
        kill "$relay_pid" 2>/dev/null || :
        wait "$relay_pid" 2>/dev/null || :
    fi
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" 2>/dev/null || :
        wait "$server_pid" 2>/dev/null || :
    fi
    if [[ -n "$scratch" ]]; then
        rm -rf "$scratch"
    fi
}
trap cleanup EXIT
scratch=$(mktemp -d)
test -x "$bundle/client" && test -x "$bundle/server"
cases=(
    empty_unary large_unary client_streaming server_streaming ping_pong empty_stream
    timeout_on_sleeping_server cancel_after_begin cancel_after_first_response
    custom_metadata
    unimplemented_method unimplemented_service
)
# Not run: status_code_and_message and special_status_message require the far end's grpc-message to arrive verbatim.
# This transport never relays a dialled far end's grpc-message or grpc-status-details-bin (S-GRPC-MSG,
# transport-grpc/src/engine.rs fixed_status): the code is kept, the words become a fixed sentence. Both cases are
# recorded as not-run (skipped) and declared under S-GRPC-MSG (report.json declared_not_run). The gate admits them
# only through busbar-release conformance/declared-not-run.tsv and records "not run: S-GRPC-MSG", never a pass.
not_run=(status_code_and_message special_status_message)
run_case() {
    timeout --kill-after=2s 30s "$bundle/client" \
        --server_host=127.0.0.1 --server_port="$1" --use_tls=false --test_case="$2"
}
wait_ready_file() {
    local attempt
    for ((attempt=0; attempt<100; attempt++)); do
        [[ -s "$1" ]] && return 0
        kill -0 "$2" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

port_answers() {
    ( : > "/dev/tcp/127.0.0.1/$1" ) 2>/dev/null
}
# Start the official server on a random port. A port something already answers on is another
# process's, and a server that failed to bind exits at once: the probe must reach a server that is
# still ours, else the port is given up and another tried.
start_backend() {
    local attempt
    backend=$((20000 + RANDOM % 20000))
    port_answers "$backend" && return 1
    "$bundle/server" --port="$backend" --use_tls=false >> "$out/upstream/server.log" 2>&1 &
    server_pid=$!
    for ((attempt=0; attempt<100; attempt++)); do
        kill -0 "$server_pid" 2>/dev/null || break
        if port_answers "$backend"; then
            sleep 0.2
            kill -0 "$server_pid" 2>/dev/null && return 0
            break
        fi
        sleep 0.1
    done
    kill "$server_pid" 2>/dev/null || :
    wait "$server_pid" 2>/dev/null || :
    server_pid=
    return 1
}

: > "$out/upstream/server.log"
server_ready=false
for ((tries=0; tries<5; tries++)); do
    if start_backend; then
        server_ready=true
        break
    fi
done
if [[ "$server_ready" != true ]]; then
    verdict fail "The official gRPC-Go server failed to start"
    exit 1
fi

control=pass
negative=not-red
negative_exit=0
run_case 1 empty_unary > "$out/upstream/negative.log" 2>&1 || negative_exit=$?
# The pinned client exits 1 on a fatal RPC error. A timeout or a failure to run the client
# says nothing about its ability to grade an RPC.
if ((negative_exit == 1)) && grep -Eq \
    '/TestService/EmptyCall RPC failed: +rpc error: code = Unavailable .*127[.]0[.]0[.]1:1: .*connection refused' \
    "$out/upstream/negative.log"; then
    negative=graded-red
elif ((negative_exit == 0)); then
    echo "Negative control unexpectedly accepted a call" >&2
else
    verdict fail "Negative control did not report the expected connection refusal (exit $negative_exit)"
    exit 1
fi

passed=0
failed=0
printf 'case\tcontrol_exit\tsubject_exit\n' > "$out/upstream/results.tsv"
for case_name in "${not_run[@]}"; do
    printf '%s\tnot-run\tnot-run\n' "$case_name" >> "$out/upstream/results.tsv"
done
for case_name in "${cases[@]}"; do
    control_exit=0
    run_case "$backend" "$case_name" > "$out/upstream/control-$case_name.log" 2>&1 || control_exit=$?
    if ((control_exit != 0)); then
        control=fail
    fi

    ready="$scratch/$case_name.ready"
    "$runner" transport-target "$BUSBAR_PLUGIN_CDYLIB" grpc "127.0.0.1:$backend" "$ready" \
        > "$out/upstream/relay-$case_name.log" 2>&1 &
    relay_pid=$!
    if ! wait_ready_file "$ready" "$relay_pid"; then
        verdict fail "The gRPC transport relay did not start for $case_name"
        exit 1
    fi
    subject_exit=0
    run_case "$(< "$ready")" "$case_name" > "$out/upstream/subject-$case_name.log" 2>&1 || subject_exit=$?
    kill "$relay_pid" 2>/dev/null || :
    wait "$relay_pid" 2>/dev/null || :
    relay_pid=

    printf '%s\t%s\t%s\n' "$case_name" "$control_exit" "$subject_exit" >> "$out/upstream/results.tsv"
    if ((subject_exit == 0)); then
        passed=$((passed + 1))
    else
        failed=$((failed + 1))
    fi
done

jq -n --arg version "$version" --arg commit "$revision" \
    --arg control "$control" --arg negative "$negative" \
    --argjson passed "$passed" --argjson failed "$failed" --argjson skipped "${#not_run[@]}" \
    --argjson declared "$(printf '%s\n' "${not_run[@]}" | jq -R '{case: ., guard: "S-GRPC-MSG"}' | jq -s .)" \
    '{schema:"busbar.conformance.report/1",kind:"conformance",origin:"third-party",
      suite:{name:"gRPC-Go interop",version:$version,commit:$commit},
      passed:$passed,failed:$failed,skipped:$skipped,total:($passed+$failed+$skipped),
      declared_not_run:$declared,
      controls:{control:$control,negative_control:$negative,baseline:null}}' > "$out/report.json"
# A subject pass means something only when the client grades red (negative control) and the cases
# pass against the official server (control).
if [[ "$negative" != graded-red ]]; then
    verdict fail "The negative control was not graded red: the client did not grade the cases"
    exit 1
fi
if [[ "$control" != pass ]]; then
    verdict fail "Upstream client cases failed against the official server (control)"
    exit 1
fi
if ((failed > 0)); then
    verdict fail "$failed upstream client cases failed against the transport"
    exit 1
fi
verdict pass ""
