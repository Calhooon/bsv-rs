# #1071: the HTTP auth transport completes a non-initial send on an empty 2xx body

Started from `1cff1a8a` (`origin/beta`'s tip on 2026-11-29). The issue carries no comment: no decision and no wait were recorded on it.

## What was read

- This crate: `src/auth/transports/http/handshake.rs` (`send_auth_message`), `src/auth/transports/http.rs` (`Transport::send`'s routing, `invoke_callback`), `tests/transport_handshake_refusal_366.rs` (the harness shape).
- The reference at its head, `ts-stack@57c5f130` `packages/sdk/src/auth/transports/SimplifiedFetchTransport.ts:138-189`: `#sendAuthMessage` resolves the send of any message but an initialRequest without waiting for its reply (`:179`), the initialRequest after its reply is handled (`:181`); the head also holds a message behind an empty certificateResponse's answer (`#orderBehindEmptyCertificateResponses`). At the pin `ts-stack@edf6e03` the same resolution (`:165`).
- go-sdk at `2a6559f4` `auth/transports/simplified_http_transport.go:117-173`: `allowEmpty := message.MessageType != auth.MessageTypeInitialRequest`; an empty 2xx body returns with nothing to dispatch, a non-empty body is parsed, a non-2xx answer refused, an empty body to an initialRequest `empty response body`.

## The change

`send_auth_message`, after the status check: an empty body to any message but an initialRequest returns `Ok(())` without parsing and without the callback. "Empty" is no byte at all, as go-sdk reads it; a body of white space is parsed and refused as before. The send still waits for the answer, so a non-2xx answer or a malformed non-empty body to a non-initial message stays the send's error.

## The test

`tests/auth_http_empty_reply_1071.rs`, 5 tests over wiremock ephemeral ports. RED in a scratch copy of `1cff1a8a` (`git archive`, the test file overlaid, a target dir of its own, removed after): 2 of 5 failing, `left: Err(AuthError("Unexpected end of JSON input"))`, `right: Ok(())`; the three controls (the initialRequest, the non-empty bodies, the empty 400) green on both.

## Line

On `beta` alone: the stable line takes emergency fixes only. No public shape moves; one error becomes `Ok(())`.
