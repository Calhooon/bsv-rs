### Docs: the WebSocket auth transport's read-deadline wording states the reset condition precisely (#1489)

The `WebSocketTransport` receive loop's documentation (the root guide's inbound-read row, the transports module guide, the loop's struct doc and its inline comments) states that the read deadline is reset on each inbound message or control frame, so a responsive or keepalive-pinging peer keeps the connection. The behaviour and the wire are unchanged and no public item moves; the receive loop is pinned as before by `a_silent_server_releases_the_receive_task_at_the_read_deadline_1162` and `a_frame_inside_the_read_deadline_keeps_the_connection_1162` in `src/auth/transports/websocket_transport_tests.rs`.

### Notes: cross-SDK parity (#1489)

go-sdk sets its connection deadline at each send (`conn.SetDeadline(time.Now().Add(t.readDeadline))`, `auth/transports/websocket_transport.go:84` at `2ca481c`), a difference of clock recorded in the cross-SDK divergence list; `ts-stack@edf6e03` has no raw-WebSocket auth transport.
