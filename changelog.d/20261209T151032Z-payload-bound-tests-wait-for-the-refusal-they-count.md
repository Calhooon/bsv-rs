### Tests: the two multipart payment tests that send megabytes read the refusal they count on every run

- **What changed.** The tests of a prepared request past the payload bound and of a body past the body bound with its part give their client a response deadline of ten minutes, where they ran under the harness's 2,000 ms, and the helper they share prints the refusal beside each count it asserts.
- **Why.** Each test sends a request of several megabytes before any payment is asked for, and the harness's deadline bounds each round trip. On one slow runner the 16 MiB request took longer than the deadline, so the client refused it as timed out before the server's 402 came back, no payment was made, and the test read no action where it counted one. That is the deadline doing what it is set to do, not a fault of the client: the test now gives the deadline no part in what it counts, and a refusal other than the one meant names itself.
- **What moves.** Nothing a caller sees: no line of the library changes. With the payload bound's check removed the test still fails, naming the refusal it read.
- **Migration.** None. Parity: none.
