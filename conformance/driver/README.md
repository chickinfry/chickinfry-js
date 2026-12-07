# TypeScript realtime conformance driver

This private Node entrypoint implements protocol 2 and `realtime-v1` for the
RT-DX-01 diagnostic in the shared `sdk-realtime` profile. It also supports the
C-11 device signup restart variant in the separate `data-signup-restart`
bundle. The device signup fixture shares the runner's directory across
independent processes and uses the generated required-auth SDK. Cases outside
these supported driver paths remain unimplemented. The driver consumes the product-generated SDK
paths supplied by the coordinator and reads credential records only from fd 3.
The auth-free realtime fixture uses `createClient` with `HttpTransport` or
`BrowserHttpTransport`; the shared runner selects the transport and owns faults
and assertions. The generated browser-session entrypoint is checked by the CLI
generator tests separately.

`main.mjs` starts the subscription through the generated `probe.subscribe`
operation and consumes its `events` and `unsubscribe` methods. Its customer
gap callback invokes the generated `probe.list` operation. It reports observations without reading the suite's expected values.
Observation waits remain concurrent with release and cancellation commands.

`hooks.mjs` is an isolated Node module loader. It loads the pinned runtime source
and generated TypeScript directly, verifies exact instrumentation anchors, sets
the private recovery queue capacity to 512, permits only the runner's exact
loopback WebSocket endpoint, and measures internal receive/cleanup checkpoints.
The original socket callback is retained when dispatch is held, so releasing it
exercises the SDK's existing generation guard. Runtime source and public package
exports are unchanged. None of this directory is included by `npm pack`.

Run the driver checks with `node --test conformance/driver/test.mjs`.
The shared CLI runner rewrites only `driverCommit` in `driver.json` to the
reviewed registry commit; its complete hashed runtime and driver input list is
verified before execution. Recreate that list after changing any listed input.
