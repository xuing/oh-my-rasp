# RFC for request attribution on Spring WebFlux

**Status** Implemented for the primary agent on Spring WebFlux with Reactor automatic context propagation. The [detection guide](../detection.md#spring-webflux-request-attribution) describes the supported configuration and links to the packaged probe.

A WebFlux handler can construct its publisher on one thread, subscribe on another, and resume after a scheduler switch. A single Reactor Netty event loop can also serve multiple requests between successive signals. Binding a servlet-style request to the event-loop thread for the lifetime of an HTTP exchange would attribute one client's input to another client's operations.

## Scope

Start at the Spring `WebHandler.handle(ServerWebExchange)` boundary on Reactor Netty. Capture the request method, normalized route, bounded query parameters and permitted headers in an immutable snapshot. Use an agent-private identity key in the subscriber context. Associate the snapshot with the returned publisher per subscription. Preserve the application's demand, cancellation, fusion and exception behavior. Streaming bodies and standalone Netty, Vert.x and gRPC need separate integration and verification.

At each supported subscriber callback, save the previous sink-attribution context, install the snapshot belonging to that subscriber, call the application, and restore the previous context in a finally block. A subscriber without a snapshot must see an empty request during its callback. Retry and repeat must start with fresh per-subscription decision state. Cleanup must also cover cancellation, errors, nested subscriptions and agent deactivation between entry and exit. Hook registration and removal must preserve application-owned Reactor hooks. A missing framework or incompatible method signature must leave the application running.

## Acceptance

Run a real WebFlux server with one event-loop worker. Interleave requests A and B at explicit barriers, give each a distinct URI and parameter marker, switch schedulers, then run the same recording sink from each callback. A rule configured to log only A's marker must produce exactly one event attributed to A. B's sink must complete normally and contain none of A's request data. After completion, run an unrelated task on the same worker and verify that its sink has no request. Repeat for cancellation, error, retry, nested subscriptions, context writes by application code, and agent detach. Compare business responses and latency distributions with a run without the agent.

Record the framework artifacts actually exercised by the probe in the hook-target inventory and regenerate its report before documenting a supported version. The initial implementation belongs in its own review because it changes how every request-dependent sink obtains its context.
