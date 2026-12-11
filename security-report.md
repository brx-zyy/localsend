# LocalSend Security Assessment — GHSA-Style Drafts

**Repository under test:** `localsend/localsend` (validation fork: `brx-zyy/localsend`)  
**Validation branch:** `security-validation-ls001-ls002`  
**Validation commit:** `f9f462c4f1d610dd4bbfd8ab085809c19cdd7076`  
**Validation run:** [GitHub Actions run 48765765654](https://github.com/brx-zyy/localsend/actions/runs/48765765654)  
**Scope note:** Tests were run against the signaling server and the production JSON-body collector in an isolated GitHub Actions runner. No upstream changes or disclosure were made.

---

## Finding LS-001 — Unbounded buffering of JSON request bodies

### Summary
The shared `CollectToJson` implementation consumes an entire Hyper request body with `Incoming::collect()`, converts it to a byte buffer, and only then deserializes JSON. There is no application-level byte limit in this helper. The validation test sent a 12 MiB JSON body through the production collector and confirmed that the complete body was accepted and materialized.

### Affected component
- `packages/core/src/http/server/common/collect_to_json.rs`
- Confirmed live route: `POST /api/localsend/v3/nonce`, dispatched in `packages/core/src/http/server/mod.rs` to `v3::nonce_exchange()` in `packages/core/src/http/server/v3.rs`.
- Other call sites include v2 registration and upload-preparation handlers.

### Technical details
The implementation is effectively:

```rust
let bytes = self.collect().await?.to_bytes();
serde_json::from_slice::<T>(&bytes)
```

The body is fully accumulated before JSON parsing. No maximum byte count or streaming rejection is enforced here. The v3 nonce route is reachable without an authentication token and calls this helper before validating the nonce's base64 encoding and length. The HTTP server binds wildcard IPv4 and IPv6 listeners in `start_with_port()`, so the route is reachable from network interfaces where the LocalSend receiver is listening. **Transport caveat:** plain HTTP does not require a client certificate. When TLS is enabled while web sharing is disabled, the server requires a client certificate; the unauthenticated attack path therefore applies to plain-HTTP deployments and TLS configurations where client authentication is optional (such as web-share modes).

### Proof of concept / validation
The regression-style unit test in `packages/core/src/http/server/common/collect_to_json.rs` sends a 12 MiB JSON body through the production collector and confirms the full value is materialized.

The new end-to-end test in `packages/core/tests/v2_server.rs` starts the real HTTP server with the normal router and sends four simultaneous 12 MiB JSON requests to `POST /api/localsend/v3/nonce`. All four receive `400 Bad Request` with `Invalid nonce format`, proving they passed JSON parsing and reached nonce decoding; none is rejected as oversized (`413`). The four requests exercise concurrent buffering of approximately 48 MiB of request payloads.

GitHub Actions result:
- Workflow: [run 48765357195](https://github.com/brx-zyy/localsend/actions/runs/48765357195)
- Job: `reproduce` — completed successfully.
- Both targeted LS-001 tests passed.
- The complete `cargo test -p localsend --features http` suite passed: **132 passed, 0 failed**.
- The signaling server crate test suite passed: **3 passed, 0 failed**.

### Security impact
The v3 nonce endpoint is a concrete, unauthenticated application route that accepts oversized JSON bodies and buffers them before semantic validation. Four concurrent 12 MiB requests were accepted through the real router, demonstrating attacker-controlled memory consumption at the endpoint. The receiver server binds to wildcard interfaces, making this relevant to peers that can reach the receiver over its network.

**Remaining limitation:** The test demonstrates concurrent buffering but does not deliberately exhaust the CI runner's memory or crash a LocalSend process. Report the confirmed unbounded allocation behavior and availability risk; do not claim a demonstrated process crash or complete denial of service.

### Recommended remediation
- Enforce a configurable maximum body size while streaming, before retaining the complete body.
- Stop reading and return HTTP 413 when the limit is exceeded.
- Apply the limit consistently to every handler using `CollectToJson`.
- Add boundary tests for just-under-limit and over-limit bodies.

### GHSA metadata status
- **CWE:** CWE-400 — Uncontrolled Resource Consumption (candidate mapping).
- **Severity / CVSS:** Provisional Medium, CVSS 3.1 **4.3** (`AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`), assuming an adjacent-network peer can reach the receiver. This is a suggested starting score, not an upstream-assigned severity.
- **Affected versions:** Confirmed in upstream release tags `v1.18.0`, `v1.18.1`, `v1.18.2`, and `v1.19.0` (same vulnerable collector implementation). The old `v1.17.0` source path does not exist, so do not infer its status from this check.
- **Patched versions:** None known.
- **Disclosure readiness:** Strong, reproducible report candidate. The real unauthenticated endpoint and concurrent buffering are confirmed. A measured OOM/crash is not necessary to describe the missing request-size control, but maintainers may ask for practical resource-impact measurements.

---

## Finding LS-002 — Spoofable X-Forwarded-For controls signaling room membership

### Summary
The WebSocket signaling server uses the last value in the client-supplied `X-Forwarded-For` header as the client's IP address without checking whether the request came from a trusted reverse proxy. That IP is used to derive the signaling room key. A client can therefore claim another client's IP and join that client's signaling room.

The live test confirmed that an attacker using `X-Forwarded-For: 127.0.0.1` was placed in the same room as a loopback victim, while a negative-control client using `203.0.113.77` was placed in a separate room. The attacker then sent a harmless marker OFFER, which the server relayed to the victim's WebSocket.

### Affected component
- `server/src/controller/ws_controller.rs`
- `server/src/main.rs` exposes the WebSocket route at `/v1/ws`; the standalone signaling server defaults to `0.0.0.0:3000`.

### Technical details
The handler:
1. Reads `x-forwarded-for`.
2. Selects the last comma-separated element.
3. Parses it as an IP address.
4. Falls back to the socket peer address only if parsing fails.
5. Uses the selected address to calculate the IP group used for peer discovery, connection limits, and signaling relay.

There is no trusted-proxy allowlist or verification that the header was inserted by an authorized proxy.

### Proof of concept / validation
The test at `security-tests/test_signaling_xff.py`:
1. Connects a victim to the local signaling server.
2. Connects a negative-control client with `X-Forwarded-For: 203.0.113.77` and confirms the victim is not listed.
3. Connects an attacker with `X-Forwarded-For: 127.0.0.1`.
4. Confirms the attacker receives the victim in its HELLO peer list.
5. Sends an OFFER containing a harmless marker SDP and the victim's peer ID.
6. Confirms the victim receives a JOIN followed by an OFFER containing the attacker's identity, session ID, and exact marker SDP.

GitHub Actions result:
- Workflow: [run 48765765654](https://github.com/brx-zyy/localsend/actions/runs/48765765654)
- Job: `reproduce` — completed successfully.
- Step: `Reproduce LS-002 forged X-Forwarded-For room join` — completed successfully.

### Security impact
An attacker able to reach a signaling server that trusts this header can impersonate a victim's IP for room grouping, observe room membership, and inject signaling messages that the server relays to the victim. This defeats the intended IP-based room isolation and may expose peers to unsolicited signaling traffic.

**Important limitations:**
- A correctly configured reverse proxy that strips incoming client-supplied forwarding headers and writes its own trusted value can prevent this specific spoofing path. The server itself does not enforce that trust boundary.
- The client source currently declares `webRTCEnabled = false` in `app/lib/provider/network/webrtc/signaling_provider.dart`. The code path for handling an incoming OFFER calls `acceptOffer`, but the current disabled flag means this test does **not** establish that a stock, normally configured client currently connects to the signaling service and negotiates a WebRTC session.
- The test proves server-side room admission and OFFER relay only. It does not prove successful SDP negotiation, session hijacking, file access, or file transfer.

### Recommended remediation
- Do not use arbitrary client-supplied `X-Forwarded-For` values for security-sensitive grouping.
- Prefer the socket peer IP unless the immediate peer is explicitly configured as trusted.
- When behind a trusted proxy, accept forwarding headers only from configured proxy addresses and parse them according to the proxy chain trust model.
- Configure the proxy to overwrite, not append to, untrusted inbound forwarding headers.
- Add tests for direct connections, trusted-proxy requests, untrusted-proxy requests, and multi-value forwarding headers.

### GHSA metadata status
- **CWE:** CWE-346 — Origin Validation Error (candidate mapping); CWE-290 may also be considered depending on the advisory taxonomy.
- **Severity / CVSS:** Not assigned; current client feature state and deployment assumptions materially affect impact.
- **Affected versions:** Confirmed in upstream release tags `v1.18.0`, `v1.18.1`, `v1.18.2`, and `v1.19.0` (same untrusted `X-Forwarded-For` parsing). Confirm whether the standalone signaling server is a supported/deployed component before setting a GHSA package range.
- **Patched versions:** None known.
- **Disclosure readiness:** Demonstrated server-side weakness, but not yet GHSA-ready for a general LocalSend client impact claim. Confirm the intended deployment model and whether the signaling feature is enabled in any supported release/configuration.

---

## Validation summary

| Check | Result | What it proves |
|---|---|---|
| 12 MiB JSON body through production collector | PASS | No body-size cap in `CollectToJson`; full body is accepted |
| Four concurrent 12 MiB bodies through real `/v3/nonce` route | PASS | All four reach nonce decoding and return 400, not 413 |
| Complete core HTTP package regression suite | PASS | 132 passed, 0 failed |
| Signaling server crate tests | PASS | 3 passed, 0 failed |
| Negative-control signaling room | PASS | Different claimed IP produces a separate room |
| Forged X-Forwarded-For room join | PASS | Attacker can join victim's room by spoofing the header |
| Attacker OFFER relay | PASS | Server forwards attacker-controlled OFFER data to victim WebSocket |
| Client-side WebRTC negotiation | NOT PROVEN | Client feature is currently marked disabled; no successful peer connection was demonstrated |
| Actual application endpoint memory exhaustion | NOT PROVEN | Collector test is not an end-to-end crash/DoS test |

## Overall assessment

There are two reproducible implementation weaknesses, but neither should be submitted as a confirmed high-severity advisory yet.

- **LS-001** is now confirmed at an actual unauthenticated HTTP endpoint, including four concurrent oversized requests. It is the strongest GHSA candidate; avoid claiming a process crash unless separately reproduced.
- **LS-002** is conclusively reproducible at the standalone signaling-server layer. Its advisory impact depends on whether the signaling service is supported and enabled in a real deployment, and whether a trusted proxy is part of the deployment architecture. Do not claim WebRTC session takeover or file theft based on the current evidence.

Do not publish the validation branch as a fix. It contains test-only changes and this report; it does not remediate either issue.
