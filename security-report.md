# LocalSend Security Assessment — GHSA-Style Drafts

**Repository under test:** `localsend/localsend` (validation fork: `brx-zyy/localsend`)  
**Validation branch:** `security-validation-ls001-ls002`  
**Validation commit:** `f5fac8ffdaa23d1f608433338c5b7533722b58be`  
**Validation run:** [GitHub Actions run 48758782518](https://github.com/brx-zyy/localsend/actions/runs/48758782518)  
**Scope note:** Tests were run against the signaling server and the production JSON-body collector in an isolated GitHub Actions runner. No upstream changes or disclosure were made.

---

## Finding LS-001 — Unbounded buffering of JSON request bodies

### Summary
The shared `CollectToJson` implementation consumes an entire Hyper request body with `Incoming::collect()`, converts it to a byte buffer, and only then deserializes JSON. There is no application-level byte limit in this helper. The validation test sent a 12 MiB JSON body through the production collector and confirmed that the complete body was accepted and materialized.

### Affected component
- `packages/core/src/http/server/common/collect_to_json.rs`
- Callers include JSON request handlers in `packages/core/src/http/server/v2.rs` and `packages/core/src/http/server/v3.rs`.

### Technical details
The implementation is effectively:

```rust
let bytes = self.collect().await?.to_bytes();
serde_json::from_slice::<T>(&bytes)
```

The body is fully accumulated before JSON parsing. No maximum byte count or streaming rejection is enforced here. A remote caller able to reach a handler using this helper can therefore cause the process to buffer attacker-controlled request data before the handler validates the parsed fields.

### Proof of concept / validation
The regression-style test added at `packages/core/src/http/server/common/collect_to_json.rs` starts a local Hyper HTTP/1 server using the production `CollectToJson` implementation, sends a JSON document containing a 12 MiB string, and asserts that the server returns `200 OK` and reports the complete string length.

GitHub Actions result:
- Workflow: [run 48758782518](https://github.com/brx-zyy/localsend/actions/runs/48758782518)
- Job: `reproduce` — completed successfully.
- Step: `Reproduce LS-001 oversized JSON body collection` — completed successfully.

### Security impact
The helper permits unbounded request-body buffering at this layer. If an exposed application endpoint invokes it without an earlier request-size limit, an unauthenticated network peer may consume memory with oversized JSON requests and potentially degrade service availability.

**Important limitation:** The passing test proves the production collector accepts and buffers 12 MiB. It does not yet prove that a complete, normally configured LocalSend application endpoint can be driven remotely to exhaust memory or crash. Endpoint-level reachability, configuration, concurrency, and practical resource impact still need to be confirmed before describing this as a remotely exploitable denial of service.

### Recommended remediation
- Enforce a configurable maximum body size while streaming, before retaining the complete body.
- Stop reading and return HTTP 413 when the limit is exceeded.
- Apply the limit consistently to every handler using `CollectToJson`.
- Add boundary tests for just-under-limit and over-limit bodies.

### GHSA metadata status
- **CWE:** CWE-400 — Uncontrolled Resource Consumption (candidate mapping).
- **Severity / CVSS:** Not assigned; endpoint-level impact is not yet demonstrated.
- **Affected versions:** Not established. Determine from the upstream release/tag containing this implementation.
- **Patched versions:** None known.
- **Disclosure readiness:** Candidate only; needs an end-to-end test against an actual enabled application endpoint and a measured impact demonstration.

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
- Workflow: [run 48758782518](https://github.com/brx-zyy/localsend/actions/runs/48758782518)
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
- **Affected versions:** Not established. Confirm the upstream release/tag and whether the standalone signaling server is part of supported deployments.
- **Patched versions:** None known.
- **Disclosure readiness:** Demonstrated server-side weakness, but not yet GHSA-ready for a general LocalSend client impact claim. Confirm the intended deployment model and whether the signaling feature is enabled in any supported release/configuration.

---

## Validation summary

| Check | Result | What it proves |
|---|---|---|
| 12 MiB JSON body through production collector | PASS | No body-size cap in `CollectToJson`; full body is accepted |
| Negative-control signaling room | PASS | Different claimed IP produces a separate room |
| Forged X-Forwarded-For room join | PASS | Attacker can join victim's room by spoofing the header |
| Attacker OFFER relay | PASS | Server forwards attacker-controlled OFFER data to victim WebSocket |
| Client-side WebRTC negotiation | NOT PROVEN | Client feature is currently marked disabled; no successful peer connection was demonstrated |
| Actual application endpoint memory exhaustion | NOT PROVEN | Collector test is not an end-to-end crash/DoS test |

## Overall assessment

There are two reproducible implementation weaknesses, but neither should be submitted as a confirmed high-severity advisory yet.

- **LS-001** is the stronger candidate for further validation: prove the oversized body reaches an enabled application endpoint and measure memory/resource impact under controlled concurrency.
- **LS-002** is conclusively reproducible at the standalone signaling-server layer. Its advisory impact depends on whether the signaling service is supported and enabled in a real deployment, and whether a trusted proxy is part of the deployment architecture. Do not claim WebRTC session takeover or file theft based on the current evidence.

Do not publish the validation branch as a fix. It contains test-only changes and this report; it does not remediate either issue.
