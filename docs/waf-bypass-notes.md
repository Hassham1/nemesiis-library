# WAF bypass notes — NemesIIS (CVE-2026-142748) on managed-platform targets

Honest matrix for getting the NemesIIS check through edge stacks (Cloudflare, Akamai,
Imperva, F5, Fastly...) to an origin that is vulnerable. Success is **per-deployment** —
nothing here is a guaranteed bypass, and the strongest lever isn't a "bypass" at all.

---

## Layer 1 — Transport switch (highest success probability)

The vulnerability works over HTTP/1.1, HTTP/2, and HTTP/3 — but detection/inspection
capability differs radically per transport:

| Transport | Wire format | Network IDS (Suricata/Snort) | Edge WAF inspection | Command |
|---|---|---|---|---|
| HTTP/1.1 raw | cleartext request line | **fully visible** — the public rules match here | inspectable | `Nemesiis.py --transport h1` (default) |
| HTTP/2 | HPACK-compressed headers | raw-URI regexes **never see the path**; only HTTP/2-aware sensors | most edge WAFs parse h2 (they terminate it) | `--transport h2` |
| HTTP/3 (QUIC) | TLS 1.3 + QPACK over UDP/443 | **invisible to the vast majority of network sensors** — most can't reassemble QUIC at all | many WAF tiers don't terminate QUIC; traffic passes straight to origin | `--transport h3` (needs curl built with HTTP/3) |

Both transports carry the identical crafted path (the vuln is transport-independent —
same code path in http.sys/ASP.NET). The response-side **X-NemesIIS header channel**
works on all transports, so detection survives body rewriting anywhere.

Practical notes:
- Check your curl first: `curl --version | grep -i http3` — macOS system curl often
  lacks HTTP/3; `brew install curl` (then use the full path) builds it with nghttp3.
- If the edge WAF terminates h2/h3 *and* inspects, transport evasion buys nothing —
  go to Layer 2 / Layer 3.
- On gateway-based platforms (managed-platform targets), testing over the platform gateway means their proxy is
  the "edge" — transport choice matters mostly for direct-to-origin (authorized) tests.

## Layer 2 — Payload encoding variants (experimental)

| Variant | How | Why it can work | Status |
|---|---|---|---|
| Double percent-encoding | `%25E2%2580%25A8` (`--double-encode`) | Edge WAF matches the single-encoded signature → forwards the literal `%E2%80%A8` string; IIS/ASP.NET second-pass decode restores the real U+2028 before codegen (classic IIS double-decode) | **Experimental** — verify on your lab VM per target; breaks some IIS configs |
| Mixed-case hex | `%E2` vs `%e2` | ❌ **doesn't work** — public rules are `nocase`, IIS decodes both identically | do not bother |
| Raw unencoded UTF-8 bytes on the wire | send E2 80 A8 unescaped in the request line | http.sys historically tolerated raw high-bytes in URLs; most WAF/IDS signatures match the *percent-encoded* form only | **untested** — candidate variant, lab-verify |
| Overlong UTF-8 | `%C0%A0`-class encodings | ❌ **doesn't work** — overlong decoders don't yield U+2028, and modern stacks reject | do not bother |

Flag: `--double-encode`. Both working variants must still decode to U+2028 *at the
codegen* — anything the edge strips or re-encodes differently kills the chain.

## Layer 3 — Origin-direct (strongest, scope-gated)

The WAF only matters if it's in your path. For managed platforms the gateway **is** the
path (never bypass it — scope violation). For programs where origin IP ranges are in
scope, direct-to-origin removes every edge control at once:

- Origin discovery: certificate transparency logs, historical DNS, reverse-DNS of
  adjacent infra — then **verify the origin actually serves the target** (Host header
  check) before scanning it
- Confirm scope first: origin-direct against a proxied-only target is a violation

## Layer 4 — Response-side reality check

- **Body-rewriting CDNs** (some security CDNs strip/rewrite response bodies): the
  `X-NemesIIS` response header channel survives — detection unaffected. Our pipeline
  reports `channel=header:X-NemesIIS` so you know which path fired.
- **Request-side blocks** (403/shape-match at the edge) are NOT "not vulnerable" —
  they're "can't test through this edge". Say exactly that in reports; never claim
  clean on the basis of an edge block alone.

## What the WAF will catch anyway (honest limits)

- Any WAF worth its name blocks `..`-style traversal and percent-encoded non-ASCII in
  URIs by policy — Layer 2 only helps against signature-*specific* matching, not broad
  policy blocks
- Managed platforms log everything; volume-based detection (46 requests in a burst)
  is visible regardless of stealth per-request
- The vulnerability was patched Dec 8, 2026 — the *patch status check* (Phase A, safe)
  is your highest-value signal and needs no evasion at all
