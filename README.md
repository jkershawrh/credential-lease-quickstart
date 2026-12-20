# No Credential Goes Dark

The failure this quickstart exists for was measured three times in one week
on a real lab: an API key minted with its expiry **never recorded** (the
stack goes dark on a date nobody wrote down), keys lost to tooling failures
with no list endpoint to find them, and a standing shared credential whose
rotation was a coordinated release event. In production, the same class is a
cloud incident: a leaked key whose owner, scope, and expiry nobody could
state during response.

The **credential lease registry** inverts the default: an unregistered
credential is the anomaly, and a registration without an expiry is the
*highest* risk state — because a dark date cannot be planned around.

```
register  ──▶ metadata only: id, kind, owner, expiry, window, fingerprint
               (a value field is REFUSED loudly — the registry must never
               become a place credentials live)
watch     ──▶ four states: OK · RENEW_SOON · EXPIRED · UNKNOWN_EXPIRY
renew     ──▶ rotations recorded with actor and history — "was this
               rotated?" is a query, not archaeology
report    ──▶ worst first: orphans and unknown expiries lead the risk
               report; /metrics exports days-to-expiry per lease
```

## The states and their rank

| State | Meaning | Risk rank |
|---|---|---|
| `UNKNOWN_EXPIRY` | no expiry recorded | **1 — highest**: unplannable |
| `EXPIRED` | the countdown finished | 2 |
| `RENEW_SOON` | inside the rotation window | 3 |
| `OK` | outside the window | 4 |
| `REVOKED` | off the books, on the record | 5 |

Orphans (no owner) rank above owned leases at every state.

## Run it

```sh
python3 -m pip install pyyaml pytest
make test-all                                     # the five-stage matrix
LEASE_CONFIG=src/policy.yaml python3 src/lease.py
# register a dark lease — the measured failure, on purpose:
curl -s localhost:8080/api/v1/leases -H 'Content-Type: application/json' \
  -d '{"lease_id":"standing-shared","kind":"api-key","owner":null,"expires_at":null}'
curl -s localhost:8080/api/v1/leases            # the risk report, worst first
```

## The contract

| Env var | Meaning |
|---|---|
| `LEASE_LISTEN` | listen address, default `0.0.0.0:8080` |
| `LEASE_CONFIG` | policy YAML (defaults, e.g. rotation window) |
| `LEASE_JOURNAL` | append the JSONL journal here (empty = in memory) |

## What this does not claim

- **The registry verifies nothing and holds no secrets.** It does not check
  that a credential still works, does not rotate anything itself, and never
  stores values — it is the accounting layer, not the enforcement layer.
  Pair it with the key-broker for rotation-with-teeth and the passport for
  short-lived credentials that need no registry at all.
- **Fingerprints are identity, not security.** The 12-hex prefix recognizes
  the same key across registrations; it is not a secret store.
- **Single-replica, process-local** — a real estate would back it with the
  platform's database and drive it from provisioning events.

## Evidence

- [validation matrix](tests/validation_matrix.yaml)
- [claim registry](tests/claim_registry.yaml)

Provenance: the three measured failures are this session's own record (the
2027-03-16 unrecorded expiry, the two orphaned mint attempts, the standing
`kube:admin` key), plus the RHDP GCP incident class. The design pairs with
[agent-passport-quickstart] (credentials that expire before they leak need
no registry) and [key-broker-quickstart] (rotation without client events).

[agent-passport-quickstart]: https://github.com/jkershawrh/agent-passport-quickstart
[key-broker-quickstart]: https://github.com/jkershawrh/key-broker-quickstart

Licensed under the [Apache License 2.0](LICENSE).
