# Credential Lease Registry — Architecture

Every long-lived credential is a liability with a countdown. The registry records metadata only — never values — and surfaces the risk that dark-date expiries and orphaned keys create during incidents.

```mermaid
flowchart LR
    Mint([Mint<br/>API key / cert / token]) --> Register
    Register{{"Register<br/>id, kind, owner, expiry,<br/>rotation window,<br/>fingerprint (12-hex)"}}
    Register --> Ledger[(Ledger<br/>lease, owner, expiry, state,<br/>history, orphan flag)]
    Ledger --> Watch{{"Watch<br/>OK · RENEW_SOON · EXPIRED<br/>UNKNOWN_EXPIRY (highest risk)"}}
    Watch --> Report[/"Report<br/>risk-ranked list<br/>/metrics + journal"/]
    Watch --> Renew{{"Renew<br/>actor + timestamp<br/>history appended"}}
    Renew --> Ledger
    Ledger --> Metrics[/"Prometheus /metrics<br/>days_remaining + state_count"/]

    classDef mint fill:#EEF2FF,stroke:#4F46E5;
    classDef registry fill:#1E1B4B,stroke:#1E2761,color:#fff;
    class Mint mint;
    class Register,Watch,Renew registry
```

Re-export the image committed at `docs/images/architecture.svg`:

```bash
npx --yes @mermaid-js/mermaid-cli -i docs/ARCHITECTURE.md -o docs/images/architecture.svg
# or extract the block above to /tmp/mermaid.mmd and render:
# npx @mermaid-js/mermaid-cli -i /tmp/mermaid.mmd -o docs/images/architecture.svg
```

No secret store is required to render — `mermaid-cli` is sufficient. See `docs/images/README.md` for re-export hygiene.

## Honesty rules (the contract this diagram encodes)

Every rule is tested:

* Value submission → `400 refusing registration: payload carries 'value'` — the registry stores metadata only, never secrets — `tests/unit/test_lease.py`
* UNKNOWN_EXPIRY outranks EXPIRED in risk order; orphans outrank owned leases at every state — `tests/unit/test_lease.py`
* Fingerprint is a 12-hex SHA-256 prefix for identity, not a credential store
* Renewal appends to history with actor and timestamp — `tests/integration/test_registry.py`
* Single-replica, process-local — production would back with platform database
