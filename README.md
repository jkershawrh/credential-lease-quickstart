# No Credential Goes Dark
> ✅ Published on [docs.redhat.com/learn/ai-quickstarts](https://www.docs.redhat.com/learn/ai-quickstarts) — part of the **Red Hat AI Quickstart** catalog. Source: `rhpds/showroom` via `ai-quickstart-pub`.

Register every credential with owner and expiry — orphans and unknown expiries surface first so rotations are planned, not panicked.

## Table of Contents

- [Overview](#overview)
- [Detailed description](#detailed-description)
  - [See it in action](#see-it-in-action)
  - [Architecture diagrams](#architecture-diagrams)
- [Requirements](#requirements)
  - [Minimum hardware requirements](#minimum-hardware-requirements)
  - [Minimum software requirements](#minimum-software-requirements)
  - [Required user permissions](#required-user-permissions)
- [Deploy](#deploy)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Validating the deployment](#validating-the-deployment)
  - [Delete](#delete)
- [Repository structure](#repository-structure)
- [References](#references)
- [Technical details](#technical-details)
- [Tags](#tags)

## Overview

Platform and security teams lose track of when API keys, certificates, and tokens actually expire — the date nobody wrote down is the date the stack goes dark. This quickstart deploys a credential lease registry that records every credential as metadata only (id, kind, owner, expiry, rotation window, fingerprint), ranks risk with unknown expiries and orphans first, and answers the incident question — what exists, who owns it, when does it die — from a single risk report and Prometheus metrics.

## Detailed description

In one lab week the failure was measured three times: an API key minted with its expiry never recorded, keys lost to parser failures with no list endpoint, and a standing shared credential whose rotation was a coordinated release event. In production the same class is a cloud incident: a leaked key whose owner, scope, and expiry nobody could state during response.

This quickstart deploys the credential lease registry on Red Hat OpenShift. The registry is the accounting layer, not the enforcement layer — it never holds values, never verifies a credential still works, and never rotates anything itself. Unregistered credentials are the anomaly; a registration without an expiry is the highest risk state because a dark date cannot be planned around. Four states drive watch and report: `OK`, `RENEW_SOON` (inside the rotation window), `EXPIRED`, and `UNKNOWN_EXPIRY` — with orphans outranking owned leases at every state.

Typical deployment: platform engineers run the registry and its policy defaults; service owners register leases at mint time and renew on rotation; incident responders query the risk ranked report and `/metrics` (`credential_lease_days_remaining`, `credential_lease_state_count`) to triage dark dates before they become outages. In a workshop, one `curl` that registers a lease with `expires_at: null` makes the measured failure visible — the registry's worst-first ordering in action.

### See it in action

Live validation of the four-state risk order and orphan ranking is covered by the unit and integration suites (`tests/unit/test_lease.py`, `tests/integration/test_registry.py`):

* **Interactive demo:** After install, the registry's risk report is at `GET /api/v1/leases` — register a dark lease, watch it surface first, then renew it and see the state move. See [Validating the deployment](#validating-the-deployment).
* **API demo (2 min):** `curl` sequence — register, list worst-first, renew, revoke — is reproducible with the same section.
* **Walkthrough:** [Architecture & workflow](docs/ARCHITECTURE.md) describes the register → watch → renew → report lifecycle.

### Architecture diagrams

![Credential lease lifecycle from mint through register, ledger, watch, and report with metrics](docs/images/architecture.svg)

*Architecture: mint → register (metadata only) → ledger → watch (four states, orphans first) → report & metrics. Renewals append to history; revocations stay on the record. The registry never stores values.*

Diagram source: `docs/ARCHITECTURE.md`'s `flowchart LR` (Mint → Register → Ledger → Watch → Report/Metrics, Renew loop). Re-export with `npx @mermaid-js/mermaid-cli -i docs/ARCHITECTURE.md -o docs/images/architecture.svg`.

## Requirements

### Minimum hardware requirements

**Application (lease registry):**

* CPU: 100m request / 500m limit
* Memory: 128Mi request / 256Mi limit
* No GPU required
* Minimal persistent storage (optional journal file, < 100 MiB for typical workloads)

### Minimum software requirements

* Red Hat OpenShift 4.14 or later (tested: 4.16+)
* `oc` CLI 4.14+ (authenticated to your cluster)
* `helm` CLI 3.12+ (if deploying via chart)
* Python 3.11+ on the workstation for local validation (`make test-all`)
* `PyYAML` for policy parsing

### Required user permissions

This quickstart is deployable by **regular project users with standard permissions** — no cluster-admin access required.

Sufficient permissions:

* Create a project/namespace on the target cluster
* Create Deployments, Services, Routes, Secrets, and ConfigMaps inside that namespace
* Deploy Helm charts to that namespace (if using the chart)

No `ClusterRole` or cluster-scoped creation is needed.

## Deploy

### Prerequisites

Before deploying, ensure you have:

* Access to a Red Hat OpenShift cluster (meet [Minimum software requirements](#minimum-software-requirements))
* `oc` CLI installed and `oc` logged in (`oc whoami` succeeds)
* Network egress from the registry pod to your clients (the registry speaks plain HTTP/JSON)
* Optionally, a persistent volume if you want `LEASE_JOURNAL` to survive pod restarts

### Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/jkershawrh/credential-lease-quickstart.git
   cd credential-lease-quickstart
   ```

2. Create a new project:

   ```bash
   PROJECT="lease-demo"
   oc new-project ${PROJECT}
   ```

3. (Optional) Create a ConfigMap for policy defaults (rotation window):

   ```bash
   oc create configmap lease-policy --from-file=policy.yaml=src/policy.yaml
   ```

4. Deploy the registry (plain manifests or Helm if a chart is present):

   ```bash
   # Direct run for local/dev parity:
   LEASE_CONFIG=src/policy.yaml python3 src/lease.py
   ```

   For OpenShift, apply the Deployment/Service/Route that mounts `LEASE_CONFIG` and sets `LEASE_LISTEN`/`LEASE_JOURNAL` via env (see [The contract](#the-contract)).

5. Wait for rollout:

   ```bash
   oc rollout status deploy/credential-lease -n ${PROJECT} --timeout=120s
   ```

### Validating the deployment

1. Check pods:

   ```bash
   oc get pods -n ${PROJECT}
   # expect: credential-lease-... 1/1 Running
   ```

2. Get the registry URL (OpenShift Route):

   ```bash
   REGISTRY_URL="https://$(oc get route credential-lease -n ${PROJECT} -o jsonpath='{.spec.host}')"
   echo "${REGISTRY_URL}"
   ```

3. Register a dark lease — the measured failure, on purpose — and read the risk report:

   ```bash
   curl -sf -H 'Content-Type: application/json' \
     -d '{"lease_id":"standing-shared","kind":"api-key","owner":null,"expires_at":null}' \
     "${REGISTRY_URL}/api/v1/leases"

   curl -sf "${REGISTRY_URL}/api/v1/leases" | jq .
   ```

   Expected: the orphaned, unknown-expiry lease appears first (`UNKNOWN_EXPIRY`, `orphan: true`). Renew it and watch the state move:

   ```bash
   curl -sf -H 'Content-Type: application/json' \
     -d '{"lease_id":"standing-shared","new_expires_at":"2027-06-01T00:00:00Z","actor":"alice"}' \
     "${REGISTRY_URL}/api/v1/renew"
   ```

4. Check metrics:

   ```bash
   curl -sf "${REGISTRY_URL}/metrics"
   # credential_lease_days_remaining{lease="..."} ...
   # credential_lease_state_count{state="UNKNOWN_EXPIRY"} ...
   ```

### Delete

Remove the deployment and, optionally, its project:

```bash
oc delete deploy/credential-lease -n ${PROJECT}
oc delete svc/credential-lease route/credential-lease -n ${PROJECT}
oc delete project ${PROJECT}  # if you created it for this demo
```

If deployed via Helm: `helm uninstall credential-lease --namespace ${PROJECT}`. No cluster-scoped resources remain.

## Repository structure

```
.
├── chart/                    # Helm chart (when present)
│   ├── Chart.yaml            # Chart metadata + appVersion
│   ├── values.yaml           # Policy, image, resource defaults
│   └── templates/            # Deployment, Service, Route, ConfigMap, helpers, tests
├── contracts/                # OpenAPI contract(s) for the registry surface
│   └── openapi/
├── docs/
│   ├── images/               # Architecture diagrams & screenshots (keep < 200 KiB each)
│   │   └── architecture.svg  # Re-export via mermaid-cli when diagram changes
│   ├── ARCHITECTURE.md       # Registry internals (four states, risk order, honesty rules)
│   ├── ATTRIBUTION.md       # Contributor attributions
│   └── evidence/             # Live-validation bundles (validated/ dir for artifacts)
├── src/
│   ├── lease.py              # The registry — metadata only, four states, risk report
│   ├── policy.yaml           # Policy defaults (rotation window, seed examples)
│   └── requirements.txt
└── tests/                    # Five-stage validation matrix (CDD→publication, red/green)
```

## References

* [Red Hat OpenShift — Working with Routes](https://docs.redhat.com/en/documentation/openshift_container_platform/4.16/html/networking/routes)
* [Prometheus exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/) — the `/metrics` contract
* [OpenAPI 3.0](https://swagger.io/specification/) — the contract in `contracts/openapi/`
* [agent-passport-quickstart](https://github.com/jkershawrh/agent-passport-quickstart) — short-lived credentials that need no registry
* [key-broker-quickstart](https://github.com/jkershawrh/key-broker-quickstart) — rotation-with-teeth for clients

## Technical details

The registry's behavior is the policy in `src/policy.yaml` plus four rules (tested):

* **State** — every lease is in `OK` · `RENEW_SOON` · `EXPIRED` · `UNKNOWN_EXPIRY` (plus `REVOKED` off the books, on the record). `UNKNOWN_EXPIRY` outranks `EXPIRED` because a dark date cannot be planned around.
* **Rank** — orphans (`owner: null`) outrank owned leases at every state; within a rank, fewer days remaining surfaces first.
* **Refuse values** — any payload carrying `value`, `secret`, `api_key`, `token`, or `password` is refused with `400` — the registry stores metadata only.
* **Renew & revoke** — `renew` appends `{rotated_at, actor, from, to}` to history; `revoke` keeps the lease on the record but moves it to `REVOKED`.

Evidence-driven quality model: `tests/validation_matrix.yaml` → `tests/claim_registry.yaml` → BDD scenarios → `tests/competency_rubric.yaml`, exercised as red/green per `docs/ARCHITECTURE.md`.

## What this does not claim

The validation follows the same honesty rules the registry enforces. Each rule is tested and part of the grade:

* **The registry verifies nothing and holds no secrets.** It does not check that a credential still works, does not rotate anything itself, and never stores values — it is the accounting layer, not the enforcement layer. Pair it with the key-broker for rotation-with-teeth and the passport for short-lived credentials that need no registry at all.
* This registry does **not** guarantee that a recorded expiry matches the provider's truth — the expiry is what the minter declared. Verify against the issuer before treating a date as authoritative.
* **Fingerprints are identity, not security.** The 12-hex prefix recognizes the same key across registrations; it is not a secret store.
* **Single-replica, process-local** — a real estate would back it with the platform's database and drive it from provisioning events. The journal is in-memory unless `LEASE_JOURNAL` points at a volume.

See `tests/claim_registry.yaml` for the full honesty matrix.

## The contract

The registry's environment is its contract with its operator:

| Env var | Meaning |
|---|---|
| `LEASE_LISTEN` | listen address, default `0.0.0.0:8080` |
| `LEASE_CONFIG` | policy YAML (defaults, e.g. rotation window) |
| `LEASE_JOURNAL` | append the JSONL journal here (empty = in memory) |

Values are never baked into the image; see [Validating the deployment](#validating-the-deployment) for wiring.

## Tags

* **Title:** No Credential Goes Dark
* **Description:** Track every credential lease — dark-date expiries and orphaned keys surface first so rotations are planned, not panicked
* **Industry:** Cross-industry
* **Product:** Red Hat OpenShift
* **Use case:** Security — Credential hygiene & rotation readiness
* **Partner:** N/A

---

### Attribution & maintenance plan

* **Attribution:** This implementation adapts the evidence-gated BDD/EDD patterns from the `praxis-lab` Praxis AI Gateway lab (Red Hat AI Gateway for Model Access, `rh-ai-quickstart/ai-gateway-for-model-access`) and pairs with the lab's passport/broker quickstarts where noted in `docs/ARCHITECTURE.md`. The lease-registry design and risk rank schema are original to this repo.
* **Maintenance plan:** Owned by the praxis-lab factory contributors under `jkershawrh/praxis-lab`'s maintainers. The chart's `appVersion` tracks the registry image; policy compatibility is re-validated against the pinned defaults in `docs/ARCHITECTURE.md`. Issues and PRs welcome; releases follow `CHANGELOG.md` when present.

> **Status:** `work-in-progress` — not yet submitted to the AI Quickstart Catalog. See `docs/ATTRIBUTION.md` for contributor attributions; `docs/images/architecture.svg` is mermaid-rendered from `docs/ARCHITECTURE.md`.

Licensed under the [Apache License 2.0](LICENSE).