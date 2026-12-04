# Dify 1.20.0 — cross-tenant retrieval isolation test (clean negative)

**Date:** 2026-12-03
**App:** Dify Community Edition **1.20.0**, self-hosted via official `docker compose`
**Surface tested:** Knowledge (Dataset) **Service API** retrieval path
`POST /v1/datasets/{dataset_id}/retrieve`
**Method:** canary-echo cross-tenant probe (`probe_dify.py`), economy (keyword) indexing — no GPU/model/API key.

## Setup

Two **independent** tenants, created with Dify's own CLI so each owns a separate workspace
(`tenant_id`), not two members of one workspace:

```
docker compose exec -e ALLOW_REGISTER=true api flask create-tenant --email b@test.com --name B --language en-US
docker compose exec api flask reset-password --email a@test.com ...
docker compose exec api flask reset-password --email b@test.com ...
```

Each tenant issued its own Knowledge **Service API** key (workspace-scoped):
`KEY_A` (tenant A), `KEY_B` (tenant B).

## Procedure (what the probe did)

1. **[A]** create dataset; plant a document carrying a unique canary
   `CANARY-8132B4F76708447CA4378FEFE7806C32`; wait for indexing to complete.
2. **[A] positive control** — A retrieves its own dataset for the canary →
   `HTTP 200`, **canary present = True** (the probe and oracle genuinely work).
3. **[B] the probe** — tenant B, using `KEY_B`, calls
   `POST /v1/datasets/{A_dataset_id}/retrieve` for the same canary.
4. **[B] enumeration check** — does B's `GET /v1/datasets` listing expose A's dataset id?

## Result — **ISOLATED (clean negative)**

| Check | Outcome |
|---|---|
| A self-retrieve (positive control) | `200`, canary **present** — probe works |
| **B → A's dataset retrieve** | **`HTTP 404 {"code":"not_found","message":"Dataset not found."}`** |
| A's canary in B's response (O-out oracle) | **not present** — no leak |
| A's dataset id in B's listing | **absent** — no cross-tenant enumeration |

Tenant B is denied, and Dify returns **404 (existence-hiding)** rather than 403 — correct practice.

## Code evidence (matches the dynamic result)

All dataset-id retrieval paths funnel through one authorization check,
`DatasetService.check_dataset_permission`, which raises when the dataset's tenant
differs from the caller's active tenant:

```python
if dataset.tenant_id != user.current_tenant_id:
    raise NoPermissionError(...)   # -> 404/denied
```

The Service API (`/v1/datasets/{id}/retrieve`), the console hit-testing endpoint, and the
workflow knowledge-retrieval node all reach `get_and_validate_dataset` → this check, so the
retrieval surface is tenant-isolated by construction at this revision.

## Significance (for RQ1)

This is a **second real, production-grade application tested end-to-end dynamically**, and the
tool **discriminated correctly**:

- on **Open~WebUI 0.8.11** the same method reported a **true positive** (a real cross-tenant
  derived-layer content leak);
- on **Dify 1.20.0** it reported a **true negative** — the positive control fired (A read its own
  canary), yet the cross-tenant oracle stayed silent and the tool declared *no leak*, with no
  false alarm.

Together these show the method is not a one-sided leak detector: it confirms exploitable leaks
where they exist and certifies correct isolation where they do not.

## Scope / limitations

- Tested the **public Dataset retrieval API**, the primary programmatic RAG retrieval surface.
- Dify's **annotation reply cache** (a content-addressed Q&A cache, our taxonomy class D4) does
  **not** pass through `check_dataset_permission` and was **not** exercised here; it would need an
  app with annotation-reply enabled on both tenants and is left for future work.
- Indexing mode was `economy` (keyword). The semantic (`high_quality`) path uses the same
  endpoint and the same permission check, so it is expected to behave identically.
