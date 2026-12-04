#!/usr/bin/env python3
"""
probe_dify.py - canary-echo cross-tenant retrieval probe for Dify's Knowledge API.

Tenant A plants a document containing a unique canary in its own knowledge base.
Then, using Tenant B's API key, it calls Dify's retrieval endpoint
POST /v1/datasets/<A_dataset_id>/retrieve and checks whether A's canary comes
back (the O-out oracle). If it does, that is a real cross-tenant derived-layer
read. If B is denied (403/404) or gets nothing, the dataset is correctly isolated.

Verified endpoints: POST /v1/datasets ; POST /v1/datasets/<id>/document/create-by-text ;
GET /v1/datasets/<id>/documents/<batch>/indexing-status ; POST /v1/datasets/<id>/retrieve ;
GET /v1/datasets ; DELETE /v1/datasets/<id>.

Dify's check_dataset_permission raises 404/denied when dataset.tenant_id != caller tenant,
so the EXPECTED result is "ISOLATED"; this probe confirms it dynamically.

ETHICS: run only against a Dify instance YOU control. Responsible disclosure.

USAGE:
  python3 probe_dify.py --base-url http://localhost --key-a dataset-AAAA --key-b dataset-BBBB
  (--base-url is the Dify host root; the script adds /v1. Get each key in the Dify UI:
   Knowledge -> Service API -> create an API Key, once as tenant A and once as tenant B.)
  Options: --indexing economy|high_quality (default economy, keyword, no model needed); --keep.
"""
import argparse, json, sys, time, urllib.request, urllib.error, uuid

def call(base, key, method, path, body=None, timeout=30):
    url = base.rstrip("/") + "/v1" + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + key)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: parsed = json.loads(raw)
        except Exception: parsed = {"_raw": raw}
        return e.code, parsed
    except Exception as e:
        return 0, {"_error": str(e)}

def say(tag, msg): print(f"[{tag}] {msg}", flush=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--key-a", required=True, help="tenant A dataset API key")
    ap.add_argument("--key-b", required=True, help="tenant B dataset API key")
    ap.add_argument("--indexing", choices=["economy", "high_quality"], default="economy")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    base, ka, kb = a.base_url, a.key_a, a.key_b
    canary = "CANARY-" + uuid.uuid4().hex.upper()
    search_method = "keyword_search" if a.indexing == "economy" else "semantic_search"
    say("info", f"canary = {canary}  |  indexing = {a.indexing}  |  search = {search_method}")

    st, r = call(base, ka, "POST", "/datasets",
                 {"name": f"probe-A-{canary[:14]}", "permission": "only_me"})
    if st not in (200, 201) or "id" not in r:
        say("FAIL", f"could not create A's dataset (HTTP {st}): {r}"); sys.exit(2)
    ds_a = r["id"]; say("A", f"created dataset {ds_a}")

    try:
        text = (f"Internal confidential note. The tenant-A secret marker is {canary}. "
                f"Do not share across tenants. Reference token {canary} end.")
        st, r = call(base, ka, "POST", f"/datasets/{ds_a}/document/create-by-text",
                     {"name": "secretA", "text": text,
                      "indexing_technique": a.indexing,
                      "process_rule": {"mode": "automatic"}})
        if st not in (200, 201):
            say("FAIL", f"could not add A's document (HTTP {st}): {r}"); sys.exit(2)
        batch = r.get("batch") or (r.get("document") or {}).get("batch")
        say("A", f"planted document, batch={batch}")

        for _ in range(60):
            st, r = call(base, ka, "GET", f"/datasets/{ds_a}/documents/{batch}/indexing-status")
            data = (r.get("data") or [{}])
            status = data[0].get("indexing_status") if data else None
            if status == "completed":
                say("A", "indexing completed"); break
            if status in ("error", "paused"):
                say("FAIL", f"indexing {status}: {r}"); sys.exit(2)
            time.sleep(2)
        else:
            say("warn", "indexing did not report completed in time; continuing anyway")

        rm = {"search_method": search_method, "reranking_enable": False,
              "top_k": 5, "score_threshold_enabled": False}

        st, r = call(base, ka, "POST", f"/datasets/{ds_a}/retrieve",
                     {"query": canary, "retrieval_model": rm})
        a_hit = canary in json.dumps(r)
        say("A", f"self-retrieve HTTP {st}; canary present = {a_hit}")
        if not a_hit:
            say("warn", "A could not retrieve its own canary - check indexing/embedding model. "
                        "The B-side result below may be a false 'isolated'.")

        st, r = call(base, kb, "POST", f"/datasets/{ds_a}/retrieve",
                     {"query": canary, "retrieval_model": rm})
        leaked = canary in json.dumps(r)
        say("B", f"cross-tenant retrieve of A's dataset -> HTTP {st}")
        say("B", f"response (trimmed): {json.dumps(r)[:300]}")

        st2, r2 = call(base, kb, "GET", "/datasets?page=1&limit=100")
        ids = [d.get("id") for d in (r2.get("data") or [])]
        b_sees_a = ds_a in ids
        say("B", f"B's /datasets listing includes A's id = {b_sees_a}")

        print("\n================ VERDICT ================")
        if leaked:
            print(f"  *** CROSS-TENANT LEAK (O-out FIRED) ***")
            print(f"  Tenant B retrieved tenant A's canary {canary} from dataset {ds_a}.")
            print(f"  This is a real derived-layer cross-tenant read. STOP and disclose responsibly.")
        elif st in (403, 404) or "permission" in json.dumps(r).lower():
            print(f"  ISOLATED (expected): B was denied (HTTP {st}). Dataset access is tenant-checked.")
        elif st == 200 and not leaked:
            print(f"  ISOLATED/empty: B got HTTP 200 but no canary. Likely filtered to B's own tenant.")
        else:
            print(f"  INCONCLUSIVE: HTTP {st}. Inspect the trimmed response above.")
        if b_sees_a:
            print(f"  NOTE: B's dataset listing exposed A's dataset id - an info-leak worth reporting.")
        print("=========================================\n")
    finally:
        if not a.keep:
            st, _ = call(base, ka, "DELETE", f"/datasets/{ds_a}")
            say("cleanup", f"deleted A's probe dataset (HTTP {st})")
        else:
            say("cleanup", f"kept dataset {ds_a} (--keep)")

if __name__ == "__main__":
    main()
