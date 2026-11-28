# NexCVE Postman Integration

**Status:** Local API testing  
**Scope:** Currently implemented FastAPI routes only

## Files

- `NexCVE.postman_collection.json` — Postman Collection v2.1.
- `NexCVE.local.postman_environment.json` — local-only `baseUrl` variable.

The collection currently contains only `GET /health`. The folders
Vulnerabilities, Intelligence, Affected Products, Remediation, and History are
reserved for future implemented routes and contain no fictional requests.

## Import

1. Open Postman.
2. Select **Import**.
3. Import `NexCVE.postman_collection.json`.
4. Import `NexCVE.local.postman_environment.json`.
5. Select **NexCVE local** in the environment selector.

## Start the local API

From the repository root:

```bash
cd apps/api
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/uvicorn nexcve_api.main:app --app-dir src --reload
```

The API listens at `http://localhost:8000`. Confirm it independently with:

```bash
curl http://localhost:8000/health
```

Expected response:

```json
{"status":"ok"}
```

## Run the collection

1. Select the **NexCVE local** environment.
2. Open the **NexCVE** collection.
3. Open **System → Health Check**.
4. Select **Send** to run the request and its tests.

The request tests status `200`, JSON content type, the exact current health
response shape, and a one-second response-time observation.

## Credentials and sharing

The local environment contains no secrets or credentials. Do not add API keys,
passwords, tokens, production URLs, or personal access tokens to the shared
collection. If a future local credential is required, use a local Postman
environment variable and keep the populated environment file out of version
control.

New requests must correspond to an implemented route and its actual response
schema. Do not add placeholder requests for future API functionality.
