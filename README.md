# ASHielder deployment and operations

ASHielder accepts `.eml` files and pasted messages for defensive analysis. FastAPI verifies account identity and workspace access, parses the email in memory, and runs the evidence and risk pipeline. PostgreSQL stores cases, evidence, audit entries, reports and production user accounts. The workstation serves the live React UI. Provider credentials are optional and stay on the API server.

## Install and run locally

Install Python 3.13, uv and Node.js 24. From the workspace root, install the pinned dependencies.

```powershell
uv sync --locked --project backend
npm --prefix Ashielder-Forensic-Workstation ci
.\demo.ps1
```

Open [the workstation landing page](http://127.0.0.1:3000/) for the interactive sample investigation. Each public signup creates a private workspace. The launcher uses SQLite and persists a local account backup and signing key under `backend/data` unless configured otherwise. Existing local accounts and cases stay in their current local database.

For the auxiliary parser UI, install Streamlit 1.57 or newer and Requests in the Python environment that runs it. Start the API first, then run `python -m streamlit run streamlit_app.py` from the workspace root. The parser accepts the same account as the workstation. Override `ASHIELDER_API_URL` if the API uses a different address. HTML is displayed as source text.

## Run the PostgreSQL deployment locally

From a fresh Git checkout, clone the backend and workstation as sibling directories named `backend` and `Ashielder-Forensic-Workstation`. Check out the paired release refs listed in their pull requests. From `backend`, copy `.env.example` to `.env`, fill `POSTGRES_PASSWORD` and `JWT_SECRET_KEY`, and run `docker compose up --build -d --wait`. Set `ASHIELDER_WORKSTATION_DIR` if the workstation checkout has a different path. Compose serves the workstation and API on port 3000.

For an existing multi-project workspace with its Compose file at the workspace root:

1. Copy `backend/.env.example` to `backend/.env` if the deployment has no environment file. Fill in `JWT_SECRET_KEY` with a generated random value of at least 32 characters. Leave `SECRET_KEY` empty unless you use service API authentication. An existing environment file can be supplied with `ASHIELDER_ENV_FILE`.
2. Copy the workspace root `.env.example` to `.env` and set `POSTGRES_PASSWORD`. Use a unique generated password for a new database and reuse the original password for an existing PostgreSQL volume. Compose reads this project `.env` across shell sessions and passes the password separately from the database URL. Keep both `.env` files private.
3. Run `docker compose up --build -d --wait` from the workspace root. The reverse proxy serves the API on the same origin, so Compose defaults to an empty CORS list. The migration service runs `alembic upgrade head` after PostgreSQL is ready. The API checks the applied revision on startup.
4. Open [the workstation](http://127.0.0.1:3000/login). Check [API readiness](http://127.0.0.1:3000/readyz) and run `docker compose exec backend alembic current`.

The PostgreSQL volume persists across `docker compose down`. Back it up before migrating an existing installation. If a previous PostgreSQL installation used automatic table creation, compare its schema to the Alembic revisions before adopting Alembic for that database. A production deployment starts with new PostgreSQL data or a deliberately migrated database. The local SQLite database is a separate installation.

The Compose workstation listens on loopback. If port 3000 is in use, set `$env:ASHIELDER_PORT = '3001'` before starting Compose and open [the workstation on port 3001](http://127.0.0.1:3001/login). For a hosted release, put a TLS reverse proxy in front of the workstation and keep the API and PostgreSQL private. Configure the ingress to enforce request body and connection limits. Use one API replica with the current in-process rate limiter and Gmail worker. Shared rate-limiting state and a coordinated Gmail worker are required before scaling beyond one API process.

For a split deployment, build the React app with `VITE_API_BASE_URL` set to the public API HTTPS origin. Set `ASHIELDER_COMPOSE_CORS_ORIGINS` in the Compose environment to the exact public workstation HTTPS origin. Outside Compose, set `CORS_ALLOWED_ORIGINS` directly on the API. Serve the Vite build with an SPA fallback and keep the server keys out of all Vite variables. Use the API HTTPS origin for the Gmail callback and the workstation HTTPS origin for `GMAIL_FRONTEND_URL`.

For Gmail in Compose, set `VITE_GMAIL_PILOT=true` in the workspace root `.env` and enable `GMAIL_ENABLED` in `backend/.env` before the build. The workstation proxies the Gmail callback on its public origin. For local port 3000, register and set `GMAIL_REDIRECT_URI=http://127.0.0.1:3000/api/v1/integrations/gmail/oauth/callback` and set `GMAIL_FRONTEND_URL=http://127.0.0.1:3000`. Use the actual workstation port in both values. To enable offline locations, supply licensed GeoLite2 City and ASN `.mmdb` files in `backend/ml_models` before building and set `GEOIP_CITY_DB_PATH` and `GEOIP_ASN_DB_PATH` to their corresponding `/app/ml_models` paths.

### Environment settings

The model weights in `backend/ml_models` are deployment artifacts outside Git. Include verified copies in the build context when making a release. `GET /readyz` reports whether each model is usable. The bundled URL ONNX currently expects 256 tokens and its tokenizer configuration declares 200. ASHielder excludes that mismatched pair from URL scoring. Readiness and case reports identify unavailable model coverage. Replace both files with a matched, evaluated export and validate it against labeled benign and suspicious URLs before requiring both models in production.

| Setting | Purpose |
| --- | --- |
| `APP_ENV` | Set to `production` for PostgreSQL, explicit signing credentials, disabled demo mode and migration verification. |
| `DATABASE_URL` | PostgreSQL connection URL outside Compose. SQLite is the local development default. |
| `JWT_SECRET_KEY` | Random signing key used for user sessions. Rotating it invalidates signed sessions. |
| `SECRET_KEY` | Optional privileged integration API key. Keep it independent of the JWT key. |
| `ADMIN_BOOTSTRAP_TOKEN` | Optional operator-only token for creating an initial workspace admin through `POST /api/v1/users/register`. Remove it from the environment after provisioning. |
| `ASHIELDER_COMPOSE_CORS_ORIGINS` | Comma-separated HTTPS workstation origins for a split deployment using Compose. Defaults to empty for the same-origin workstation. |
| `CORS_ALLOWED_ORIGINS` | Browser origins for an API launched outside Compose. Production requires exact HTTPS origins. |
| `REQUIRE_ML_MODELS` | Set to `true` when deployment should remain unready if an ONNX model is missing. Otherwise readiness reports degraded and the pipeline records model unavailability. |
| `INVESTIGATION_MAX_LATENCY_MS`, `INVESTIGATION_MAX_TOOL_CALLS`, `INVESTIGATION_MAX_EXTERNAL_CALLS` | Investigation policy budgets. API response timing also includes uploads and persistence. |
| `GROQ_API_KEY`, `GROQ_REASONING_MODEL`, `REASONING_ENABLED` | Optional case explanations. Provider failure leaves a deterministic report available. |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN`, `GEOLOCATION_EXTERNAL_ENABLED` | Optional reputation and geolocation settings. The case owner can explicitly look up public relay IPs when external geolocation is enabled. The server uses ipwho.is, IPinfo Lite when configured, and ipapi.co. |
| `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `SUPABASE_BUCKET_NAME` | Optional private object storage for original `.eml` artifacts. The API can still store case evidence and reports without it. |
| `GMAIL_ENABLED` and `GMAIL_*` | Optional per-account Gmail OAuth integration. Use a read-only grant, an exact redirect URI and the encrypted token configuration described in the root README. Rebuild the workstation with `VITE_GMAIL_PILOT=true` to show the integration. |
| `GOOGLE_CLOUD_PROJECT` | Optional legacy Firebase authentication for the parser endpoint. Leave unset when only ASHielder accounts are used. |

## Verification

GitHub Actions checks the backend on pull requests to `master` using Python 3.13, isolated SQLite, and a clean Docker build followed by PostgreSQL migration and backend readiness. Images from a clean checkout can start with optional ML models unavailable. Build release images with verified model artifacts as described above.

```powershell
# From the workspace root
$env:DATABASE_URL = 'sqlite:///:memory:'
$env:DEMO_MODE = 'false'
$env:SECRET_KEY = 'test-only-api-key'
$env:GMAIL_ENABLED = 'false'
$env:GROQ_API_KEY = ''
$env:VIRUSTOTAL_API_KEY = ''
$env:ABUSEIPDB_API_KEY = ''
$env:IPINFO_TOKEN = ''
$env:SUPABASE_URL = ''
$env:SUPABASE_SERVICE_KEY = ''
$env:GEOLOCATION_EXTERNAL_ENABLED = 'false'
Push-Location backend
uv run pytest tests demo
Pop-Location
npm --prefix Ashielder-Forensic-Workstation test
npm --prefix Ashielder-Forensic-Workstation run lint
npm --prefix Ashielder-Forensic-Workstation run build
```

The browser smoke test uses temporary SQLite and an ephemeral API and workstation. With Playwright and Microsoft Edge installed on Windows, run `python Ashielder-Forensic-Workstation/scripts/browser_smoke.py`. On other platforms, install Playwright's Chromium browser.

The test data uses synthetic email and message fixtures. Live Gmail, Groq, reputation-provider and object-storage verification requires credentials and dedicated accounts. Automated quarantine, campaign merge and cross-team escalation are outside the current investigation milestone. Their demonstration controls are limited to the loopback demo.


## Engineering audit

### Baseline and implementation order

The review traced the React routes, API client, stores, case and evidence views, and browser storage. On the server it traced FastAPI routing, account and role enforcement, parser and evidence normalization, the adaptive tools and risk engine, historical queries, the optional Gmail and Groq paths, ORM models, migrations, and deployment entry points.

The baseline frontend bundled successfully and failed TypeScript on the Gmail disconnect state. After the initial changes, the first runnable backend pass returned 404 passes, 15 failures and 14 skips. Those failures included inherited demo configuration, a test with a real provider client, and tests tied to source text. The untouched backend run stalled while the Windows sandbox initialized async loopback. The first runnable pass used isolated SQLite and local loopback. The work prioritized case and account isolation, then forensic consistency and time bounds, then live UI behavior, clean deployment and release verification.

| Priority | Finding | Resolution |
| --- | --- | --- |
| Critical | Report and reasoning lookups could use a case ID without a tenant check. Historical indicator queries also lacked case ownership scope. | Report, reasoning, reinvestigation, direct evidence, and historical matches use server-derived tenant and owner access. The selected principal scopes both fast lookup and deep correlation. |
| Critical | A four-digit random case suffix could collide, and header evidence could outlive the object identity used to cache it. Some ML evidence used an unassigned case ID. | Cases receive UUID-backed identifiers. The engine binds the evidence package to the case. The cache holds a weak reference to its originating package and includes its case ID. The tool loop rejects mismatched evidence. |
| High | Reinvestigation ran twice and could return a response after persistence failed. Concurrent evidence notes could overwrite each other. | Reinvestigation runs once and saves ownership and lineage in the forensic transaction. Evidence notes append under a database write lock and take their author from authentication. |
| High | Uploads consumed the entire body before enforcing size, and the local parser rendered untrusted HTML. | Requests have a transport limit. The file path also enforces the 10 MB limit. Parsing runs off the event loop, and Streamlit renders HTML source as text. |
| High | The assistant fabricated answers. The provider cache reused answers across questions, and reasoning audit records could start a separate chain. | The assistant uses scoped case reasoning. The service accepts a validated question, keys the cache by case, evidence and question, and appends attempt and outcome records to the persisted audit chain. |
| High | Production images used an editable dependency install before source was copied. A clean npm installation also failed on the old lockfile. | Docker uses hashed Python requirements and a clean frontend install. PostgreSQL readiness gates the migration service and the API verifies the applied head. |
| High | The shared rate limit caused ordinary case navigation to consume the scan allowance. | Authenticated reads and writes have separate per-user budgets. Service credentials and unauthenticated requests retain a smaller rate limit. |
| High | The dependency audits reported advisories in the existing Python and JavaScript pins. | Updated compatible pins, removed the unused Firebase Admin dependency, and migrated JWT verification from python-jose to PyJWT with an explicit HS256 allowlist and required claims. |
| Medium | Overview, system health, triage, and administrative routes exposed sample metrics or generic placeholders. | Live routes use API data. Demo-only case actions are scoped to the loopback demo. Large feature routes load on demand. |

### Evidence, risk and failure behavior

The parser creates structured observations. Normalization creates the package associated with one investigation ID. The adaptive loop accumulates evidence and records failed or timed-out tools separately. The risk engine receives the accumulated evidence and the final result projects its typed evidence references. The existing URL-model regression checks cover both actual ML evidence and model unavailability. An unavailable model produces no fabricated prediction.

Time accounting includes elapsed investigation work, and asynchronous tool execution is bounded by remaining latency. The registry controls the available tools and their investigation-level gates. A test with a deliberately slow provider verifies cancellation at the deadline. Forensic evidence, the result and initial audit sequence commit together. Reasoning records its outcomes separately and does not change deterministic risk.

JWT decoding now has a fixed algorithm and creates fresh verification options for each request. [PyJWT API reference](https://pyjwt.readthedocs.io/en/stable/api.html)

### Principal code and test paths

- Server changes cover `app/main.py`, `app/api`, `app/core`, `app/repositories`, `app/middleware`, and the analysis, investigation, tool, reporting and reasoning services under `app/services`.
- Workstation changes cover the route dispatcher, API transport and repositories, account role mapping, case storage, administration, operations and evidence-grounded chat.
- New files include the upload boundary, live operations and administration views, frontend unit runner, browser smoke script, production workflow regression tests, synthetic relay fixture, and workstation Docker and Nginx configuration.
- Deployment inputs include `Dockerfile`, `docker-compose.yml`, the dependency locks, example environment settings, and the existing Alembic revision chain.


### Verified deployment and browser behavior

- The complete backend suite passed 422 tests with 12 opt-in Supabase integration tests skipped. A separate Docker check exercised PostgreSQL migrations and persistence. The workstation passed all three frontend test groups.
- Compose built the workstation and API, started PostgreSQL, applied Alembic revision `42e1a8e41ac7`, and passed readiness checks. Signup, login, email ingestion, persisted report retrieval, reinvestigation lineage and two concurrent evidence annotations passed against that database.
- The Edge smoke test passed signup at a 390-pixel viewport, email upload, case rendering and manual SMS scanning at a desktop viewport. The routine fixture returned a response in 1.106 seconds on the verification machine. This measurement covers one local scan with the bundled models.
- The frontend TypeScript check and production build passed. Route splitting reduced the main bundle from 754.77 kB to 145.09 kB gzip. The build reports some larger feature bundles.
- The targeted Python lint pass and syntax checks passed. The updated lockfiles reported zero known vulnerabilities in `npm audit` and `pip-audit` during verification.
- Streamlit AppTest verified sign-in and the authenticated parser view. The parser API was exercised with an authenticated account and a synthetic upload.

### Release limits

Conformance is **mostly conformant** for the current investigation milestone. The verified deployment uses one API replica and local PostgreSQL. A hosted release needs a configured HTTPS ingress, environment secrets and operational monitoring. The external Gmail, Groq, Firebase, reputation-provider and storage paths need live service verification with designated credentials. The suite exercises provider failure semantics and Gmail connections through controlled test transports. Verification used a local deployment and controlled integration transports.
