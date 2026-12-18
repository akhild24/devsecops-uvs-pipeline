# DevSecOps Pipeline with Automated Vulnerability Scoring (UVS)

This project demonstrates a DevSecOps pipeline that ingests raw scanner output, normalizes it, scores each commit, and visualizes the risk in a dashboard. Findings are weighted using real-world exploit signals (CISA KEV and EPSS), not just raw severity. 

Adding this line for checking the gitaction pipeline
## In simple terms

Software teams constantly change their code and rely on lots of other people's code (libraries). Any of it can contain known security holes. Security scanners can find these holes, but they usually produce long, noisy reports, and a list of 200 "issues" does not tell you what to fix first or whether a change is safe to ship.

This project sits between the scanners and the team. Every time a developer proposes a change (a *pull request*), it automatically:

1. runs three security scanners: one on the code itself, one on the libraries it uses, and one on the packaged application;
2. combines all their results into **one risk score from 0 to 100**; and
3. posts the result on the pull request as a comment, with a short "fix these first" list. It can also fail the automatic check (the *CI* check) if the risk is too high.

Think of it like a car inspection that gives you one overall grade and a short to-do list, instead of handing you 200 pages of raw test output.

**Why a smarter score?** Most tools only use severity labels like Low, Medium, and High. This project also checks whether attackers are already exploiting a flaw in the real world (CISA's Known Exploited Vulnerabilities list) and how likely exploitation is (a public score called EPSS). A flaw that is being actively attacked is weighted higher than an equally rated one that is only theoretical, so the team spends its time on what matters most.

**What it is useful for:**

- **Developers** get security feedback inside the pull request, before the code is merged, instead of weeks later.
- **Team leads and reviewers** get a single number, a ranked fix list, and a dashboard showing how risk changes from commit to commit.
- **Teams** can set a rule such as "do not allow changes above a risk score of 75" to catch risky code before it reaches production.

This is a student demo of that idea, not a finished enterprise product. The limits are listed honestly in [Known limitations](#known-limitations).

## For engineers

This project demonstrates a DevSecOps pipeline that ingests raw scanner output, normalizes it, scores each commit, and visualizes the risk in a dashboard. Findings are weighted using real-world exploit signals (CISA KEV and EPSS), not just raw severity.

> **Status: working demo.** The GitHub Actions workflow was verified end to end on a pull request on November 26, 2026: all four jobs passed and the bot posted the UVS risk report comment (score 50.6, High). The merge-gate logic was also exercised: a run with the threshold set to 40 failed the `Aggregate & Score` check on that same score, and with branch protection enabled GitHub then blocked the merge. The dashboard shows sample data, not live scans, and CI scores are not yet persisted to it.

<!-- TODO: add real screenshots, then uncomment these lines.
![Dashboard screenshot](docs/dashboard.png)
![UVS report comment on a pull request](docs/pr-comment.png)
-->

## Features

- **Unified scoring:** one 0 to 100 risk score per commit from SAST, SCA, and container scan results.
- **Exploit-aware weighting:** findings are weighted by CISA KEV membership and EPSS probability.
- **"Fix first" list:** the dashboard ranks the findings that reduce risk the most, and flags which are known exploited.
- **What-if fix simulator:** shows how the score changes if selected findings are remediated.
- **PR comment bot:** creates or updates one report comment per pull request with the score, severity, and top items to fix.
- **Merge gate:** the `Aggregate & Score` check fails when the score reaches the configured threshold.
- **Dynamic risk badge:** Shields.io-compatible JSON and a live SVG badge.

## Architecture

```mermaid
flowchart LR
    A[GitHub PR / push] --> B[Semgrep SAST]
    A --> C[OWASP Dependency-Check]
    A --> D[Trivy container scan]
    B --> E[submit_scores.py]
    C --> E
    D --> E
    E --> F[FastAPI backend /v1/scan/submit]
    F --> G[UVS scoring engine]
    G --> H[(PostgreSQL in Compose, SQLite for local / tests / CI)]
    H --> I[React dashboard]
    G --> J[What-if remediation suggestions]
    G --> K[Badge + risk API]
    G --> L[Merge gate / PR comment]
```

## Stack

- Backend: FastAPI + SQLAlchemy
- Database: PostgreSQL 16 in Docker Compose; SQLite for local development, tests, and the CI score job
- Frontend: React + Vite
- Scanners: Semgrep, OWASP Dependency-Check, Trivy
- Exploit intelligence: CISA KEV (fetched from CISA, cached for 24 hours) and an offline EPSS snapshot
- CI/CD: GitHub Actions

## Quick start (Docker)

```bash
docker compose up --build -d
docker compose ps
# Open http://localhost:3000 (demo data is seeded automatically)
```

## Local development

### Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

### Run tests

```bash
cd backend
pytest
```

The backend suite currently has 75 passing tests covering score submission and retrieval, history, findings breakdown, KEV/EPSS scoring, what-if suggestions, and badges. There are no automated frontend, PostgreSQL, authentication, or end-to-end GitHub Actions tests; the workflow was verified manually on a real pull request (see below).

## Scanner commands

Run the three scanner inputs directly if needed:

```bash
# Semgrep
semgrep scan --config p/security-audit --json --output semgrep.json || true

# OWASP Dependency-Check (writes reports/dependency-check-report.json)
dependency-check --project demo-app --scan . --out reports --format JSON --suppression scanners/owasp-suppression.xml || true

# Trivy
trivy image --format json --output trivy.json your-image:tag || true
```

`|| true` keeps the command from failing on findings, so the pipeline decides pass or fail from the UVS threshold instead of the scanner exit code.

The CI workflow in [.github/workflows/devsecops.yml](.github/workflows/devsecops.yml) starts a temporary local scoring API on the runner (`127.0.0.1:8000`), submits scan JSON to `/v1/scan/submit`, and enforces the configured threshold.

## Dynamic risk badge

The workflow uploads a Shields.io-compatible `risk-badge.json` with the scored results. Download and host that JSON at a public URL to use it with Shields.io:

```markdown
![Security risk](https://img.shields.io/endpoint?url=https%3A%2F%2FYOUR_HOST%2Frisk-badge.json)
```

The backend also exposes a live SVG badge at `/v1/badge/{owner}/{repo}.svg` and Shields.io JSON at `/v1/badge/{owner}/{repo}`. These endpoints use the latest score stored by that backend. A local sample badge is at `http://localhost:8000/v1/badge/demo/acme-webapp.svg`.

## UVS formula

```text
Raw Score   = (0.35 × SAST_Score) + (0.40 × SCA_Score) + (0.25 × Container_Score)
Final Score = min(100, Raw Score × Environment_Multiplier × Delta_Factor)
```

### Per-finding points

Each finding earns points before it is rolled up into a layer score:

```text
points = severity_weight × (1 + EPSS_ALPHA × EPSS) × KEV_multiplier
```

- **Severity weight:** Critical 10, High 5, Medium 2, Low 1.
- **EPSS:** the predicted exploitation probability (0 to 1) scales the weight. `EPSS_ALPHA` defaults to `1.0`.
- **CISA KEV:** if the CVE is in the Known Exploited Vulnerabilities catalog, the weight is multiplied by `1.25` (the default KEV multiplier).
- EPSS and KEV apply to **OWASP Dependency-Check and Trivy findings only**. Semgrep findings use base severity only, since they are code patterns rather than CVEs.
- Semgrep severity mapping: `CRITICAL` → Critical, `ERROR` → High, `WARNING` → Medium, `INFO` → Low.

### Layer scores

- Each layer score is `min(100, total_points / 50 × 100)` (`MAX_FINDING_POINTS = 50`).
- **SAST score:** from Semgrep findings.
- **SCA score:** `0.5 × OWASP findings score + 0.5 × min(100, mean CVSS × 10)`.
- **Container score:** from Trivy findings.

### Environment and delta

- **Environment multiplier:** dev = 1.0, staging = 1.1, prod = 1.3. The workflow uses prod only on `main`; pull requests are scored as dev.
- **Delta factor:** 0.9 when the new raw score is lower than the previous commit's stored final score for the same repository, otherwise 1.0. A commit that lowers risk gets a small bonus; regressions are not penalized, and a first scan has no previous score so it uses 1.0.

### Worked example (seeded demo commit `d3f0b10`)

```text
SAST = 100, SCA = 73.69, Container = 31.5
Raw Score = (0.35 × 100) + (0.40 × 73.69) + (0.25 × 31.5)
          = 35 + 29.48 + 7.88
          ≈ 72.35

Prod environment: ×1.3, delta factor 1.0
Final Score = min(100, 72.35 × 1.3 × 1.0) ≈ 94.1  (Critical)
```

### Risk categories

| Score | Category |
|---|---|
| 0 to 20 | Low |
| above 20 to 50 | Medium |
| above 50 to 75 | High |
| above 75 to 100 | Critical |

The reasoning behind the default weights is in the "why these weights" section of [DEMO.md](DEMO.md). `calibrate_weights.py` prints a comparison table of scores across weight sets, `EPSS_ALPHA` values, and KEV on or off using the sample data. It helps compare settings but is not a statistical calibration. The exact implementation is in `backend/scoring.py`.

## GitHub Action setup

1. In **Settings → Secrets and variables → Actions**, add the repository secret `NVD_API_KEY` with an NVD API key. Dependency-Check requires it; the job caches its data directory between runs.
2. Optionally add the repository variable `RISK_FAIL_THRESHOLD` (defaults to `75`) and `DASHBOARD_URL` (used only in the PR comment and job summary). No deployed scoring service or `SCORING_API_URL` is needed: the score job starts FastAPI on the runner and uses a job-local SQLite database.
3. Push to `main` or open/update a pull request targeting `main` to run the workflow. It uploads each raw scanner report and a `score-results` artifact containing the score response, complete findings breakdown, and Shields.io badge JSON.
4. The score job fails when `score >= RISK_FAIL_THRESHOLD`. To actually block merges, go to **Settings → Rules → Rulesets** (or Branch protection rules), target the default branch, and require all four status checks: `SAST — Semgrep`, `SCA — OWASP Dependency-Check`, `Container Scan — Trivy`, and `Aggregate & Score`. Requiring all four matters because GitHub can treat a skipped job as passing: if a scanner fails and the score job is skipped, requiring only the score job could let the change through. A ruleset is active on this repository, and its blocking behavior has been verified (see [What was verified](#what-was-verified)).
5. On pull requests, the job creates or updates one report comment with the score, severity, and top Fix first items, including whether each is in CISA KEV.

The workflow grants the score job `pull-requests: write` for its built-in `GITHUB_TOKEN`. On fork-originated pull requests GitHub withholds repository secrets, including `NVD_API_KEY`, so Dependency-Check fails explicitly until the scan runs in a context with that secret. GitHub may also limit the comment token on fork PRs.

Scanner notes:

- Dependency-Check excludes `.venv`, `node_modules`, `test`, and `tests` paths and runs with `--disableOssIndex` to skip the network-dependent Sonatype OSS Index analyzer; the NVD analyzer stays enabled. It has no retry flag, so an NVD outage or rate limit can fail the job.
- Semgrep is pinned to Python 3.11 because installing it on Python 3.14 failed while building `pydantic-core`, and it explicitly excludes the repository-root `.venv`.
- Trivy scans only the backend image built from `Dockerfile.backend`, which does not copy the repository-root virtualenv.

## Demo data and sample runs

The project includes repeatable demo data so the dashboard can be shown without a live scanner feed.

- Sample seed script: [backend/scripts/post_samples.py](backend/scripts/post_samples.py)
- Demo guide: [DEMO.md](DEMO.md)
- Demo data is labeled as sample/demo in the script and in the dashboard footer.
- The demo commit `d3f0b10` (score 94.1, Critical) is seeded sample data, not a real scan.

## What was verified

- **Backend tests:** `pytest -q backend\tests` passes all 75 tests.
- **GitHub Actions on a pull request (November 26, 2026):** run [#5](https://github.com/akhild24/devsecops-uvs-pipeline/actions/runs/45823422268) passed all four jobs: SAST (Semgrep), SCA (OWASP Dependency-Check), Container Scan (Trivy), and Aggregate & Score. Total duration was about 1 minute, and 4 artifacts were uploaded.
- **Scoring in CI:** the score job started the FastAPI engine on the runner, submitted the three scanner reports, posted the UVS risk report comment on the pull request, and produced a score of 50.6 (High).
- **Merge-gate logic:** with the risk threshold set to 40, the `Aggregate & Score` job failed at the "Enforce risk threshold" step (`UVS score 50.6 meets or exceeds threshold 40`, exit code 1), and a later re-run passed.
- **Merge blocking (November 29, 2026):** with a branch ruleset active on the default branch and all four status checks required, a pull request whose score was above the temporarily lowered threshold of 40 failed the `Aggregate & Score` check, and GitHub blocked the merge because a required check had failed. The threshold was then restored to 75.
- **Earlier failure, now fixed:** run [#3](https://github.com/akhild24/devsecops-uvs-pipeline/actions/runs/45107080297) (November 23, 2026) failed while installing Semgrep because the runner selected Python 3.14. Pinning Python 3.11, untracking a committed `.venv`, disabling the OSS Index analyzer, adding the NVD key and caches, and scoring inside the job resolved it.

## Known limitations

- This is a demo project, not a production-grade enterprise platform.
- **CI scores are not persisted to the dashboard.** The CI score job uses a job-local SQLite database at `/tmp/uvs-ci.db`, so the delta factor is always 1.0 in CI and the PR score (for example 50.6) does not appear in the dashboard.
- **No deduplication:** findings are not deduplicated across tools or within a tool, so the same CVE reported by both OWASP and Trivy is counted twice.
- **Reachability analysis is not implemented:** a vulnerable dependency is scored whether or not the code calls it.
- The seeded dashboard data is representative sample data, not live scan output from real repositories. Demo CVE IDs use the `CVE-DEMO-*` namespace; the Log4Shell sample uses the real `CVE-2021-44228` identifier to demonstrate KEV matching. None of these are a claim that the sample repositories were scanned.
- EPSS data is an offline snapshot (56 CVE entries, dated 2026-11-17) and is not refreshed automatically. KEV data is fetched from CISA and cached for 24 hours.
- The submit endpoint has no authentication yet.
- There are no automated frontend, PostgreSQL, authentication, or end-to-end CI tests.
- The project is intended for teaching and presentation, not large-scale multi-org scanning.

## Repository layout

```text
.
├── .github/workflows/devsecops.yml
├── backend/
│   ├── parsers/
│   ├── routers/
│   ├── scripts/
│   ├── services/
│   ├── tests/
│   ├── database.py
│   ├── main.py
│   ├── models.py
│   ├── scoring.py
│   └── requirements.txt
├── frontend/
├── scanners/
├── docker-compose.yml
├── Dockerfile.backend
├── Dockerfile.frontend
├── DEMO.md
├── .env.example
├── README.md
└── docs/
```

---

Medicaps University, Indore. Minor project.
