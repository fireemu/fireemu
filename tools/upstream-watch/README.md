# Upstream Watch

Automated daily detection of upstream `firebase-tools` and Firebase/GCP production changes that may affect Fireemu's compatibility contract or CI runtime requirements.

## Architecture

`.github/workflows/upstream-watch.yml` enforces strict 3-job privilege separation:

1. **`collect`** (`contents: read`, `issues: read`, `cache-mode: none`, no AI credentials)
   - Fetches official `firebase/firebase-tools` releases, `package.json`, and `src/emulator/downloadableEmulatorInfo.json` at the latest stable tag. Collection fails if Firestore, Database, Pub/Sub, Storage, or the release UI lacks a version.
   - Deterministically compares bundled artifact versions and Node/Java requirements against `spec/compatibility/contract.json` and `.github/workflows/benchmark-latest.yml`.
   - Compares the highest Java major that stable releases in the last 10 GitHub releases make mandatory (“Requires Java 25”, “Removed support for … Java versions prior to 25”; deprecations and added support do not count) with the lowest literal `java-version` in the benchmark workflow. This check reads full release bodies.
   - Keeps up to 8,000 characters per CLI release, marking longer bodies with their original length. For bodies over 3,000 characters, `[BREAKING]` and emulator lines come first so triage sees them in its shorter excerpt.
   - Fetches Firebase Release Notes HTML, GCP Atom feeds (Firestore, Cloud Functions, Pub/Sub, Storage, Cloud Run, Eventarc, Datastore, Cloud Tasks, Cloud Scheduler), and the RTDB usage limits page.
   - Reads the persistent bot-authored state issue (`[upstream-watch] state (do not edit)`) to skip unchanged terminal items and carry over `pending`/`failed` items indefinitely.
2. **`triage`** (`environment: upstream-watch`, `contents: read`, `actions: read`, `id-token: write`, `cache-mode: none`, no `issues: write`)
   - Authenticates to OpenAI and Anthropic using **GitHub Actions OIDC Workload Identity Federation (WIF)** — no long-lived static API keys are stored in GitHub Secrets.
   - Runs Pass 1 (OpenAI fast screening) and Pass 2 (Anthropic deep impact analysis) under strict fail-closed budget caps, pre-call worst-case cost estimation, monthly `run_attempt` limits, and zero automatic retries.
   - Deterministic breaking/runtime diffs always produce an issue even when AI is disabled or out of budget.
3. **`open-issues`** (`contents: read`, `issues: write`, `cache-mode: none`, no `id-token: write`, no AI credentials)
   - Cross-checks `triage.json` against `collect`'s `candidates.json` and rejects unknown item keys.
   - Takes title, URL, source, published date, and dedup marker strictly from `collect`.
   - Sanitizes all AI text (removes URLs, HTML, images, defangs `@mentions` and `#123` refs) and validates suggested file paths against `git ls-files`.
   - Opens English issues labeled `upstream-watch` and updates the persistent state issue.

## One-Time Setup

### 1. Create Protected GitHub Environment (`upstream-watch`)

In **Repository Settings → Environments**, create `upstream-watch` **before** configuring OIDC variables:

- **Deployment branches and tags**: Selected branches → `main` only.

### 2. Configure Provider Billing Safeguards (Zero Surprise Billing)

On both Anthropic Console and OpenAI Platform:

- Use prepaid credits only and turn **Auto-recharge OFF**.
- Create a dedicated workspace/project with a hard monthly spend limit well below your monthly free credit allowance (for example, `<= 50%` of the free tier).
- Never bind this workflow to an invoiced enterprise billing org.

### 3. Configure GitHub Actions OIDC (WIF)

- **OpenAI** (`Organization Settings → Security → Workload Identity Provider`):
  - Issuer: `https://token.actions.githubusercontent.com`
  - Audience: `https://api.openai.com/v1`
  - Claim mapping: `sub` = `repo:fireemu/fireemu:environment:upstream-watch`
- **Anthropic** (`Console → Organization → Workload Identity`):
  - Issuer: `https://token.actions.githubusercontent.com`
  - Audience: `https://api.anthropic.com`
  - Subject rule: `repo:fireemu/fireemu:environment:upstream-watch`

### 4. Set Environment Variables on `upstream-watch`

In **Settings → Environments → `upstream-watch` → Environment variables**:

| Variable | Required | Example | Purpose |
| --- | --- | --- | --- |
| `UPSTREAM_WATCH_RUN_BUDGET_USD` | Yes (fail-closed if unset) | `0.25` | Hard worst-case USD cap per run |
| `UPSTREAM_WATCH_MAX_MONTHLY_RUNS` | Yes (fail-closed if unset) | `35` | Max `run_attempt` count per UTC month |
| `OPENAI_IDENTITY_PROVIDER_ID` | For Pass 1 | `idp_...` | OpenAI WIF provider ID |
| `OPENAI_SERVICE_ACCOUNT_ID` | For Pass 1 | `sa_...` | OpenAI WIF service account ID |
| `ANTHROPIC_FEDERATION_RULE_ID` | For Pass 2 | `fdrl_...` | Anthropic WIF federation rule ID |
| `ANTHROPIC_ORGANIZATION_ID` | For Pass 2 | `...` | Anthropic organization UUID |
| `ANTHROPIC_SERVICE_ACCOUNT_ID` | For Pass 2 | `svac_...` | Anthropic WIF service account ID |
| `ANTHROPIC_WORKSPACE_ID` | For Pass 2 | `wrkspc_...` | Anthropic dedicated workspace ID |
| `OPENAI_OIDC_AUDIENCE` | Optional | `https://api.openai.com/v1` | Override OpenAI OIDC audience |
| `ANTHROPIC_OIDC_AUDIENCE` | Optional | `https://api.anthropic.com` | Override Anthropic OIDC audience |
| `UPSTREAM_WATCH_MAX_ITEMS_PER_RUN` | Optional | `15` | Max AI-triaged items per run |
| `UPSTREAM_WATCH_MAX_PASS2_PER_RUN` | Optional | `5` | Max Pass 2 calls per run |

## Local Verification

```bash
python3 -m unittest discover -s tools/upstream-watch -p 'test_*.py' -v
ruby scripts/actions-security-contract.rb
ruby scripts/actions-security-contract.test.rb
actionlint
```
