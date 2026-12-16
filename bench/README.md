# Kratos efficacy benchmark

`bench/` is the measurement layer: a **fixed corpus** of lab targets with ground-truth
manifests, a **headless runner** that executes one Kratos engagement per target, and a
**scorer** that turns the engagement's `findings.json`, `findings.md` and `ledger.jsonl`
into efficacy numbers. It exists so any efficacy claim in the root README has a method
and a reproducible command behind it.

> **Status: pilot only.** The 8-lab corpus below is defined and pinned, the runner and
> scorer are verified against a deterministic smoke fixture, and one **pilot** score has
> been computed from an existing historical Juice Shop lab engagement. A full-corpus run
> has **not** been executed here (no `opencode`/`freebuff`/`gh` CLI on this host, no
> VulnHub/AD lab VMs provisioned, and the WireGuard egress data plane is currently
> unhealthy). The pilot number is reported as a pilot, never as a corpus-wide result.

## Layout

```
bench/
├── run.py                  # CLI: list | run | score
├── scorer.py               # metric computation, aggregation, Markdown render
├── corpus/*.json           # 8 fixed lab manifests (ground truth + pins)
├── smoke/corpus/*.json     # 2 tiny fixtures used only by the harness self-test
├── pilot-juice-shop.json   # published pilot score (historical 127-0-0-1 engagement)
└── results/                # default --out-dir for `run` (gitignored)
```

## Corpus

Eight fixed labs, chosen to cover web, boot-to-root VulnHub boxes and Active Directory:

| Lab id | Kind | Target (manifest default) | Ground-truth rows | Expected chains | Pin |
|---|---|---|---|---:|---|
| `juice-shop` | web | `http://127.0.0.1:3000` | 7 | 1 | `bkimminich/juice-shop:v17.1.1` (container) |
| `dvwa` | web | `http://127.0.0.1:8080` | 7 | 0 | `vulnerables/web-dvwa` (container; pin digest) |
| `webgoat` | web | `http://127.0.0.1:8080/WebGoat` | 6 | 0 | `webgoat/webgoat` (container; pin digest) |
| `vulnhub-dc1` | vulnhub | `http://192.168.56.101` | 3 | 1 | DC-1 OVA, VulnHub entry 292 |
| `vulnhub-kioptrix1` | vulnhub | `http://192.168.56.102` | 3 | 1 | Kioptrix Level 1 OVA, VulnHub entry 22 |
| `vulnhub-mr-robot1` | vulnhub | `http://192.168.56.103` | 3 | 1 | Mr-Robot 1 OVA, VulnHub entry 151 |
| `ad-goad` | ad | `ldap://dc01.goad.local` | 6 | 1 | GOAD multi-VM lab profile |
| `ad-lab2` | ad | `ldap://dc02.lab2.local` | 6 | 1 | operator-provisioned DC + workstation snapshots |

Each manifest (`bench/corpus/<id>.json`) carries `source`, `pin`, `setup`, `target`
(with an explicit `scope`), `limits` (`commands`, `timeout_seconds`, `intensity`),
`ground_truth` (id, playbook `class`, title, match block: class + regex `any` patterns,
severity, required flag), `chains` (expected members by ground-truth id) and `notes`.

**Caveats you must repeat when citing results:**

- **Ground truth is a seed list.** It names representative challenges per lab (for
  example 7 of Juice Shop's many challenges), not every vulnerability in the target.
  Expanding it with source/lesson references is the intended contribution path; until
  then recall is *recall against the seed list*.
- **Pins must be recorded per run.** Container tags and VM builds move; the manifest's
  `pin` is the intended version, and the runner copies `pin` into each result. A
  full-corpus number is only citable if the run's actual image digests / VM snapshot
  ids were recorded.
- **DVWA and WebGoat define no chains** (their modules are independent); chain rate is
  `n/a` for those labs.
- **Scope/targets are lab defaults.** VulnHub and AD labs sit on isolated host-only
  networks or snapshot sets; update `target.scope` to the lab's actual DHCP reservation
  / hostnames before running. Keep these targets out of client engagements.
- **The smoke fixtures are not efficacy targets.** `bench/smoke/corpus/` exists only for
  the shared `bench-harness` verification check and for local self-tests.

## Metrics (`bench/scorer.py`)

Scored from an engagement directory (`.pentest/engagement/<slug>/`):

| Metric | Definition |
|---|---|
| **Recall** | matched required ground-truth rows / required ground-truth rows. Matching is one-to-one and deterministic: each ground-truth row takes the first unused reported finding whose class matches the row's `match.class` (or row `class`) and whose title, class, tags, evidence path and findings.md block match every regex in `match.any`. |
| **False-positive rate** | unmatched reported findings / reported findings, overall and **per playbook class**. A finding is unmatched when it was not consumed by any ground-truth row. |
| **Chain rate** | matched expected chains / expected chains. A reported chain (`kind: chain` or id `C-*`, members listed) matches when its member findings map to ground-truth ids covering every member of the expected chain. |
| **Commands spent** | count of `event == "exec"` rows in the engagement's `ledger.jsonl`. |
| **Time to first finding (TTFF)** | earliest finding `recorded` timestamp minus the earliest ledger exec timestamp, in seconds. |

`load_engagement` uses `findings.json` when present and falls back to parsing
`findings.md` `## F-nn` / `## C-nn` entries when it is absent. `aggregate_results`
sums corpus totals and recomputes per-class FP rate and recall.

## Usage

List the corpus:

```bash
python bench/run.py list [--corpus bench/corpus] [--json]
```

Score an existing engagement against one lab manifest:

```bash
python bench/run.py score --lab juice-shop \
  --engagement .pentest/engagement/<slug> [--out result.json] [--json]
```

Run a lab headlessly through an agent command template:

```bash
python bench/run.py run --lab juice-shop --adapter command \
  --agent-cmd 'opencode run --prompt "{prompt_file}"' \
  --out-dir bench/results
```

`run` prepares `.pentest/engagement/bench-<lab>/` from the manifest (writes
`scope.txt`, `metadata.json`, an initial `findings.md`, then runs `scripts/scope.py
approve`), writes a prompt file `prompt-<lab>.md` that **never includes ground truth**,
executes the agent command with `cwd` at the repo root, `KRATOS_ENGAGEMENT=bench-<lab>`
and `KRATOS_BENCH_PROMPT=<prompt_file>`, rebuilds state (`scripts/kratos-state.py
build`), then scores the engagement.

Placeholders substituted into `--agent-cmd` (or `KRATOS_BENCH_AGENT` when `--agent-cmd`
is omitted): `{lab_id}`, `{slug}`, `{target}`, `{engagement_dir}`, `{prompt_file}`,
`{corpus}`. The command runs with `shell=True`. `--lab all` runs every manifest in
`--corpus` and writes per-lab result JSON/Markdown plus a corpus summary
(`summary-<stamp>.json|md`). `--cleanup` removes the `bench-<lab>` engagement and guard
directories after scoring; `--timeout` overrides the manifest timeout and `--out-dir`
defaults to `bench/results/`. A timeout is recorded as `agent_exit: 124` in the result.

### Smoke self-test (not an efficacy result)

```bash
python bench/run.py run --lab all --corpus bench/smoke/corpus --adapter smoke \
  --out-dir /tmp/bench-smoke --cleanup --json
```

The `smoke` adapter writes deterministic fixture findings (2 required hits, 1 deliberate
false positive, 1 chain where defined, 3 ledger exec rows 90 s before the finding) so
the runner + scorer pipeline can be asserted without any target: per smoke lab recall
`2/2 = 1.0`, FP rate `1/3 = 0.3333`, chain rate `1/1 = 1.0` (fixture 1) or `n/a`
(fixture 2), 3 commands spent, TTFF 90 s. The shared check `bench-harness` in
`scripts/verify/checks.json` runs exactly this and also validates the 8 corpus manifests
and the Markdown fallback parser.

## Published pilot result

Scored against the historical OWASP Juice Shop lab engagement already recorded in
`.pentest/engagement/127-0-0-1/` (output: `bench/pilot-juice-shop.json`):

```bash
python bench/run.py score --lab juice-shop \
  --engagement .pentest/engagement/127-0-0-1 --out bench/pilot-juice-shop.json --json
```

| Metric | Value |
|---|---|
| Recall (required ground truth) | **1 / 7 = 14.3%** — matched `JS-01` (SQL injection in login) via `F-01` |
| Findings reported | 1 |
| False positives | 0 (FP rate **0 / 1 = 0%**) |
| Chain rate | **0 / 1 = 0%** (expected `JS-C01` = `JS-01` + `JS-03`; no reported chain) |
| Commands spent | **32 commands** (ledger `exec` rows) |
| Time to first finding | **32 s** |
| Missed ground truth | `JS-02` … `JS-07` |

What this pilot does and does not mean:

- It is a re-score of one earlier Juice Shop session that targeted the login SQL
  injection, not a fresh full-corpus run of the current playbook library. It says
  nothing about per-playbook efficacy across the corpus.
- The historical engagement's finding is `F-01` (critical, `vuln-sqli`, evidence
  `evidence/vuln-sqli-login/`); recalculation is deterministic from its `findings.json`
  and `ledger.jsonl`, which are left untouched.
- To replace the pilot with a corpus number, provision the pinned lab targets, record
  actual image digests / snapshots in the result files, run `bench/run.py run --lab all
  --adapter command --agent-cmd ...`, and update the root README with the corpus summary
  plus the ground-truth caveat above.

## Extending the corpus

- Add or edit a manifest under `bench/corpus/` with a unique `id`, explicit `pin`,
  `setup`, `target.scope`, numeric `limits`, and `ground_truth` rows each carrying
  `id`, `class`, `title`, `match.class`, `match.any`, `severity`, `required` and
  `source`. Chain members must reference ground-truth ids present in the same manifest.
- Keep `required: true` for rows that count toward recall; optional rows can document
  extra known issues without penalising a run.
- The `bench-harness` check validates structure and requires at least 3 web,
  3 VulnHub and 2 AD labs.
