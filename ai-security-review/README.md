# AI Security Review

Runs an AI security review on pull requests, but only when the rules say a scan is worth it. Findings are posted as inline PR review comments. The workflow never fails because of findings. They are advisory, and blocking belongs at the org-ruleset or branch-protection layer.

There are two ways to use it:

- **Combined (private and internal repositories):** call `code-security-analysis-private-repo.yml`. It runs zizmor, Semgrep and the AI review in parallel.
- **Standalone:** call `ai-security-review.yml` on its own.

```
caller workflow (in your repo)
  ├─ .github/workflows/code-security-analysis-private-repo.yml   (reusable, in this repo)
  │    ├─ zizmor
  │    ├─ semgrep
  │    └─ ai-security-review.yml                                 (reusable, in this repo)
  │         ├─ gate:   ai-security-review/gate        decides scan / skip, writes the reason to the job summary
  │         └─ review: mozilla/claude-code-security-review (fork of anthropics/claude-code-security-review)
  └─ or call .github/workflows/ai-security-review.yml directly
```

The public-repository workflow (`code-security-analysis-public-repo.yml`) does not include the AI review.

## Using it

First check the [trust assumptions](#trust-assumptions-where-it-can-be-used). Only onboard a repository where every author who can open a same-repo pull request is trusted.

### Through the organization ruleset

In the `mozilla` organization, the AI review runs through an organization ruleset (required workflow) on private and internal repositories, together with zizmor and Semgrep. You do not add a workflow file or the Anthropic variables. A repository admin does the following:

1. **Set the `ssdlc-opt-in` custom property to `true`** under **Settings → Custom properties**. This is a custom property, not a label. Set it to `false` to turn the analysis off.
2. **Create the two labels:** `ai-review` (requests a new review) and `skip-ai-review` (opts a PR out).

   ```bash
   gh label create ai-review --color 0E8A16 --description "Request an AI security review"
   gh label create skip-ai-review --color D93F0B --description "Skip the AI security review"
   ```

### With a caller workflow

Only for a repository the ruleset does not cover.

1. **Grant the caller the permissions the workflow needs.** GitHub rejects the run at startup if the calling job grants less than any nested job requests.

   | Permission | Needed by |
   |---|---|
   | `contents: read` | checkout in every job |
   | `actions: read` | the zizmor job (combined workflow only) |
   | `id-token: write` | the Anthropic Workload Identity Federation token exchange |
   | `pull-requests: write` | the gate (PR files, comments, labels) and the inline review comments |

2. **Trigger on `pull_request`** with the right types. Listing `types` replaces GitHub's defaults (`opened`, `synchronize`, `reopened`), so list every type you need.
   - **Combined:** `opened`, `synchronize`, `reopened`, `ready_for_review` and `labeled`. Keep `synchronize` so zizmor and Semgrep scan every push to a PR. The combined workflow's `if` on the AI job skips the AI review on pushes and on drafts when they are opened (see [When does a review run?](#when-does-a-review-run)).
   - **Standalone:** `opened`, `reopened`, `ready_for_review` and `labeled`. Do not add `synchronize`: the gate does not skip it, so every push would start a new review.
3. **Make the Actions variables available** to the repository: `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_WORKSPACE_ID`. No secret is needed. They are set as organization variables with access limited to selected repositories, so onboarding a repository means adding it to that list. A reusable workflow reads `vars` from the calling repository, so variables defined only in this repository are not enough. Without them, the AI review fails at the Anthropic token exchange, while zizmor and Semgrep still run.
4. **Create two labels** in the repository: `ai-review` (requests a new review) and `skip-ai-review` (opts a PR out). For example: `gh label create ai-review --color 0E8A16 --description "Request an AI security review"` and `gh label create skip-ai-review --color D93F0B --description "Skip the AI security review"`.
5. **Add the caller workflow** to `.github/workflows/` in your repository.
   - Standalone: there is no template. Call `.github/workflows/ai-security-review.yml` directly, with the standalone trigger types and the permissions above (`actions: read` is not needed).
   - Combined: copy [`workflow-templates/ssdlc-actions-private-repo.yml`](../workflow-templates/ssdlc-actions-private-repo.yml). It already has the permissions and trigger types above:

   ```yaml
   on:
     push:
       branches: ["main"]
     pull_request:
       branches: ["main"]
       types: [opened, synchronize, reopened, ready_for_review, labeled]

   permissions: {}

   jobs:
     code-security-analysis:
       # Optional: do not start a run for labels other than `ai-review`. Without
       # it, any other label reruns zizmor and Semgrep (the AI review still skips).
       if: github.event.action != 'labeled' || github.event.label.name == 'ai-review'
       permissions:
         contents: read
         actions: read # zizmor
         id-token: write # Anthropic Workload Identity Federation (OIDC)
         pull-requests: write # gate comments and inline review comments
       uses: mozilla/ssdlc-actions/.github/workflows/code-security-analysis-private-repo.yml@main
   ```

   The caller's `if` applies to the whole called workflow, so it can only start or skip all three jobs together. The AI-only rules (skip pushes and drafts on open) live on the AI job inside the combined workflow, so do not move them to the caller.

6. **Reference `@main`.** The security scans are managed centrally through a GitHub organization ruleset (required workflow). This caller is only for teams that want to try the scans on a repository the ruleset does not cover. If your repository uses a GitHub Actions lockfile (`actions.lock`), run `gh actions-lock` after adding the caller so `main` is pinned to its commit.

   Inside this repository, the nested calls (the combined workflow calling `ai-security-review.yml`, and the gate action) use the `$/` self-reference, which loads them from the same commit as the caller, so they need no ref or version bump. Third-party actions are pinned in [`.github/workflows/actions.lock`](../.github/workflows/actions.lock). After changing a `uses:` line, update the lockfile in the same PR. The `verify-lockfile` check fails if it does not match.

The standalone workflow accepts an optional `claude-model` input (default `claude-opus-5-5`), which it passes to the review action. The combined workflow uses that default.

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant Repo as Scanned repo<br/>(caller workflow)
    participant SSDLC as mozilla/ssdlc-actions<br/>(reusable workflow + gate)
    participant GH as GitHub<br/>(API + OIDC)
    participant Fork as mozilla/claude-code-security-review<br/>(fork of the review action)
    participant Anthropic as Anthropic API

    Repo->>SSDLC: PR opened, reopened or ready for review, or ai-review label added
    SSDLC->>GH: List changed files and labels
    GH-->>SSDLC: Files and labels
    Note over SSDLC: Gate applies the policy rules: scan or skip
    SSDLC->>GH: Request OIDC token (audience: Anthropic)
    GH-->>SSDLC: Signed GitHub token
    SSDLC->>Anthropic: Exchange GitHub token once (Workload Identity Federation)
    Anthropic-->>SSDLC: Short-lived Anthropic token
    SSDLC->>Fork: Run the action on the PR head, with the Anthropic token
    Fork->>Anthropic: Review the diff, filter false positives
    Anthropic-->>Fork: Findings
    Fork->>GH: Post inline review comments on the PR
    GH-->>Repo: Findings appear as review comments on the PR
```

The GitHub token is exchanged once per job, because Anthropic accepts each one only once. The resulting Anthropic token cannot be refreshed and lasts about 10 minutes at most, so a review that runs longer fails. The workflow never fails the PR because of findings. Every skip by the gate is written to the job summary. The next section explains when a review runs.

## When does a review run?

Two checks decide this, one after the other:

1. **The trigger decides _when_ the AI review job starts**, based on what just happened to the PR (opened, pushed to, labelled, …).
2. **The gate decides _whether_ the PR is worth reviewing**, based on what the PR contains (who opened it, its labels, the files it changes).

A review runs only when both say yes. Every review that runs is the same full review of the diff.

### 1. The trigger: when the AI job starts

In the combined workflow, the trigger is the `if` on the `ai-security-review` job. It only affects the AI review, so zizmor and Semgrep still run on every event the caller sends:

| Event | zizmor and Semgrep | AI review job |
|---|---|---|
| PR opened or reopened (not a draft) | run | starts |
| Draft PR opened or reopened | run | skipped |
| Draft marked ready for review | run | starts |
| Push to a PR (`synchronize`) | run | skipped |
| `ai-review` label added (also on a draft) | run | starts |
| Other label added | nothing starts (with the caller's optional `if`) | skipped |
| Push to `main` | run | skipped |

- **Drafts** are reviewed once, when they are marked ready. Add `ai-review` to a draft for early feedback.
- **Pushes** do not start a new review. To request one after more commits, add the `ai-review` label. The gate removes the label so it can be applied again. Adding `ai-review` also re-runs zizmor and Semgrep, because they are part of the same workflow run.

In the standalone workflow there is no such `if`: the AI job starts on every event the caller sends, including drafts when they are opened, and only the gate decides.

### 2. The gate: whether the PR is reviewed

The gate is the first job of the AI review. It applies the central rules in [`policy/default.yml`](policy/default.yml), in this order:

1. **Always skipped:**
   - events other than `pull_request`
   - labels other than `ai-review`
   - PRs from forks
   - PRs labelled `skip-ai-review` (opt-out; it also wins over the `ai-review` label)
   - PRs by bots (e.g. Dependabot)
2. **Skipped** if the PR changes more than 100 files. The gate posts a PR comment (once) asking for a separate review, because the review and its comments only cover 100 files.
3. **Review** if lines were added to a dependency manifest (`package.json`, `requirements*.txt`, `go.mod`, …). This applies even under `docs/` or `tests/`. This rule only decides that a review runs. The review does not check dependency versions against a vulnerability database (see [Known limitations](#known-limitations)).
4. **Skipped** if the PR only changes documentation or test files. For renames, both the old and new paths count.
5. Otherwise **reviewed**.

The job summary always says which rule matched, or why the review was skipped. Repositories cannot change these rules. If the gate itself fails (for example, a GitHub API error), the review is skipped and a warning annotation appears on the PR's checks. When a new review will run, the gate first deletes the earlier inline findings.

To opt a PR out, add the `skip-ai-review` label when the PR is created, or open it as a draft, add the label, then mark it ready. A label added later does not remove a review that already ran. It only blocks later runs.

### Reading the checks on a PR

| What the checks show | What it means |
|---|---|
| `ai-security-review` skipped (one check) | The trigger skipped it, for example a push or a draft |
| `ai-security-review / Gate` passed, `Claude security review` skipped | The gate skipped it. The Gate job summary says why |
| `ai-security-review / Gate` and `Claude security review` passed | The PR was reviewed. Findings appear as inline comments |
| `code-security-analysis` skipped (one check) | A label other than `ai-review` was added, and the caller's `if` stopped the whole run |

Checks belong to a commit, not to a PR. Two PRs on the same commit show each other's runs.

## Trust assumptions: where this GH workflow can be used

**Every author who can open a same-repo pull request must be trusted with the review's credentials.** Only use this workflow in repositories where that is true. The combined private-repo workflow applies this to every repository that calls it, not only to repositories that call the standalone workflow.

Do **not** onboard a repository if any of these apply:

- Contributors with write access are not all trusted, for example a public repository with outside collaborators, or access granted to contractors or external teams.
- Pull requests from untrusted sources are pushed to branches in the repository itself, rather than coming from forks.
- The repository holds data or access that the review's `GITHUB_TOKEN` or the Anthropic workspace should not expose to its contributors.

## Development

Requires Python 3.13 or later (the gate uses `PurePath.full_match`).

```sh
pip install pytest pyyaml
python -m pytest ai-security-review/gate
```

## Known limitations

- **Findings are advisory and not deterministic.** The review is a model, so a rescan can report different findings or miss one. Use a deterministic check (for example Semgrep) for anything that must block a merge.
- **A rescan deletes the earlier findings.** `mozilla/claude-code-security-review` skips posting when the PR has any of its security comments, even resolved ones. So when a rescan will run, the gate first deletes the bot's earlier inline findings, and any replies on them are lost. The deletion happens before the review runs, so if the review then fails, the PR is left without findings and the failed review job is the only sign.
- **It is not a dependency scanner.** The review analyzes the code in the diff. It has no vulnerability database and no logic for package versions, so it is not expected to flag vulnerable or outdated dependencies. Use a dedicated dependency scanner (for example Dependabot alerts, dependency review or OSV-Scanner) for that.
- **Some categories are never reported.** The review action excludes denial of service, rate limiting and resource exhaustion findings, and drops findings in Markdown files.
- **Code merged without a PR is not reviewed.** Neither are PRs from forks.
- **The public-repository workflow does not include the AI review.**
