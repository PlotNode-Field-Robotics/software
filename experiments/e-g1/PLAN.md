# E-G1: what GitHub sends when GAMES evidence starts (D-170)

**Question.** The G1 design would start the judge on `workflow_run` `in_progress` of "GAMES evidence"
instead of `completed`. Before building it, record what GitHub really sends, case by case:

1. Which `workflow_run` actions fire (`requested`, `in_progress`, `completed`), and how many of each,
   per attempt: one job, several jobs, a matrix, a full re-run, a partial `--failed` re-run.
2. Does `in_progress` (or `requested`) fire on re-runs? Do run id and attempt number behave as
   documented (same id, attempt + 1)?
3. At `in_progress`, what do the event and `GET /runs/{id}/attempts/{attempt}` say (status,
   conclusion, `run_started_at`)? Do the payload's `head_sha`, `path`, `event`, repository id and
   `head_repository.id` match the attempt endpoint?
4. Runs that never start: cancelled while queued, and cancelled by `cancel-in-progress` before a
   runner picked them up. Is any `in_progress` sent? What is the `completed` conclusion?
5. A run whose jobs are all skipped, and an invalid workflow: which actions, if any, arrive?
6. A first-time outside contributor's fork PR waiting for approval: status and conclusion while it
   waits, which actions fire before and after approval, and whether approval keeps run id and attempt.
7. Artifacts across attempts: how many are listed per run, `created_at` against `run_started_at`,
   whether an artifact uploaded in attempt 1 is still listed after a partial re-run, and whether
   `overwrite: true` changes the artifact id.
8. Hop latency: time from the event's `updated_at` to the listener's start.

**Method.** `.github/workflows/exp-g1-listener.yml` runs on `workflow_run` of "GAMES evidence" with
`types: [requested, in_progress, completed]`. It has no secrets, `permissions: {}` at the top and
`actions: read` for its one job, no checkout and no PR code. For each event it records selected fields
of the payload and, at that moment, the attempt, the newest run, the attempt's jobs and the run's
artifacts (ids, states, times, shas only: no logins, names, titles or messages), into its step summary
and an artifact named `e-g1-<run>-a<attempt>-<action>-l<listener run>-<listener attempt>`
(kept 3 days). It records only PR runs and push runs of `wip/exp-g1*` branches; other wip pushes give a
skipped listener run with no runner. `workflow_run` runs only the copy on `main`, so **nothing is
recorded until the listener is merged to main** (carded PR). `analyze.py` turns the downloaded records
into one Markdown section per GAMES run, with the answers above.

The cases below use throwaway branches named `wip/exp-g1-*`, made from main after the merge. They are
never merged. The variant workflows in `variants/` replace `evidence.yml` on their branch only.

## Setup (once, after the merge)

```bash
R=PlotNode-Field-Robotics/software
cd <a clone of software at main>
mkdir -p ~/e-g1/records; : > ~/e-g1/cases.txt   # one "<GAMES run id> <case>" per line
# GAMES run ids of a branch (newest first):
games() { gh run list -R $R --workflow evidence.yml --branch "$1" --limit 5 \
            --json databaseId,event,status,conclusion,attempt,headSha; }
# A throwaway branch from main whose GAMES file is a variant. The judge
# selftest and rectifier are dropped on the branch only, to save runners.
variant() { git switch -c "wip/exp-g1-$1" origin/main &&
  cp "experiments/e-g1/variants/$1.yml" .github/workflows/evidence.yml &&
  git rm -q .github/workflows/judge-selftest.yml .github/workflows/rectifier.yml &&
  git commit -qam "experiment: E-G1 $1 variant (throwaway, never merged)" &&
  git push -u origin "wip/exp-g1-$1"; }
```

## Cases

Run each, wait for the step named, then add its GAMES run id to `~/e-g1/cases.txt`.

1. **Normal PR (one job, real GAMES).** `git switch -c wip/exp-g1-normal origin/main`, make one
   harmless change (for example a blank line at the end of this file), commit, push, and open a PR to
   `main` titled "experiment: E-G1 normal (do not merge)". Wait for GAMES `completed`.
   Case label `normal-pr`. Who: Claude main session or the owner (subagents never open PRs).
2. **Full re-run.** `gh run rerun -R $R <case 1 run id>`; wait for completion. Same run id, attempt 2;
   label it `full-rerun` in a comment line (`# <id> attempt 2 = full re-run`).
3. **Multi-job + matrix, then partial re-run.** `variant multi`. Attempt 1 has four jobs (one a 2-way
   matrix) and `flaky` fails on purpose. When it is completed: `gh run rerun -R $R <id> --failed`
   (attempt 2: only `flaky` re-runs, `evidence` stays from attempt 1). When that completes:
   `gh run rerun -R $R <id>` (attempt 3, full: does the `evidence-overwrite` id change?).
   Label `multi-matrix-partial`.
4. **Cancel while queued.** `variant queued`. Its only job asks for a runner that does not exist, so
   the run stays queued. Check `games wip/exp-g1-queued` shows `queued`, wait 60 s, then
   `gh run cancel -R $R <id>`. Label `cancel-queued`.
5. **Cancelled by concurrency before a runner.** On `wip/exp-g1-queued`:
   `git commit --allow-empty -qm "experiment: E-G1 supersede" && git push`. GAMES's
   `cancel-in-progress` cancels the queued run of the previous push. Label the old run
   `cancel-in-progress-queued`; cancel the new one with `gh run cancel` and label it `cancel-queued-2`.
6. **All jobs skipped.** `variant skipped`; wait for completion. Label `all-skipped`.
7. **Invalid workflow.** `variant invalid`. GitHub should fail it at start-up; the run may be listed
   under the file path, not "GAMES evidence". Find its id with
   `gh run list -R $R --branch wip/exp-g1-invalid --limit 5` and label it `invalid-workflow`.
   No record at all is a valid answer (the report lists labelled runs with no record).
8. **First-time outside fork PR waiting for approval. Owner only.**
   - Needs a real GitHub account that is not an org member or collaborator and has never had a PR
     merged here, and the repository's fork-approval policy (Settings > Actions > General >
     "Approval for running fork pull request workflows from contributors"). The owner reads that
     setting; agents never open or change settings. With "first-time contributors" any such account
     works; with "first-time contributors who are new to GitHub" the account must also be new.
   - From that account: fork the repo, change one line in a doc, open a PR to `main` titled
     "experiment: E-G1 fork approval (do not merge)". Commit with a noreply address and no real name.
   - Do **not** approve for 10 minutes. Collect (below), note the GAMES run id
     (`gh run list -R $R --workflow evidence.yml --event pull_request --limit 5`), label `fork-waiting`.
   - Then press "Approve and run workflows" on the PR. Wait for GAMES `completed`, collect again.
     The same run id should now show the approved attempt; label nothing new unless the id changed
     (then label the new id `fork-approved`).
   - Close the PR without merging and delete the fork.
9. *(Optional, owner decision: needs a settings change.)* An environment wait, using a protected
   environment on a variant job. Not part of this plan unless the owner asks for it.

## Collect and analyse (within 3 days: the records expire)

```bash
gh run list -R $R --workflow exp-g1-listener.yml --limit 300 --json databaseId -q '.[].databaseId' |
  while read -r id; do d=~/e-g1/records/$id
    [ -d "$d" ] || gh run download "$id" -R $R -D "$d" 2>/dev/null || true; done
python3 -I experiments/e-g1/analyze.py ~/e-g1/records --cases ~/e-g1/cases.txt > ~/e-g1/report.md
```

Skipped listener runs have no artifact; the download error is expected. Write the answers into
`experiments/E-G1.md` (like `E2.md`) in a follow-up PR, with the run ids.

## Clean up

- Delete the throwaway branches: `git push origin --delete wip/exp-g1-normal wip/exp-g1-multi
  wip/exp-g1-queued wip/exp-g1-skipped wip/exp-g1-invalid` (close the case 1 PR first).
- The listener costs one short job per action of every PR's GAMES run while it is on main. Remove
  `exp-g1-listener.yml` in the follow-up PR that records the result (carded like this one).
