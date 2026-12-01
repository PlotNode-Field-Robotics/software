# Stage 0 (Ground): gate bootstrap results

This page records what the stage-0 experiments answered. Every gate setting waits on its experiment.

| # | Question | Answer |
|---|---|---|
| E1 | Can the SAILER App be the only bypass actor for "Restrict updates" on `main` (Free plan, public repo)? | Yes. Ruleset `main-tower` is active, and a direct push by an org owner is rejected (GH013). |
| E2 | Does a `workflow_run` job in a `main`-only environment receive its secrets? | Yes. A job without the environment does not. |
| E3 | Can a no-permission job write caches a trusted job restores? | Same ref: yes (`permissions: {}` does not block cache writes). Cross-ref: pending. |
| E4 | Do build attestations pin the signer workflow and ref? | Yes. A wrong workflow, repo, ref or digest is each rejected. |
| E5 | Do native Secure Enclave SSHSIG signatures set the user-verified bit? | No. Flags are 0x21 (UP=1, UV=0), so the judge does not require UV and the END OF LINE delay stays. |
| E7 | Do fresh seeds catch a hard-coded zoo entry? | Only with enough cases: 2.5% of runs at 16 cases, 97% at 1024, with no false alarms. |
| E8 | Kani and Verus timings on hosted runners | Both run on x86 and arm runners. Cold setup takes about 10–20 s; toy proofs take under 1.5 s. |

This page was added by the first pull request from the agents' fork, which is the stage-0 exit test.
