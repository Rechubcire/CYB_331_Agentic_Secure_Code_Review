# Contribution Report

| Member | Role | What they built (files / features) | Contribution % |
|---|---|---|---|
| Chase Hanavan | R1 — Scanning Agent & Environment | Scanning agent files (agents/scanning/), tool wrappers for sqlmap/dalfox/fuxploider, browser-based XSS check, and scanning tests | 25 |
| JT Depke | R2 — Triage Agent & Safety Score | Triage Files, controller/safter_score.py, and Triage tests | 25 |
| _name_ | R3 — Remediation Agent | | 25 |
| _name_ | R4 — Orchestrator & Controller | | 25 |
| **Total** | | | **100%** |

## Weekly log
### Week of Nov 9
- JT Depke: Started to outline the files needed as well as possible test cases.
- Chase Hanavan: Researched the scanning tools used in the project and how they operated, then drafted an implementation plan for each.
### Week of Nov 16
- JT Depke: Started making the main triage agent.
- Chase Hanavan: Planned out the files required for the Scanner agent and began implementation.
### Week of Nov 23
- JT Depke: Wrapped up the triage agent and wrote some base tests to go alongside it. 
- Chase Hanavan: Continued implementing the main scanner agent and began running it against test cases.
### Week of Nov 30
- JT Depke: Uploaded all files into the central repository and made sure configured tests for triage agent passed.
- Chase Hanavan: Finalized the scanner agent, validated it against a live Juice Shop instance, and fixed several real bugs found along the way.
