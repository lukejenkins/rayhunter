# lukejenkins/rayhunter

This is a personal fork of [EFF's Rayhunter](https://github.com/EFForg/rayhunter), which watches a mobile
hotspot's Qualcomm diagnostic stream for signs of a cell-site simulator (IMSI catcher). We use the fork to port
Rayhunter to more hotspots and to collect fixes, which we then send upstream one at a time.

This branch only holds this page. For the official releases, install guide and documentation, see
[EFForg/rayhunter](https://github.com/EFForg/rayhunter) and its
[documentation site](https://efforg.github.io/rayhunter/). This fork is not affiliated with or supported by EFF.

## Branches in this fork

| Branch | What it is |
|---|---|
| [`orbic-r500l5`](https://github.com/lukejenkins/rayhunter/tree/orbic-r500l5) | Proof-of-concept port to the Orbic R500L5, a Verizon 5G hotspot (Qualcomm SDX55): recording, analysis, LCD status and GNSS-tagged recordings |
| [`orbic-rc400l`](https://github.com/lukejenkins/rayhunter/tree/orbic-rc400l) | Fixes and improvements for the Orbic RC400L, the hotspot Rayhunter was built for. Just started, so it still matches upstream `main` |
| [`rrc-choice-extension-additions`](https://github.com/lukejenkins/rayhunter/tree/rrc-choice-extension-additions) | `telcom-parser` decodes RRC CHOICE extension additions, so fewer messages are skipped as unparseable |
| [`feat/diag-stream-http`](https://github.com/lukejenkins/rayhunter/tree/feat/diag-stream-http) | Opt-in `/api/diag/stream` HTTP endpoint that serves the raw `/dev/diag` bytes |
| [`main`](https://github.com/lukejenkins/rayhunter/tree/main) | A copy of upstream `main` with no changes of ours |

Other branches here are old copies of upstream branches, made when the fork was created.

## Other forks we've worked with

| Fork and branch | What it is |
|---|---|
| [`mallorybowes/rayhunter` `m2100-support`](https://github.com/mallorybowes/rayhunter/tree/m2100-support) | Mallory Bowes-Brown's port to the Inseego M2100. We contributed fixes to it ([PRs #1–#11](https://github.com/mallorybowes/rayhunter/pulls?q=is%3Apr+author%3Alukejenkins)) |
