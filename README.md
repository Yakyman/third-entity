# The Third Entity

This repository holds Arthur Yakymenko’s papers on the hypothesis about the agentic operating system.

## The hypothesis

From the first paper, § 4, “Hypothesis”:

> **Our hypothesis.** A range of authority between isolating the agent and granting it all the owner’s authority
> exists only when two conditions are met.
>
> 1. The operating system distinguishes the agent from the human and from the program. To the operating system,
>    the agent is a third entity.
> 2. The operating system itself lets the owner specify, in one place, the rule set for everything the agent
>    does on the computer — both prohibitions and conditions.
>
> We call such an operating system **agentic**. Under the hypothesis, neither a separate account nor a program
> running on top of the system provides this. The dedicated agent page in Windows and the single interface
> announced by Astra Group come especially close to this formulation. For the former, there is documentation of
> specific permissions, and for the latter, a description of the interface’s purpose and a demonstration of the
> assistant. Neither piece of evidence is sufficient to establish full coverage. The hypothesis has not been
> tested.

## Papers

**The Third Entity: A Hypothesis About the Agentic Operating System** (3 December 2026).
[Page](https://yakyman.com/agentic-os) · [PDF](https://yakyman.com/agentic-operating-system-v1.pdf).
In this repository: `first-paper/paper1-en.md` and `first-paper/agentic-operating-system-v1.pdf`.

**The Third Entity: The Cell Concept and a Plan for Testing It** (4 December 2026) — version 2, 9 December 2026.
[Page](https://yakyman.com/agentic-os-2) · [PDF](https://yakyman.com/agentic-operating-system-v2.pdf).
In this repository: `second-paper/paper2-en.md` and `second-paper/agentic-operating-system-v2.pdf`.
The first version is available in [first-version](second-paper/first-version/) and [on the website](https://yakyman.com/agentic-os-2-first-version).

**The Third Entity: A First Build of the Cell and What It Showed** (8 December 2026) — version 2, 9 December 2026.
[Page](https://yakyman.com/agentic-os-3) · [PDF](https://yakyman.com/agentic-operating-system-v3.pdf).
In this repository: `third-paper/paper3-en.md` and `third-paper/agentic-operating-system-v3.pdf`.
The first version is available in [first-version](third-paper/first-version/) and [on the website](https://yakyman.com/agentic-os-3-first-version).

**The Third Entity: Why an Agentic Operating System Needs a Declarative Foundation** (12 December 2026).
[Page](https://yakyman.com/agentic-os-4) · [PDF](https://yakyman.com/agentic-operating-system-v4.pdf).
In this repository: `fourth-paper/paper4-en.md` and `fourth-paper/agentic-operating-system-v4.pdf`.

[All papers by Arthur Yakymenko](https://yakyman.com/papers)

## First build

The `first-build` directory contains the cell’s source code, the measurement table, and records of the automatic
and manual checks. Its [README](first-build/README.md) explains how to build the Debian test machine and repeat
the checks.

## What comes next

We will test the hypothesis on Kibernesis, a declarative system we are building. Until it is ready, we defer
the paper on the rule set.

We will publish test cases and criteria for failure before testing. A party that did not build the system will
run the same cases on ordinary and declarative foundations. The result holds only for the cases tested. If the
results on the two foundations do not differ, we will withdraw the conjecture about the declarative foundation.
Both original conditions will stand.

## License

© 2026 Arthur Yakymenko.

* Code is licensed under the GNU Affero General Public License, version 3 only (AGPL-3.0-only); see
  `LICENSE-CODE`.
* All other files — texts, records, tables and data — are licensed under the Creative Commons Attribution 4.0
  International License (CC BY 4.0); see `LICENSE` and <https://creativecommons.org/licenses/by/4.0/>.
