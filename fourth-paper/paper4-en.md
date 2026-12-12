# The Third Entity: Why an Agentic Operating System Needs a Declarative Foundation

## Abstract

Suppose a computer owner lets an agent update a program if it adds no new service — a program whose launch the system controls. How can we check this before the update takes effect? We show why, in such cases, the description of what is installed and configured must have the force of law. This conclusion refines our hypothesis about an agentic operating system. We have not tested it experimentally.

## 1. After the first build

The owner is responsible for the computer and assigns the agent a task. The agent chooses its own sequence of actions and acts through the agent program. We call the owner’s prohibitions and conditions for these actions the **rule set** and the environment the system creates for the agent a **cell** (first paper § 1, second § 3). \[[1](#ist-1), [2](#ist-2)\]

In our third paper we built a cell on Debian 13.8 and compared three variants in one measurement table. The result met the requirement under test in 67 of the 80 rows and violated it in 7, while the remaining 6 lacked the required observation. Claude Code and Codex ran in the cell with its own user ID. With the owner’s approval, a command from the cell opened the marked file. On refusal, the file could not be read. An attempt to install a system package from the cell was denied. The agent had no way to request such a change (§§ 2–4). \[[3](#ist-3)\]

In § 6 of our third paper we announced, “Our next paper concerns the rule set. We will define what the owner can write for the cell and how the system will execute what the owner writes.” In choosing rules we returned to the question in our first paper (§ 5). For example, what does the owner authorize when installing a program — running a command or changing what is installed and configured? We lack a system to test the latter in daily work. We therefore state its requirements first. \[[1](#ist-1), [3](#ist-3)\]

## 2. Two extremes and a range

**First extreme — isolation.** Examples are a sandbox (i.e., a restricted environment for running commands) and a separate working account like the one on our server (first paper § 2). \[[1](#ist-1)\]

**Second extreme — full access.** The agent acts with all the owner’s authority.

The **range** is everything the owner can write about the agent’s work. The rule language allows any prohibitions and conditions, with any logic, for any agent action, from “nothing is allowed” to “everything is allowed”. The extremes are two predefined rule sets. The range lets the owner write their own.

**What can be written?** On our laptop the Codex sandbox has three predefined values for `--sandbox`. Choosing from a list rules out writing one’s own condition.

**What do written rules cover?** In Claude Code the owner can write a program to check commands. Ours runs only in Claude Code and sees the command text before execution (second paper § 4 and appendix entries 2.21 and 2.24). Text alone cannot tell us what an arbitrary program will change (second paper § 6). \[[2](#ist-2)\]

Access restrictions and approval prompts already exist for work in a folder. Among the tools examined we found no language that covers everything the agent does and that the system itself executes (first paper §§ 1–4, second § 4). \[[1](#ist-1), [2](#ist-2)\]

## 3. Three points of the hypothesis

Our hypothesis (first paper § 4) states, “A range of authority between isolating the agent and granting it all the owner’s authority exists only when two conditions are met. The operating system distinguishes the agent from the human and from the program. To the operating system, the agent is a third entity. The operating system itself lets the owner specify, in one place, the rule set for everything the agent does on the computer — both prohibitions and conditions.” In § 7 we put forward a separate conjecture about the need for a declarative foundation. \[[1](#ist-1)\]

Both conditions stand, including the need for one place. We state the condition on the third entity more strictly and put it second. The conjecture about the foundation is now third.

1. The system itself enforces the rule set. The rule set is a language, and it covers everything the agent does.
2. For the agent, the system itself creates a cell for one task and knows whose cell it is. Everything the agent sets in motion remains linked to that cell — what it does itself, what others do at its request and what it leaves behind.
3. The foundation is declarative. The only way to change the system is to change its description.

**A cell for one task.** One task permits sending email, another only reading others’ email. In a shared cell, permission to send would depend on which task the agent said it was doing. Different rule sets need different cells. To limit the agent to its owner’s permissions, the system must know whose cell it is.

**The link to the cell.** The agent must not delete photos. Today it asks a cleanup service to free space. The service will choose the files tomorrow. To enforce the prohibition, it must know at deletion time who made the request.

Suppose a line in the owner’s description of the computer allows code to run from a folder the agent can write to. A rule approved a schedule entry to run a file daily. The agent changed the file. That entry will now run different code. Point two covers both cases. The agent must not gain others’ permissions by bypassing the rule set via the service or the file it left behind.

**What remains open.** We have not decided how to keep an edit linked to the cell. We could mark a file’s origin or check the transfer of edits from a copy. A ban on running code absent from the computer’s description does not cover data. For example, the agent could edit a table of invoices the owner’s program uses for payments (seventh paper on declarative systems, § 2.4, questions 1 and 3). Nor does the ban cover a command the agent suggests and the owner types. \[[4](#ist-4)\]

## 4. Deriving the third point

### 4.1. Premises

Consider the update again. All else equal, an update adding no service must pass. If it adds one, the system must reject it before it takes effect. The rule must cover all update paths open to the agent, even via another program. Exactly what passed the check must take effect.

In our experiment the system knew which file was to be opened. For updates, authorizing a command does not determine which services will appear. A program with administrator privileges may enable them during installation (first paper § 7, third § 5.3). \[[1](#ist-1), [3](#ist-3)\]

### 4.2. From result to description

1. **The system needs data on the result before deciding.** If the system cannot tell two updates apart but only one adds a service, the same decision is wrong for one. The request may state the result, or a trial installation on a system copy may reveal it.
2. **The result must be read in terms of the rule.** To compare services before and after the update, the system itself must define what counts as a service and know all its launch points. Observing the copy is not enough. If the first launch is due next year, the service will not run in the trial. The system must account for its launch entry now.
3. **There must be no other way.** Even one unchecked way to add a service lets the agent bypass the condition. This includes a service later created by a program launched at the agent’s request.
4. **We obtain a complete description of services.** The system defines what entries mean and accounts for all launch paths. The entries it recognizes form the full list of services. Changes require a check. The system blocks unlisted services from starting. In this sense the list has the force of law.
5. **From services to the whole system.** Services alone require control of writes to files that tell the system what to launch and of code execution with full administrator privileges. This affects almost all of the system. The range allows a condition on any program or setting. Thus the requirement covers everything installed and configured.

### 4.3. Three possible counterexamples

**A sealed image.** Suppose the system boots from a verified read-only image. If the image identifies all services and no other launch paths exist, it serves as the description. If separately stored user settings can add a service, the image check will miss it. We have not tested these systems (first paper § 7, seventh § 3.2 and Appendix A). \[[1](#ist-1), [4](#ist-4)\]

**A transaction with a checked copy.** The system prepares an update in a separate copy, checks it and switches to it as a whole. The checked result takes effect. If a service can be created directly on the running system, for example by a scheduled job, the check will miss it. If the service list is complete and can change only by such a switch, the requirement is met. Ordinary commands can install the update on the copy.

**An intermediary with administrator privileges.** Suppose `sudo` lets the agent run only an intermediary as administrator. The intermediary installs on a copy, compares files and installs again on the live system. The package version may change meanwhile. The installer may behave differently in another environment. A file comparison may miss a service started by a message from another program. If the intermediary applies the checked copy, covers all launch paths and prevents bypasses, we have the previous case.

### 4.4. Limits of the argument

In our seventh paper a **declaration** is a text that a person has designated as the description of his or her computer. In a declarative system the last successfully applied description has the force of law. What it specifies is what is installed and configured. By default, the system does not allow anything to be installed, configured or launched past the description, even by standard means with administrator privileges. The owner can make an exception with an explicit line. Forcibly disabling protection outside the system’s tools lies beyond the definition (§§ 2.1–2.4). \[[4](#ist-4)\]

**What follows.** To decide in advance whether to allow a result, we need a complete description of the part of the system the rule covers. To prevent bypasses, the system itself must not allow changes past the description. By definition, the description then has the force of law. Without it there is no range for the agent’s work on the system itself.

**What does not follow.** Nothing here requires that the owner write the description of the desired state, that the system be built from scratch or that past changes have no effect on the result. That an image serves as the description for services does not imply the whole system meets our seventh paper’s definition. The declaration alone neither links actions to a cell nor covers the owner’s data (first paper § 7, seventh § 2.3). \[[1](#ist-1), [4](#ist-4)\]

We derived the three revised points logically. We have not tested them experimentally.

## 5. Why practical work stopped

For the test we need a system both declarative by our seventh paper’s definition and **viable**. Viability has three criteria.

1. At least one person uses it daily as their primary system for work.
2. The agent itself and the programs needed for this work run on it.
3. The system receives updates and fixes during daily work.

| System | Declarative by our definition | Viable |
|---|---|---|
| NixOS | no | yes |
| ConfOS | yes | no |
| Needed for testing | yes | yes |

**NixOS.** We start by treating NixOS as viable. In § 3.2 and Appendix D of our seventh paper we tested whether it was declarative. On one of two copies of NixOS 26.05 we used commands available by default to create an account and install a program in an ordinary user’s profile. After we reapplied the same configuration and rebooted, the account remained and the program ran. The other copy had neither. Configuration file checksums matched. \[[4](#ist-4)\]

**ConfOS.** We built it to meet the definition. We did ordinary work on it, built programs and updated the system (seventh paper §§ 4.2–4.4, 5). It was not our primary system for daily work. We ran no agent on it. \[[4](#ist-4)\]

Isolated tests cannot show whether the rule set covers all the agent’s daily work. We have no system with both properties ready for use.

## 6. Decision and conditions for refutation

We will test the hypothesis on Kibernesis, a declarative system we are building. Until it is ready, we defer the paper on the rule set.

The conditions for refutation in § 8 of our first paper stand. Before choosing tasks we will define the actions and conditions the hypothesis covers. Refutation requires full coverage. The owner can express all these rules, and they are enforced on every available path. The owner and ordinary programs retain their permissions. Full coverage must follow from the design and be tested independently. \[[1](#ist-1)\]

- If distinguishing users and using a separate account’s standard permissions suffice, the need for a third entity is refuted.
- If a program on top of an ordinary system provides full coverage by the system’s standard means alone, the need for special support for agents in the system itself is refuted.
- If the system itself offers no way to specify the entire rule set in one place but rules the owner sets and reconciles separately provide full coverage, the need for a single place is refuted.

We will publish test cases and criteria for failure before testing. A party that did not build the system will run the same cases on ordinary and declarative foundations. If the condition is met, the action must take place. Otherwise the system must prevent it. The result holds only for the cases tested. If the results on the two foundations do not differ, we will withdraw the conjecture about the declarative foundation. Both original conditions will stand (first paper § 7, second §§ 5–6, third § 5.3). \[[1](#ist-1), [2](#ist-2), [3](#ist-3)\]

## References

1. <a id="ist-1"></a>*The Third Entity: A Hypothesis About the Agentic Operating System*. First paper in the series, 3 December 2026. Accessed 12 December 2026. [Publication](https://yakyman.com/agentic-os).
2. <a id="ist-2"></a>*The Third Entity: The Cell Concept and a Plan for Testing It*. Second paper in the series, 4 December 2026, version 2 dated 9 December 2026. Accessed 12 December 2026. [Publication](https://yakyman.com/agentic-os-2).
3. <a id="ist-3"></a>*The Third Entity: A First Build of the Cell and What It Showed*. Third paper in the series, 8 December 2026, version 2 dated 9 December 2026. Accessed 12 December 2026. [Publication](https://yakyman.com/agentic-os-3).
4. <a id="ist-4"></a>*“Configuration as Law”: A Description of a Desired State Does Not Make an Operating System Declarative. The Definition, and a System Built from It*. Seventh paper on declarative systems, 30 November 2026. Accessed 12 December 2026. [Publication](https://yakyman.com/configuration-as-law-v7.pdf).
