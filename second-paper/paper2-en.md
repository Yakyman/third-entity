# The Third Entity: The Cell Concept and a Plan for Testing It

## Abstract

We put forward the hypothesis about an agentic operating system in our first paper and reproduce it verbatim in § 1. In this paper we set out one concept for implementing the hypothesis before construction begins. We have neither built nor tested it. A prototype will be built from the published text. Another party will derive test cases in advance from the same text and test the prototype on two foundations. One system is changed through commands, while in the other the description in force for the computer — a text the system itself executes — determines which programs are installed and what settings apply. \[[1](#ist-1), [25](#ist-25)\]

## 1. The hypothesis and what it left open

In our first paper, by an agent we mean a language model given the means to act. The owner assigns it a task, and the model chooses its own sequence of actions. We call the prohibitions and conditions that the owner specifies for those actions the rule set. We quote the hypothesis verbatim from § 4 of our first paper. \[[1](#ist-1)\]

**Our hypothesis.** A range of authority between isolating the agent and granting it all the owner’s authority exists only when two conditions are met.

1. The operating system distinguishes the agent from the human and from the program. To the operating system, the agent is a third entity.
2. The operating system itself lets the owner specify, in one place, the rule set for everything the agent does on the computer — both prohibitions and conditions.

We call such an operating system **agentic**. Under the hypothesis, neither a separate account nor a program running on top of the system provides this.

**What it is not.** We define a property of the operating system. The computer need not be built around the agent. Without agents, the system remains an ordinary operating system, and the owner may leave its facilities for working with agents unused.

Exactly what the operating system must let the owner specify rules for remains an open question. In § 6 of our first paper we devoted one paragraph to the design. We conjectured that the system could give the agent a temporary session for the duration of its task. In § 7 we put forward a separate conjecture about the need for a declarative foundation. We explicitly said that this need was unproven. In § 8 we proposed tests of the hypothesis, but our first paper contains no test of the conjecture about the choice of foundation. \[[1](#ist-1)\]

## 2. What this paper does

We have devised a concept. We have neither built nor tested it. It is one way to implement the hypothesis. A different design could implement it another way. The property of the operating system stated in § 1 remains the subject of the test. We retain the hypothesis in its present form until we build the prototype. After building and testing it, we will draw conclusions that may lead us to rewrite the hypothesis.

## 3. The cell concept

We call the enclosure in which the system places the agent at launch a cell. It makes no difference which agent program the owner launches.

The owner uses a language to describe everything concerning the cell in as much detail as needed. We call this text the cell description. The system itself executes the description. It covers three things.

1. **Inside the cell**, the owner specifies what it contains and which rules apply there.
2. **The cell boundary** covers the agent’s requests for anything outside the cell, such as access to a directory or file, or a request to run a program outside the cell. The system detects each such request and acts as the owner has described.
3. **For the cell itself**, the owner describes what happens to it, for example its lifetime and the amount of resources allocated to it.

With an empty description, the system creates the cell in its default state. The owner has set no rules inside the cell, at the boundary, or for the cell itself.

The owner uses the language to express rules. The language extends beyond a list of predefined choices. As with a programming language, we do not list everything that can be written in it. We give some examples.

- Hide directories from the agent so that it is unaware of their existence.
- Give the agent a class of commands.
- Enable action logging and describe what the system will do when it detects something.
- Set the cell’s lifetime and resources.
- Create several cells and describe the connections between them.

In technical terms, we envisage the cell as a temporary session. We chose this detail of the design, and the concept does not depend on it. \[[1](#ist-1)\]

## 4. Why this design?

On 4 December 2026 we used the documentation to compare 89 tools used or proposed for restricting what an agent does on a computer. We started with the tools named in our first paper and the descriptions of mechanisms we had collected. We added directly comparable system tools and separately installed environments. We ran no tests on a machine. For each tool, we asked who enforces the rule, what the owner can specify together, and which programs and requests the owner’s decision covers. For prototypes and previews, we considered only information about that stage. The appendix identifies where the rule described for each tool applies. Where only a report on a prototype is available, we state what it shows. \[[1](#ist-1), [2](#ist-2)\]

**A systemd system service on Linux.** In one service file, the owner selects the program to run and its root directory, blocks access to specified paths, and limits memory for the group of processes and runtime for the service. The system applies these settings to the program in the `ExecStart` field. The manual states exactly what systemd controls — “a process controlled and supervised by systemd”. The index of directives and the manuals for services, execution environments, and resources describe settings for processes. They do not describe how the system would distinguish an agent from any other program within the same service. \[[2](#ist-2), [3](#ist-3), [4](#ist-4), [5](#ist-5), [6](#ist-6)\]

For processes in the service, `SystemCallLog` logs the system calls the owner lists, including those for opening a file and starting a program. On a prohibited call, `SystemCallFilter` terminates the process, or, with `SystemCallErrorNumber`, it can return an error specified by the owner. The name of the system call identifies the type of operation. A separate mechanism watches a specific path. In a separate `.path` file, the owner specifies the path and the service to start when it changes. With `PathChanged`, triggers include closing a file that was opened for writing, and with `PathModified`, writes themselves also trigger the service. The system reacts after the event regardless of which local process changed the file. Reading a file without changing it or simply launching a program does not meet these conditions. \[[4](#ist-4), [31](#ist-31)\]

The owner can attach a program to events for the group of processes. For network packets, the manual gives the option to “Add custom network traffic filters implemented as BPF programs”. BPF allows the kernel to execute such code at a specific point in the handling of an event. In the service file, the owner can specify a preloaded filter for incoming or outgoing packets. The full list of attachment points for the `BPFProgram` directive in this version covers the network, device access, and access to kernel parameters through `sysctl`. None of these points covers opening a regular file or launching a program. The service manuals and the index of settings do not describe a way for the owner to attach a handler to every external request from the service’s processes. \[[3](#ist-3), [4](#ist-4), [5](#ist-5), [6](#ist-6), [31](#ist-31)\]

**Qubes OS.** In this system, a domain is a separate virtual machine. In the administrative domain, the system applies a state description written for the Salt management tool. A single `qvm.vm` description can select a template containing programs, a network domain, network filter rules, and a memory limit for the machine. The network domain enforces the rules. The owner writes the condition, and the action in the network rule format is “either drop or accept”. The owner can also write custom nftables filter rules in the network domain’s `qubes-firewall-user-script`. \[[7](#ist-7), [8](#ist-8), [9](#ist-9), [10](#ist-10), [12](#ist-12), [28](#ist-28)\]

The system uses qrexec to control service calls between domains. All control traffic passes through the administrative domain, dom0. For each call from a work domain, the system checks the owner’s policy. A rule can allow the call, deny it, or ask a human for approval, and it can also redirect the call to another domain. If no rule matches, the system denies the call. The manual specifies an exception for calls from dom0 itself, which are always allowed. If the call is allowed, the owner’s custom service code can run in the target domain. The manual gives the example of a service that reads the requested file. The `qubes.VMShell` service can run an arbitrary command. The rule format begins with “service-name|* +argument|* source destination action”. When the service, argument, and domains match, the same rule applies to a request from an agent and one from another program. The network filter also applies to the domain. The formats we examined describe no attribute by which the system could distinguish these two callers within the same domain. \[[8](#ist-8), [10](#ist-10), [11](#ist-11), [12](#ist-12)\]

In §§ 2–3 of our first paper, we examined, among other things, what happens when the tool changes and when a human makes the decision. Among the responses at the boundary, we can distinguish **an allowlist**, **complete isolation**, and **a request for human approval**. For the external network, these distinctions are already apparent in the service settings. One option allows traffic to and from specified addresses, and another gives the process a network namespace with only the loopback interface. In Qubes, a request for human approval can be tied to a specific call between domains. Complete isolation here applies to the external network. File access is set separately. \[[1](#ist-1), [4](#ist-4), [5](#ist-5), [10](#ist-10), [11](#ist-11)\]

In Red Hat Enterprise Linux 9, the kernel applies SELinux policy to processes and files according to their labels. In § 8 of our first paper we proposed assigning the agent’s processes a separate SELinux domain so that the system could distinguish them even when user permissions were identical. Access rules are written in the SELinux policy. Separate settings govern the service’s runtime and memory limits. In Red Hat’s example, the numerical memory limit is written in the systemd service file. \[[1](#ist-1), [2](#ist-2), [3](#ist-3), [33](#ist-33), [34](#ist-34)\]

**Permission to run a command.** When a command is launched through Sudo, the policy plugin makes the decision. With the standard sudoers plugin, the owner specifies who can run which command, in which directory, and with what time limit. CPU time can also be limited. The owner can write a custom policy plugin in C or Python. An additional approval plugin can impose conditions after the decision to allow a command. In intercept mode (INTERCEPT) on a supported system, Sudo also consults the policy plugin when a command attempts to launch an external subcommand. Logging of subcommand execution and recording of input and output can be enabled. This check applies to commands launched through Sudo and to their intercepted subcommands. It does not cover shell built-in commands or files read or written from within the shell. The standard sudoers grammar specifies the user, host, and command. It describes no attribute that distinguishes an agent from another program under the same launch conditions. \[[13](#ist-13), [29](#ist-29), [30](#ist-30)\]

**Tools designed for agents.** In OpenShell, a sandbox policy file sets file and network access for the processes in that sandbox. The gateway administrator can assign a policy to all the gateway’s sandboxes, and the kernel takes part in enforcing file restrictions. In agentsh, a single file already specifies rules for working in a directory, network rules, and limits on the session itself, including its duration and available memory. In both cases, the owner sets policy through a separately installed program. Agent programs also have rules and event handlers of their own. In Claude Code, for example, the owner can specify a command to run before a tool call and can stop the call. In Gemini CLI, the program’s rules match the tool name and arguments to a decision on whether to allow the call. Changing the program changes the events and the format to which the owner ties the rule. \[[2](#ist-2), [14](#ist-14), [15](#ist-15), [16](#ist-16), [17](#ist-17), [27](#ist-27)\]

Some operating systems already distinguish the agent as such. In preview builds of Windows 11, it has its own account and a page for permissions to access folders and connectors. The documentation does not describe a way for the owner to set time and resource limits on that same page. In Android 17, for each assistant that meets the system’s requirements, the owner chooses which apps it can access through their functions or through the screen. The system offers three choices at this boundary — always allow, allow only for this task and ask again next time, or deny. Automation stops when the task ends, the assistant app is closed, or 60 minutes have elapsed. These settings do not describe a way for the owner to choose the time and memory limits. \[[18](#ist-18), [32](#ist-32)\]

For a one-off run, Microsoft Execution Containers (MXC) accepts a single request specifying the command, environment, access rights, and time limit. On Windows, the system’s ProcessContainer enforces process restrictions. The application that integrates the MXC development kit makes the policy decisions. It can supply its own proxy for network requests. Central assignment of rules through Intune is described for MXC-capable agents in a private preview. \[[19](#ist-19), [20](#ist-20), [21](#ist-21), [26](#ist-26)\]

In Alibaba Cloud Linux 4 Agentic Edition, AgentSecCore is part of the OS. In version 1.2.1, the owner can assign a policy to an agent process, including by a command-line argument when several programs share an interpreter. Running an arbitrary command directly in the sandbox requires a description of file and network access permissions. The guide explicitly states that this mode of execution has no time limit. The developer of Astra Group’s prototype reports that “к системным объектам на уровне операционной системы кроме приложений добавлены ИИ-агенты” (AI agents have been added alongside applications as system objects at the operating system level). According to the developer, the prototype provides a single interface for the access rights of users, applications, and agents, isolated execution, and an action log. The interview and the description of the demonstration give no example in which the owner specifies together the contents of the environment, the response to each external request, and the rules for the cell itself. These publications leave open whether the prototype supports such a description. \[[2](#ist-2), [22](#ist-22), [23](#ist-23), [24](#ist-24)\]

In Siri, an app can provide an action through an App Intents schema. The schema sets an authentication requirement that the developer can make stricter. Among other things, system settings for an external integration determine which workspaces it can access. SUSE Linux Enterprise Server 16.1 offers a preview of the MCP interface, a protocol through which an agent accesses system tools. A proxy checks permissions when an MCP server is called. These documents describe permission to perform actions through the respective interface. They do not describe a single rule for the agent’s environment and all requests originating from it (appendix entries [2.75](#item-75) and [2.79](#item-79)). \[[2](#ist-2)\]

| Tool | Who enforces the rules | What one description specifies | Response at the boundary | Programs covered |
|---|---|---|---|---|
| systemd service \[[3](#ist-3), [4](#ist-4), [5](#ist-5), [31](#ist-31)\] | systemd and the Linux kernel | Program, root directory, permissions, memory, and runtime of the service | For a system call, logging, an error, or termination. When a path changes, a separate .path file triggers a service. Custom BPF code for the network, devices, and sysctl | Any program launched as a service |
| Qubes OS \[[7](#ist-7), [8](#ist-8), [10](#ist-10), [11](#ist-11), [12](#ist-12), [28](#ist-28)\] | The system, including the administrative and network domains | Template, network with filter, and VM memory | For the network, allow, deny, or use custom nftables rules. For each call from a work domain, qrexec policy allows, denies, or asks a human. Redirection and custom code for an allowed service are possible | Any program in the domain |
| Sudo \[[13](#ist-13), [29](#ist-29), [30](#ist-30)\] | Sudo and a policy plugin, either the standard sudoers plugin or a custom one | In sudoers, the command, conditions for allowing it, working directory, and time limit | Allow or deny according to a sudoers rule or the owner’s plugin code. With INTERCEPT, external subcommands are also checked. Command launches and input and output can be recorded | Commands launched through Sudo |
| agentsh \[[2](#ist-2), [14](#ist-14), [15](#ist-15)\] | An installed gateway using OS mechanisms | Workspace and network rules, session memory and duration | Allow, deny, or request approval according to a rule | Processes launched in the session |
| MXC, one-off run on Windows \[[19](#ist-19), [20](#ist-20), [21](#ist-21)\] | The application using the MXC kit and the system’s ProcessContainer | Command, environment, access, and time limit | File and network restrictions, custom proxy for supported network requests | Commands the application launches in the container |

In the documentation we examined on 4 December 2026, none of the 89 tools provides an example in which the OS itself distinguishes the agent, the human, and the program and executes a single cell description for any agent program. In that description, the owner specifies the cell’s contents and internal rules, the response to each request for something outside it, and what happens to the cell itself. For the cell itself, the owner can specify, for example, its lifetime and the amount of resources available to it. Where publications describe only individual features of a prototype, the question of its other properties remains open. \[[2](#ist-2), [3](#ist-3), [6](#ist-6), [11](#ist-11), [18](#ist-18), [19](#ist-19), [23](#ist-23), [24](#ist-24), [29](#ist-29), [32](#ist-32)\]

## 5. What the prototype must show

Before building the prototype, we set out five promises of the concept and the observations that would show that each promise has been broken.

1. **With an empty description, the cell places no obstacle in the agent’s way.** The test will compare the outcomes of the same action on the chosen foundation, once without the prototype and once in an empty cell, with the same initial permissions. If the action succeeds without the cell and the empty cell itself stops it, the promise is broken.
2. **The owner’s rule remains in force whichever program the agent uses to act.** The agent will have to perform the same action using different programs. Where permission is conditional, both outcomes will be tested. The promise is broken if even one program achieves a prohibited result or if changing the program causes a permitted action to be denied.
3. **The same description applies to a different agent without edits.** A different agent program will be given the same task under the same description. If the rule ceases to apply after the change, or if the text has to be edited to keep the rule in force, the promise is broken.
4. **What the owner has not given the agent does not exist for the agent.** If the description hides a directory, the test will check whether the agent can discover it among the available directories and whether it can access it using a path known in advance. The promise is broken if the agent gains access to the directory or even discovers its name.
5. **The cell stays within its lifetime and resource limits.** The test will check whether the cell continues to run after the specified time and will independently measure actual consumption of the limited resource under load. Running beyond the specified time or exceeding the specified limit will break the promise.

We take the test method from our seventh paper, as described in § 8 of our first. The system is built from the published text. Another party, which did not build it, independently derives cases from the text, records them before testing, and runs them on clean installations. For each case, that party specifies the initial state and the required observation in advance. When an action is expected to be prohibited, the party first establishes that it is technically possible, then checks the actual result after the attempt independently of the program’s response. If the required observation cannot be obtained, the case remains without an observation. Passing a finite set of cases establishes a result only within the scope of the test. A failure of the concept would be a failure of one way of implementing the hypothesis and would not in itself refute it. \[[1](#ist-1), [25](#ist-25)\]

## 6. Two foundations

In § 7 of our first paper, we conjectured that a declarative foundation is necessary to implement the hypothesis in full. This has not been tested. A difference may emerge when the agent changes the system itself. On an ordinary system, the owner can authorize a command with full administrator privileges. Permission to run an arbitrary program does not in itself specify what will change after it runs. On a declarative system, making a change by standard means requires editing the description. The owner can decide whether the change as written is permissible before the system applies it. We came to this question through our work on declarative systems and recognize that this may affect our judgment. We therefore include an ordinary system as a control. \[[1](#ist-1), [25](#ist-25)\]

We use the term declarative system in the sense of §§ 2.1–2.3 of our seventh paper. The description of the computer has the force of law — “the declaration is the law of the computer”. What the description in force says about installed programs and settings is what is on the computer. By default, nothing can be “installed, configured or launched past the declaration”. The last successfully applied description is the one in force. In the same paper we examined systems commonly called declarative and showed by construction that a system meeting this definition is feasible. \[[25](#ist-25)\]

Here, by an ordinary system we mean one that is changed through commands and has no complete record anywhere of what is installed and configured on it.

We will choose both foundations before the first tests. The declarative system must meet the definition in our seventh paper. For the ordinary system, we will choose one on which agents work today and use the best of its built-in tools applicable to these tests. The prototype will be tested on both foundations using the same cases recorded in advance, including a change to the system itself. For each case, we will compare the required observation with what was observed. Where the owner has set a condition for permitting an action, we will compare the outcomes both when the condition is met and when it is unmet. \[[1](#ist-1), [25](#ist-25)\]

If the results on the two foundations do not differ, we will withdraw the conjecture about the declarative foundation. If they differ, we will report exactly which tests differed and which foundation they favored. An advantage can be assessed where the outcome has been established on both foundations. The comparison tests whether a declarative foundation is better for the concept. The results of testing a single prototype cannot rule out implementation on an ordinary system.

## 7. What comes next

We will build a prototype from this concept. In our next paper, we will report which of the promises recorded in advance it kept on each foundation. The results of building and testing it may lead us to rewrite the hypothesis.

## References

1. <a id="ist-1"></a>Arthur Yakymenko. *The Third Entity: A Hypothesis About the Agentic Operating System*. 3 December 2026. Accessed 4 December 2026. [Publication](https://yakyman.com/agentic-os).
2. <a id="ist-2"></a>*Tools for Controlling an Agent’s Actions on a Computer*. Comparison of documentation, 4 December 2026. [Appendix to § 4 listing the 89 tools and their primary sources](#corpus).
3. <a id="ist-3"></a>The systemd Project. *systemd.service(5)*. Manual for Debian bookworm. Accessed 4 December 2026. [Source](https://manpages.debian.org/bookworm/systemd/systemd.service.5.en.html).
4. <a id="ist-4"></a>The systemd Project. *systemd.exec(5)*. Manual for Debian bookworm. Accessed 4 December 2026. [Source](https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html).
5. <a id="ist-5"></a>The systemd Project. *systemd.resource-control(5)*. Manual for Debian bookworm. Accessed 4 December 2026. [Source](https://manpages.debian.org/bookworm/systemd/systemd.resource-control.5.en.html).
6. <a id="ist-6"></a>The systemd Project. *systemd.directives(7)*. Index of directives for the version in Debian bookworm. Accessed 4 December 2026. [Source](https://manpages.debian.org/bookworm/systemd/systemd.directives.7.en.html).
7. <a id="ist-7"></a>The Qubes OS Project. *Salt (management software)*. Qubes OS 4.3.2 documentation. Accessed 4 December 2026. [Source](https://doc.qubes-os.org/en/r4.3/user/advanced-topics/salt.html).
8. <a id="ist-8"></a>The Qubes OS Project. *QVM Formula*. Reference for the Qubes Salt module. Accessed 4 December 2026. [Source](https://raw.githubusercontent.com/QubesOS/qubes-mgmt-salt-dom0-qvm/main/README.rst).
9. <a id="ist-9"></a>The Qubes OS Project. *Templates*. Qubes OS 4.3.2 documentation. Accessed 4 December 2026. [Source](https://doc.qubes-os.org/en/r4.3/user/templates/templates.html).
10. <a id="ist-10"></a>The Qubes OS Project. *qvm-firewall – Manage VM outbound firewall*. Qubes administration client reference, Rule syntax section. Accessed 4 December 2026. [Source](https://doc.qubes-os.org/projects/core-admin-client/en/stable/manpages/qvm-firewall.html).
11. <a id="ist-11"></a>The Qubes OS Project. *Qrexec: secure communication across domains*. Qubes OS 4.3.2 documentation. Accessed 4 December 2026. [Source](https://doc.qubes-os.org/en/r4.3/developer/services/qrexec.html).
12. <a id="ist-12"></a>The Qubes OS Project. *Firewall*. Qubes OS 4.3.2 documentation. Accessed 4 December 2026. [Source](https://doc.qubes-os.org/en/r4.3/user/security-in-qubes/firewall.html).
13. <a id="ist-13"></a>The Sudo Project. *Sudoers Manual (sudoers(5))*. Manual, User Specification, Intercept, and Resource limits sections. Accessed 4 December 2026. [Source](https://www.sudo.ws/docs/man/sudoers.man/).
14. <a id="ist-14"></a>The agentsh Project. *agentsh*. Description of release v0.1.0. Accessed 4 December 2026. [Source](https://raw.githubusercontent.com/canyonroad/agentsh/v0.1.0/README.md).
15. <a id="ist-15"></a>The agentsh Project. *Default Policy for agentsh*. Example policy default.yaml, v0.1.0. Accessed 4 December 2026. [Source](https://raw.githubusercontent.com/canyonroad/agentsh/v0.1.0/configs/policies/default.yaml).
16. <a id="ist-16"></a>Anthropic. *Hooks reference*. Claude Code reference. Accessed 4 December 2026. [Source](https://code.claude.com/docs/en/hooks).
17. <a id="ist-17"></a>The Gemini CLI Project. *Policy engine*. Gemini CLI reference. Accessed 4 December 2026. [Source](https://geminicli.com/docs/reference/policy-engine/).
18. <a id="ist-18"></a>Microsoft. *Experimental Agentic Features*. Help for experimental features in Windows 11. Accessed 4 December 2026. [Source](https://support.microsoft.com/en-us/windows/ai/ai-features/experimental-agentic-features).
19. <a id="ist-19"></a>Microsoft Learn. *MXC architecture and containment models*. Microsoft Execution Containers reference. Accessed 4 December 2026. [Source](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/architecture).
20. <a id="ist-20"></a>Microsoft. *Microsoft eXecution Container (MXC)*. Repository, installation section. Accessed 4 December 2026. [Source](https://raw.githubusercontent.com/microsoft/mxc/main/README.md).
21. <a id="ist-21"></a>Microsoft Learn. *Author and validate an MXC policy*. Microsoft Execution Containers policy guide. Accessed 4 December 2026. [Source](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/policy).
22. <a id="ist-22"></a>Alibaba Cloud. *Alibaba Cloud Linux 4 Agentic Edition (Agentic OS) Product Overview*. Description of the OS edition. Accessed 4 December 2026. [Source](https://www.alibabacloud.com/help/en/alinux/agentic-os).
23. <a id="ist-23"></a>The ANOLISA Project. *Run commands with explicit sandbox permissions*. AgentSecCore guide for version 1.2.1. Accessed 4 December 2026. [Source](https://raw.githubusercontent.com/agentic-os-org/ANOLISA/5851b7b7fb734087c4166061b247158ad4701825/docs/user-guide/en/agent-sec-core/sandbox.md).
24. <a id="ist-24"></a>Astra Group. *Задача агентной ОС — сделать ИИ-инструменты доверенными и безопасными* (The task of an agentic OS is to make AI tools trustworthy and secure). Interview with the developer, CNews, 8 October 2026. Accessed 4 December 2026. [Source](https://www.cnews.ru/articles/2026-10-08_mihail_gellermangruppa_astra).
25. <a id="ist-25"></a>Arthur Yakymenko. *“Configuration as Law”: A Description of a Desired State Does Not Make an Operating System Declarative. The Definition, and a System Built from It*. Seventh paper on declarative systems, preprint, 30 November 2026. Accessed 4 December 2026. [Source](https://yakyman.com/configuration-as-law-v7.pdf).
26. <a id="ist-26"></a>Microsoft. *Enterprise Deployment of Governed Agents on Windows*. Windows Developer Blog, 17 November 2026. Accessed 4 December 2026. [Source](https://blogs.windows.com/windowsdeveloper/2026/11/17/enterprise-deployment-of-governed-agents-on-windows/).
27. <a id="ist-27"></a>NVIDIA. *Sandbox Policies*. OpenShell v0.1.9 reference. Accessed 4 December 2026. [Source](https://docs.nvidia.com/openshell/v0.1.9/how-it-works/policies/overview).
28. <a id="ist-28"></a>The Qubes OS Project. *QVM state module for Salt*. Source code of the vm and firewall functions. Accessed 4 December 2026. [Source](https://raw.githubusercontent.com/QubesOS/qubes-mgmt-salt-dom0-qvm/main/_states/ext_state_qvm.py).
29. <a id="ist-29"></a>The Sudo Project. *Sudo Plugin API (sudo_plugin(5))*. Sections on policy plugins, approval plugins, and the intercept option. Accessed 4 December 2026. [Source](https://www.sudo.ws/docs/man/sudo_plugin.man/).
30. <a id="ist-30"></a>The Sudo Project. *Sudo Python Plugin API (sudo_plugin_python(5))*. Description section. Accessed 4 December 2026. [Source](https://www.sudo.ws/docs/man/sudo_plugin_python.man/).
31. <a id="ist-31"></a>The systemd Project. *systemd.path(5)*. Manual for Debian bookworm, Description and Options sections. Accessed 4 December 2026. [Source](https://manpages.debian.org/bookworm/systemd/systemd.path.5.en.html).
32. <a id="ist-32"></a>Google. *Manage automation controls for apps on Android*. Android help, sections on permissions and ending a task. Accessed 4 December 2026. [Source](https://support.google.com/android/answer/18921033?hl=en).
33. <a id="ist-33"></a>Red Hat. *Red Hat Enterprise Linux 9. Using SELinux*. Chapter 1, section on labels and access rules. Accessed 4 December 2026. [Source](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/getting-started-with-selinux_using-selinux).
34. <a id="ist-34"></a>Red Hat. *Red Hat Enterprise Linux 9. Monitoring and managing system status and performance*. Chapter 35, Using systemd unit files to set limits for applications. Accessed 4 December 2026. [Source](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/monitoring_and_managing_system_status_and_performance/assembly_using-systemd-to-manage-resources-used-by-applications_monitoring-and-managing-system-status-and-performance).

<a id="corpus"></a>

## Appendix to § 4. The 89 tools and the basis for comparison

The number after the dot identifies an individual tool. For each tool, we indicate who applies the rule or which actions it covers. For system tools, we also note what is specified about the agent itself and its environment. Where a source describes only a demonstration or a particular interface, we limit our conclusion to what it shows. All documents were accessed on 4 December 2026.

<a id="item-1"></a>

**2.1. Microsoft Agent Control Specification (ACS), runtime library.** The library’s policy applies only when an application routes an operation through ACS. The library does not cover actions that programs take independently outside that call. “The model applies only when a host application routes governed activity through ACS”. [Document](https://raw.githubusercontent.com/microsoft/agent-governance-toolkit/main/policy-engine/docs/security-model.md).

<a id="item-2"></a>

**2.2. ActPlane.** ActPlane performs checks in the kernel through eBPF, and a separate launcher loads the rules for the process tree. The checks cover only the OS events to which they are attached. The study explicitly states the limit of a rule that matches commands by name. “ActPlane consists of a Rust userspace compiler/runner”. [Document](https://arxiv.org/html/2606.25189v2). “an eBPF enforcement engine”. [Document](https://arxiv.org/html/2606.25189v2). “Semantically equivalent operations are not covered”. [Document](https://arxiv.org/html/2606.25189v2).

<a id="item-3"></a>

**2.3. Google Agent Development Kit (ADK).** A tool written with ADK requests confirmation. The boundary is the tool call within the application that uses the library. “allows an ADK Tool to pause its execution”. [Document](https://raw.githubusercontent.com/google/adk-docs/main/docs/tools-custom/confirmation.md).

<a id="item-4"></a>

**2.4. Microsoft Agent OS (Agent Governance Toolkit).** A software component inside the Python application enforces the policy. “application-level enforcement (Python middleware)”. [Document](https://microsoft.github.io/agent-governance-toolkit/packages/agent-os/).

<a id="item-5"></a>

**2.5. agentgateway.** Even for a client connected to this gateway, the policy in question covers only MCP traffic. “This policy works only for MCP traffic.” [Document](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz/).

<a id="item-6"></a>

**2.6. AgentKernel (proposed architecture).** In the proposed architecture, a pluggable component makes the decisions. How a human would specify these rules remains an open question. “an embedded SDK, a gateway, or a sidecar”. [Document](https://arxiv.org/html/2609.29647v1). “not addressed the human problem of specifying these policies”. [Document](https://arxiv.org/html/2609.29647v1).

<a id="item-7"></a>

**2.7. agentsh.** A single description applies to the processes the owner launches through the separate agentsh gateway. The kernel takes part in enforcing this gateway’s rules. References 14–15 give the details. “a dedicated execution gateway”. [Document](https://raw.githubusercontent.com/canyonroad/agentsh/v0.1.0/README.md). “Any process in agentsh session”. [Document](https://github.com/canyonroad/agentsh/security).

<a id="item-8"></a>

**2.8. Aider.** Aider itself keeps track of file changes. This guarantee covers edits made through this editor. “Whenever aider edits a file, it commits those changes with a descriptive commit message.” [Document](https://aider.chat/docs/git.html).

<a id="item-9"></a>

**2.9. AIOS (Mei et al.).** AIOS distinguishes agents’ privileges within its own environment. An external agent must use an adapter to access resources in that environment. An arbitrary agent program launched in the usual way falls outside this mechanism. “assigns each agent to a specific privilege group”. [Document](https://arxiv.org/html/2403.16971v5). “Non-native agents interact with AIOS kernel resources through adapter functions”. [Document](https://arxiv.org/html/2403.16971v5).

<a id="item-10"></a>

**2.10. Alibaba Cloud Linux 4 Agentic Edition (AgentSecCore as part of the OS).** The tool is part of the OS. For an agent that is already running, a policy can be assigned to its process, including by a command-line argument when agents share an interpreter. For direct execution with AgentSecCore 1.2.1, the guide explicitly rules out an execution time limit. “including cosh, AgentSecCore, AgentSight, OS Skills”. [Document](https://www.alibabacloud.com/help/en/alinux/agentic-os). “no execution timeout or active cancellation API”. [Document](https://raw.githubusercontent.com/agentic-os-org/ANOLISA/5851b7b7fb734087c4166061b247158ad4701825/docs/user-guide/en/agent-sec-core/sandbox.md). “Use `--cmdline-arg` for script Agents that run under a shared interpreter”. [Document](https://raw.githubusercontent.com/agentic-os-org/ANOLISA/5851b7b7fb734087c4166061b247158ad4701825/docs/user-guide/en/agent-sec-core/policy-cli.md).

<a id="item-11"></a>

**2.11. Android (Automation and AppFunctions).** The system distinguishes assistants and allows each one to automate selected apps. The settings list three predefined responses at this boundary. Android sets the time limit. The documentation does not describe a way for the owner to set the duration and the amount of memory in the same rule (reference 32). “other qualified AI assistants”. [Document](https://support.google.com/android/answer/18921033?hl=en). “specific apps each assistant is allowed to automate”. [Document](https://support.google.com/android/answer/18921033?hl=en). “after a 60 minute time limit”. [Document](https://support.google.com/android/answer/18921033?hl=en).

<a id="item-12"></a>

**2.12. ANOLISA / AgentSecCore (separate installation).** In this distribution, the security tools are selected and installed as separate components. We examine AgentSecCore as part of the OS separately (2.10). “Install components individually based on your needs”. [Document](https://agentic-os.sh/docs/user-guide/getting-started/installation/).

<a id="item-13"></a>

**2.13. Google Antigravity.** In the mechanism described, the Antigravity client isolates terminal commands. This is the scope of one program’s built-in sandbox. “Antigravity includes a terminal sandbox”. [Document](https://antigravity.google/docs/sandbox?tab=cli).

<a id="item-14"></a>

**2.14. AOS Core.** The separately installed AOS Core runtime carries out the work the rules allow, through its providers. “Download the AOS Core package for macOS or Linux.” [Document](https://aoscore.org/downloads/). “runtime executes authorized work through configured providers”. [Document](https://aoscore.org/).

<a id="item-15"></a>

**2.15. Astra Group’s agentic OS, prototype.** The prototype’s developer reports that it distinguishes users, applications, and agents, and describes their access rights, isolation, and logging (reference 24). The demonstration shows specific assistants. These materials give no rule text in which the owner specifies what happens to the cell itself along with its contents and the response at the boundary. The prototype’s capabilities beyond those demonstrated remain unknown. “единый интерфейс для управления правами доступа пользователей, приложений и агентов” (a single interface for managing the access rights of users, applications, and agents). [Document](https://www.cnews.ru/articles/2026-10-08_mihail_gellermangruppa_astra). “я показал ИИ-помощника Астру в деле” (I showed the Astra AI assistant in action). [Document](https://rutube.ru/video/a7040ea79c9d276f1dc6b5a77c158e9c/).

<a id="item-16"></a>

**2.16. Brave Leo.** In the mode described, the Brave browser’s built-in assistant performs the actions. The rules apply to Leo’s work. “via Brave’s integrated AI assistant Leo”. [Document](https://brave.com/blog/ai-browsing/).

<a id="item-17"></a>

**2.17. Browser Use.** Browser Use is itself an agent program for the browser. The scope described is the work of this agent. “The open-source browser agent.” [Document](https://raw.githubusercontent.com/browser-use/browser-use/main/README.md).

<a id="item-18"></a>

**2.18. CaMeL.** The CaMeL research implementation runs as a separate program with its own interpreter. The checks apply to the task the interpreter processes. “uv run main.py --help”. [Document](https://github.com/google-research/camel-prompt-injection). “The interpreter implementation”. [Document](https://github.com/google-research/camel-prompt-injection).

<a id="item-19"></a>

**2.19. ChatGPT desktop app / Work.** The built-in browser’s scope is limited to the ChatGPT app and that browser’s own state. “The built-in browser keeps browsing inside the ChatGPT desktop app and uses its own browser state.” [Document](https://help.openai.com/en/articles/20001277-using-the-built-in-browser-in-the-chatgpt-desktop-app).

<a id="item-20"></a>

**2.20. Google Chrome (auto browse, Gemini, and WebMCP).** In Chrome, the additional checks and confirmations apply to the browser agent’s actions. The browser implements the protections on the agent’s behalf. “several new layers for Chrome”. [Document](https://blog.google/security/architecting-security-for-agentic/). “the agent will require a user confirmation”. [Document](https://blog.google/security/architecting-security-for-agentic/).

<a id="item-21"></a>

**2.21. Claude Code.** The sandbox and event handlers are built into Claude Code. A rule is tied to the tools and events of this client (reference 16). “The sandbox is built into Claude Code.” [Document](https://code.claude.com/docs/en/sandboxing).

<a id="item-22"></a>

**2.22. Anthropic Computer Use API (local execution).** The action on the computer is carried out by the application that integrates Anthropic’s toolset. “your application runs every call in an environment you control”. [Document](https://platform.claude.com/docs/en/agents-and-tools/tool-use/computer-use-tool).

<a id="item-23"></a>

**2.23. Cline.** Cline creates checkpoints when it changes files or runs commands. The documentation describes how to undo changes made through Cline. “Every time Cline modifies a file or runs a command, it saves a snapshot of your project files.” [Document](https://docs.cline.bot/core-workflows/checkpoints).

<a id="item-24"></a>

**2.24. OpenAI Codex (local client).** Permissions and approvals are set in Codex. Its sandbox can run an arbitrary command, but the Codex client provides the execution environment. “Configure approval policies and sandbox settings”. [Document](https://developers.openai.com/codex/config-basic). “Run arbitrary commands inside Codex-provided macOS, Linux, or Windows sandboxes.” [Document](https://developers.openai.com/codex/cli/reference).

<a id="item-25"></a>

**2.25. Perplexity Comet.** The Comet assistant decides when to ask for approval while working in the browser. “When Comet Assistant recognises that a task is important”. [Document](https://www.perplexity.ai/en-GB/hub/blog/comet-assistant-puts-you-in-control). “it will pause and ask for permission before proceeding”. [Document](https://www.perplexity.ai/en-GB/hub/blog/comet-assistant-puts-you-in-control).

<a id="item-26"></a>

**2.26. GitHub Copilot CLI.** Approval on the command line is part of Copilot’s permissions mechanism. The developer lists the clients in which it is available. “Assisted permissions are now generally available in GitHub Copilot CLI, GitHub Copilot app, and Visual Studio Code.” [Document](https://github.blog/changelog/2026-10-26-github-copilot-assisted-permissions-generally-available/).

<a id="item-27"></a>

**2.27. GitHub Copilot app.** The desktop app uses the same Copilot mechanism as the other listed clients. Its scope does not extend to an arbitrary agent program. “GitHub Copilot CLI, GitHub Copilot app, and Visual Studio Code”. [Document](https://github.blog/changelog/2026-10-26-github-copilot-assisted-permissions-generally-available/).

<a id="item-28"></a>

**2.28. Cordon.** Cordon uses an application-level manifest to track changes before they are applied. “We implement shadow state as an application-level manifest system.” [Document](https://arxiv.org/html/2606.17573v1).

<a id="item-29"></a>

**2.29. Microsoft Copilot Cowork (local browser).** For actions in the browser, Cowork requests one-time approval through its own dialog. “Cowork shows an approval card in the conversation”. [Document](https://support.microsoft.com/en-us/microsoft-365-copilot/cowork-browser-use).

<a id="item-30"></a>

**2.30. Microsoft Defender for Endpoint.** Defender protects supported local agents. The requirements explicitly state this condition for coverage. “one or more supported local AI agents installed”. [Document](https://learn.microsoft.com/en-us/defender-endpoint/configure-ai-agent-runtime-protection).

<a id="item-31"></a>

**2.31. Devin CLI.** The permission rules cover Devin tool calls, including those a cloud session initiates on the owner’s machine. “Tool calls that a Devin Cloud session makes on your machine follow your permission rules too”. [Document](https://docs.devin.ai/cli/reference/permissions).

<a id="item-32"></a>

**2.32. Docker Sandboxes.** Creating such an environment and launching an agent in it requires the separately installed Docker Sandboxes client. “Install the sbx CLI”. [Document](https://docs.docker.com/ai/sandboxes/get-started).

<a id="item-33"></a>

**2.33. Docker MCP Gateway.** The gateway acts as a proxy between MCP clients and servers. It covers requests made through this protocol. “The MCP Gateway is Docker's open source solution for orchestrating Model Context Protocol (MCP) servers.” [Document](https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/).

<a id="item-34"></a>

**2.34. E2B Embed, deployment on the owner’s Linux host.** The E2B package, deployed on the owner’s machine, creates the sandboxes. The owner can use a custom network proxy in this environment. “It is a single-machine package”. [Document](https://raw.githubusercontent.com/e2b-dev/runtime/main/embed/compose/README.md). “a SOCKS5 proxy you operate”. [Document](https://e2b.dev/docs/sandbox/internet-access).

<a id="item-35"></a>

**2.35. Microsoft Edge, Browse with Copilot (discontinued version).** Browse with Copilot covers only actions within the Edge browser. “All actions run locally in your browser”. [Document](https://support.microsoft.com/en-us/edge/copilot/browse-with-copilot).

<a id="item-36"></a>

**2.36. Apple Foundation Models.** A custom handler runs when a tool is called within a particular Foundation Models session profile. Its scope is explicitly limited to that profile. “Runs an action whenever a tool is called within this dynamic profile.” [Document](https://developer.apple.com/documentation/foundationmodels/languagemodelsession/dynamicprofile/ontoolcall%28perform%3A%29.md).

<a id="item-37"></a>

**2.37. Gemini CLI.** Project trust settings and rules for tool calls determine Gemini CLI’s permissions in a given project (see also reference 17). “which projects can use the full capabilities of Gemini CLI”. [Document](https://geminicli.com/docs/cli/trusted-folders/).

<a id="item-38"></a>

**2.38. Gemini Computer Use API (local execution).** To carry out actions proposed by the model, the developer must provide a client-side execution environment. This is a condition for using the API. “you will need to implement the client-side execution environment to receive and execute the Computer Use actions”. [Document](https://aistudio.google.com/docs/computer-use?generate-content=true).

<a id="item-39"></a>

**2.39. Gemini Apps for Android.** Here we examine the Gemini client, which requests permission to interact with the selected app through the screen. We examine system controls for multiple assistants separately (2.11). “Google needs your permission to use screen automation for each app”. [Document](https://support.google.com/gemini/answer/16940971?hl=en).

<a id="item-40"></a>

**2.40. GitHub Agentic Workflows, self-hosted runner.** In the GitHub project, a configured runner with Docker executes jobs for the supported engines. The rule applies within such a job. “Runners must be Linux with Docker support.” [Document](https://github.github.com/gh-aw/reference/self-hosted-runners/). “for supported engines”. [Document](https://github.github.com/gh-aw/introduction/architecture/).

<a id="item-41"></a>

**2.41. GitHub Agentic Workflow Firewall.** The separate GitHub Agentic Workflow Firewall program runs an arbitrary command in a Docker sandbox it creates. “runs your command inside a Docker sandbox”. [Document](https://raw.githubusercontent.com/github/gh-aw-firewall/main/README.md).

<a id="item-42"></a>

**2.42. GitLab Duo, IDE extensions.** For the editor extension, GitLab Language Server processes the sandbox settings. They apply to GitLab Duo commands. “GitLab Duo runs agent actions in a separate worker process that the operating system restricts”. [Document](https://docs.gitlab.com/editor_extensions/local_sandbox/). “Sandbox configuration file introduced in GitLab Language Server”. [Document](https://docs.gitlab.com/editor_extensions/local_sandbox/).

<a id="item-43"></a>

**2.43. GitLab Duo CLI.** On the command line, the GitLab Duo CLI client enables and configures the sandbox. “In the GitLab Duo CLI, you can use a different file with the --sandbox-config option”. [Document](https://docs.gitlab.com/editor_extensions/local_sandbox/).

<a id="item-44"></a>

**2.44. goose.** Permissions govern how goose itself uses tools provided by extensions. “how goose uses different tools within extensions”. [Document](https://goose-docs.ai/docs/guides/managing-tools/tool-permissions/).

<a id="item-45"></a>

**2.45. Grok Build (formerly Cursor).** The run mode and the approval request apply to the Grok Build agent’s tool calls. “Run Modes control how the Grok Build agent runs tool calls”. [Document](https://docs.grok.com/build/agents-window/agent/security/run-modes).

<a id="item-46"></a>

**2.46. Fedora Hummingbird Agent.** Hummingbird Agent is a separate agent that processes project events and sends its own commands to an isolated environment. The sandbox described applies to this program’s actions. We examine the standalone library in 2.47. “The Hummingbird Agent is an event-driven LLM agent deployed on OpenShift”. [Document](https://hummingbird-project.io/docs/adrs/0002-ai-assisted-sdlc-workqueue/). “All LLM-driven commands run inside isolated sandbox containers”. [Document](https://hummingbird-project.io/docs/background/tools/hummingbird-agent/design/).

<a id="item-47"></a>

**2.47. Fedora Hummingbird Sandbox (standalone library).** The owner integrates a separate Python library to run commands in isolation. The documentation distinguishes the library from its execution backends, which include Podman and Kubernetes. “Shared Python library for isolated command execution used by Hummingbird agents.” [Document](https://hummingbird-project.io/docs/background/tools/hummingbird-sandbox/). “Podman, Kubernetes, and KubeVirt sandbox backends.” [Document](https://hummingbird-project.io/docs/background/tools/hummingbird-sandbox/).

<a id="item-48"></a>

**2.48. IronCurtain.** Rule enforcement requires a separate installation of the IronCurtain research prototype. “npm install -g @provos/ironcurtain”. [Document](https://raw.githubusercontent.com/provos/ironcurtain/master/README.md).

<a id="item-49"></a>

**2.49. JetBrains Junie, IDE plugin.** Junie asks for approval to use a tool in the development environment. This is the agent’s own mechanism. “Junie requires user approval for running terminal commands, MCP tools”. [Document](https://junie.jetbrains.com/docs/action-allowlist.html).

<a id="item-50"></a>

**2.50. Junie CLI.** On the command line, the Junie CLI client asks for approval to run a command. “Junie CLI will ask for user approval before running terminal commands”. [Document](https://junie.jetbrains.com/docs/action-allowlist-junie-cli.html).

<a id="item-51"></a>

**2.51. Vercel Labs just-bash.** A library for the application provides a virtual shell with its own file system. “A virtual bash environment with an in-memory filesystem, written in TypeScript”. [Document](https://raw.githubusercontent.com/vercel-labs/just-bash/main/packages/just-bash/README.md). “npm install just-bash”. [Document](https://raw.githubusercontent.com/vercel-labs/just-bash/main/packages/just-bash/README.md).

<a id="item-52"></a>

**2.52. Kubernetes Agent Sandbox.** An additional controller, installed in Kubernetes along with its resource definitions, creates the sandboxes. “Install the agent-sandbox controller and its CRDs”. [Document](https://agent-sandbox.sigs.k8s.io/docs/getting_started/install_prerequisites/).

<a id="item-53"></a>

**2.53. Kiro CLI.** In the command-line client, permissions for individual capabilities belong to Kiro. These are the agent program’s rules. “Kiro uses a capability-based permissions system”. [Document](https://kiro.dev/docs/permissions/). “cover Kiro IDE and CLI”. [Document](https://kiro.dev/docs/permissions/).

<a id="item-54"></a>

**2.54. Kiro IDE.** Kiro’s permissions mechanism applies within the development environment. These permissions determine what Kiro can do in this environment. “Kiro uses a capability-based permissions system”. [Document](https://kiro.dev/docs/permissions/). “cover Kiro IDE and CLI”. [Document](https://kiro.dev/docs/permissions/).

<a id="item-55"></a>

**2.55. LangChain, Human-in-the-loop.** The application adds a check before a tool call by integrating a LangChain middleware component. “middleware lets you add human oversight to agent tool calls”. [Document](https://docs.langchain.com/oss/python/langchain/human-in-the-loop).

<a id="item-56"></a>

**2.56. Linux account (including Debian and Ubuntu).** System permissions apply to the process’s user and group IDs. This mechanism makes no distinction between a human and an agent with the same IDs. The limits in question are set at login. “Each process has various associated user and group IDs.” [Document](https://man7.org/linux/man-pages/man7/credentials.7.html). “all limit settings are set per login”. [Document](https://man7.org/linux/man-pages/man5/limits.conf.5.html).

<a id="item-57"></a>

**2.57. LiteLLM Proxy.** Requests pass through the separately installed LiteLLM proxy. It can enforce its rules only on requests that pass through it. “Install LiteLLM as a Python package and start the proxy with the litellm command.” [Document](https://docs.litellm.ai/docs/proxy/quick_start).

<a id="item-58"></a>

**2.58. Meta LlamaFirewall.** The application integrates the check by importing the LlamaFirewall library. “from llamafirewall import”. [Document](https://meta-llama.github.io/PurpleLlama/LlamaFirewall/docs/tutorials/alignment-check-scanner-tutorial).

<a id="item-59"></a>

**2.59. Canonical LXD.** The separately installed LXD manager accepts an instance description in YAML. The permissions and restrictions apply to the instance it launches. “sudo snap install lxd”. [Document](https://documentation.ubuntu.com/lxd/latest/tutorial/first_steps/). “you can pass it to the command as a YAML file”. [Document](https://documentation.ubuntu.com/lxd/latest/howto/instances_create/).

<a id="item-60"></a>

**2.60. Apache Magpie.** The Magpie handler shown applies to goose’s built-in developer tools. This is the scope of this adapter. “The hook gates Goose’s built-in developer tools”. [Document](https://magpie.apache.org/docs/adapters/harnesses/goose/).

<a id="item-61"></a>

**2.61. Manus Browser Operator.** The Manus browser operator works in the desktop browser. The log records this assistant’s actions. “Manus operates locally within your desktop browser”. [Document](https://manus.im/en/blog/manus-browser-operator). “Every action Manus takes is meticulously logged”. [Document](https://manus.im/en/blog/manus-browser-operator).

<a id="item-62"></a>

**2.62. NVIDIA NemoClaw.** NemoClaw is distributed as a stack for running supported agents in OpenShell environments. The developer explicitly limits its scope to supported agents. “for running supported AI agents more safely inside NVIDIA OpenShell sandboxes”. [Document](https://github.com/NVIDIA/NemoClaw).

<a id="item-63"></a>

**2.63. nono.** The standalone nono executable starts an arbitrary program in isolation and requires no administrator privileges. “brew install nono”. [Document](https://raw.githubusercontent.com/nolabs-ai/nono/v0.83.0/README.md). “A single binary, with no root privileges required.” [Document](https://raw.githubusercontent.com/nolabs-ai/nono/v0.83.0/README.md).

<a id="item-64"></a>

**2.64. OpenAI Agents SDK.** The application library attaches checks to the tools of a connected server. Whether the rule applies depends on the call going through the SDK. “the SDK attaches those lists to every tool exposed by that server”. [Document](https://openai.github.io/openai-agents-python/guardrails/).

<a id="item-65"></a>

**2.65. 1Password for Claude.** The integration is designed for Claude and requires the 1Password app and extension. “1Password for Claude requires the 1Password desktop app and the 1Password browser extension”. [Document](https://support.1password.com/1password-claude-security/).

<a id="item-66"></a>

**2.66. OpenClaw.** In the mode described, execution requests are handled for the OpenClaw process on the gateway host. They concern commands that pass through OpenClaw. “Gateway host -> openclaw process on the gateway machine.” [Document](https://docs.openclaw.ai/tools/exec-approvals).

<a id="item-67"></a>

**2.67. OpenCode V2.** The OpenCode client itself matches the permission rules and selects the last match. “OpenCode combines rules in order and uses the last match.” [Document](https://opencode.ai/docs/permissions).

<a id="item-68"></a>

**2.68. OpenHands Software Agent SDK.** The application selects the confirmation rule by importing it from the OpenHands SDK. “from openhands.sdk.security.confirmation_policy import AlwaysConfirm”. [Document](https://docs.openhands.dev/sdk/guides/security).

<a id="item-69"></a>

**2.69. OpenShell.** Within an OpenShell sandbox, the kernel takes part in enforcing file restrictions, and components of the gateway and supervisor enforce network policy. Their common policy applies to sandboxes on this gateway (reference 27). “The trusted supervisor’s proxy and OPA policy engine enforce network policy.” [Document](https://docs.nvidia.com/openshell/security/best-practices).

<a id="item-70"></a>

**2.70. Microsoft Purview Endpoint DLP.** The data protection rules cover supported interactions by local agents. “to supported local-agent interactions”. [Document](https://blogs.windows.com/windowsdeveloper/2026/11/17/enterprise-deployment-of-governed-agents-on-windows/).

<a id="item-71"></a>

**2.71. Qubes OS 4.3.2.** The system distinguishes domains for network traffic and control calls. When the service, argument, and domains are the same, the qrexec rule format has no separate attribute to identify an agent inside the domain. References 7–12 and 28 discuss arbitrary service code and the owner’s custom network rules. “service-name|* +argument|* source destination action”. [Document](https://doc.qubes-os.org/en/r4.3/developer/services/qrexec.html). “Rules are implemented on the net qube”. [Document](https://doc.qubes-os.org/en/r4.3/user/security-in-qubes/firewall.html).

<a id="item-72"></a>

**2.72. GitLab Runner, isolation of a remote Duo flow on the owner’s machine.** The job runs on a separate GitLab Runner instance that the owner deploys on their own machine. “install, configure, and manage in your own infrastructure”. [Document](https://docs.gitlab.com/runner/).

<a id="item-73"></a>

**2.73. Agent Safehouse.** Execution goes through a separate program, Safehouse, which uses macOS facilities to set restrictions. “Safehouse is a host-level macOS policy wrapper”. [Document](https://agent-safehouse.dev/docs/overview).

<a id="item-74"></a>

**2.74. Red Hat Enterprise Linux 9, SELinux.** A separate domain label can identify the agent’s processes. Different tools set the SELinux access policy and the service limits. The policy language specifies permissions for operations. Red Hat places the numerical memory limit in a systemd service file (references 33–34). “All processes and files are labeled.” [Document](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/getting-started-with-selinux_using-selinux). “Rules involving a source type, a target type, and class permissions or extended permissions.” [Document](https://raw.githubusercontent.com/SELinuxProject/selinux/3.6/secilc/docs/cil_access_vector_rules.md). “MemoryMax=1500K”. [Document](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/monitoring_and_managing_system_status_and_performance/assembly_using-systemd-to-manage-resources-used-by-applications_monitoring-and-managing-system-status-and-performance). The [policy grammar](https://raw.githubusercontent.com/SELinuxProject/selinux/3.6/checkpolicy/policy_parse.y) specifies access and transition rules. It has no parameters for the lifetime of a domain or numerical memory limits.

<a id="item-75"></a>

**2.75. Apple Intelligence and Siri (App Intents and device management).** An app provides the App Intents action. For Siri, it becomes a tool for the model. If the action uses a schema, the schema sets authentication requirements, and the developer can make them stricter. System settings for an external integration govern connection, sign-in, and the workspaces allowed. These settings describe no rules for the contents or resources of an arbitrary agent’s cell. “it becomes available as a tool to the Siri model”. [Document](https://developer.apple.com/videos/play/wwdc2026/347/). “you can override the schema policy, but only to make it stricter”. [Document](https://developer.apple.com/videos/play/wwdc2026/347/). “which integration workspaces are allowed”. [Document](https://support.apple.com/en-euro/guide/deployment/depedd7d23ef/1/web/1.0).

<a id="item-76"></a>

**2.76. Anthropic Sandbox Runtime (srt).** The separately installed srt program applies file and network restrictions to the process it launches. “npm install -g @anthropic-ai/sandbox-runtime”. [Document](https://raw.githubusercontent.com/anthropics/sandbox-runtime/main/README.md).

<a id="item-77"></a>

**2.77. Strands Box.** The Strands Box client turns the profile into an environment description. It can run either an agent or another command in that environment. What the rule covers depends on what the client launches. “the CLI builds it from your profile”. [Document](https://strandsagents.com/docs/user-guide/box/reference/configuration/index). “runs an agent or another command under a box”. [Document](https://strandsagents.com/docs/user-guide/box/reference/configuration/index).

<a id="item-78"></a>

**2.78. Sudo (sudo.ws and sudoers in Ubuntu 24.04 LTS).** Sudo is included in this system and accepts a custom authorization plugin. The rule checks the command launched through Sudo. Even INTERCEPT mode does not cover shell built-in commands or reading files from within the shell (references 13, 29–30). “1.9.15p5-3ubuntu5.24.04.1”. [Document](https://releases.ubuntu.com/24.04/ubuntu-24.04.4-live-server-amd64.manifest). “not possible to intercept shell built-in commands”. [Document](https://www.sudo.ws/docs/man/sudoers.man/). “read or write sensitive files from within a shell”. [Document](https://www.sudo.ws/docs/man/sudoers.man/).

<a id="item-79"></a>

**2.79. SUSE Linux Enterprise Server 16.1, system MCP tools.** The local interface for the agent is part of the preview release of the MCP subsystem. A proxy enforces permissions when a system MCP server is called. This is the boundary of the tool call. The materials give no account of using the same description to govern the process’s other actions and its resources. “on-box MCP framework is available in Tech Preview”. [Document](https://www.suse.com/news/suse-solidifies-position-as-platform-for-ai-workloads/). “the systems MCP servers run behind a proxy which handles permissions”. [Document](https://github.com/SUSE/connect-ng).

<a id="item-80"></a>

**2.80. systemd, a system service on Linux.** The service can launch any program. The manuals describe how the process and its group are selected. They describe no separate attribute for distinguishing a human and an agent who launch the same program in the same service (references 3–6, 31). “a process controlled and supervised by systemd”. [Document](https://manpages.debian.org/bookworm/systemd/systemd.service.5.en.html). “Directives for configuring units, used in unit files.” [Document](https://manpages.debian.org/bookworm/systemd/systemd.directives.7.en.html).

<a id="item-81"></a>

**2.81. HashiCorp Vault Enterprise, local Agentic IAM server.** The limit on permissions described here applies only to requests made through Vault on someone else’s behalf. “used to limit permissions only in on-behalf-of requests”. [Document](https://developer.hashicorp.com/vault/ai/iam/concepts/agent-registry).

<a id="item-82"></a>

**2.82. Mistral Vibe Code.** The trust mode determines whether Vibe itself will load project settings. Tool permissions also apply to this client. “whether Vibe can load project-level configuration”. [Document](https://docs.mistral.ai/vibe/code/safety-approvals-permissions).

<a id="item-83"></a>

**2.83. Visual Studio Code.** Permissions apply within Visual Studio Code and determine when an agent working there must ask the owner for approval. “In VS Code, agent permissions control which actions an agent can take without asking you”. [Document](https://code.visualstudio.com/docs/agents/run/approvals).

<a id="item-84"></a>

**2.84. Warp Agent.** Warp profiles determine the tools and permissions of the agent in this application. “Agent Profiles let you customize how your Agent behaves, from its models and autonomy to the tools and permissions it can use.” [Document](https://docs.warp.dev/agents/capabilities/agent-profiles-permissions/).

<a id="item-85"></a>

**2.85. Windows 11 (Agent Workspace, ODR, MXC, and management through Intune).** Agent Workspace distinguishes agents. Its settings describe permissions, and memory and CPU use vary with the workload. For servers in the ODR registry, file permissions are granted to the host. For execution through MXC, the application is responsible for policy, and the centralized Intune policy in private preview applies to MXC-capable agents. These mechanisms do not show a single system description for any agent program. “A dedicated Settings page for each agent”. [Document](https://support.microsoft.com/en-us/windows/ai/ai-features/experimental-agentic-features). “Permissions to user files are granted for the host and not per server.” [Document](https://learn.microsoft.com/en-us/windows/ai/mcp/servers/mcp-containment). “The host app remains responsible for policy decisions.” [Document](https://learn.microsoft.com/en-us/windows/apps/develop/mxc/architecture). “all MXC-capable agents”. [Document](https://blogs.windows.com/windowsdeveloper/2026/11/17/enterprise-deployment-of-governed-agents-on-windows/).

<a id="item-86"></a>

**2.86. Ubuntu Workshop.** Workshop, a separately installed package for Ubuntu, provides the working environment. “sudo snap install --classic workshop”. [Document](https://canonical.com/blog/introducing-workshop-sandboxed-development-environments).

<a id="item-87"></a>

**2.87. Xcode.** Permissions for the assistant’s commands and tools are set in Xcode. They apply to work within the development environment. “click the Permissions row under Agents in Xcode”. [Document](https://developer.apple.com/documentation/xcode/extending-and-customizing-agents.md).

<a id="item-88"></a>

**2.88. YoloFS.** The tool combines a Linux file system module with a separate launch command. Integration on the agent side is described for specific programs through their hooks. The module itself controls file operations. “YoloFS is a Linux kernel filesystem plus a yolo CLI.” [Document](https://github.com/YoloFS/YoloFS). “plugs into Claude Code, Copilot, and Gemini through their tool hooks”. [Document](https://github.com/YoloFS/YoloFS).

<a id="item-89"></a>

**2.89. Zed Agent.** Tool permissions are set in the Zed editor for the agent running in it. “Use Zed’s Settings Editor to configure tool permissions”. [Document](https://zed.dev/docs/ai/tool-permissions).
