# Published system behavior cited in the paper

These extracts and paraphrases identify the basis for the cross-system comparisons. They describe the publishers' systems. Only the first build on Debian and the separately identified desktop and server were measured here. Sources consulted on 8 December 2026.

| Subject | Published behavior | Source |
|---|---|---|
| Container UIDs | The default automatic container allocation range is 524,288 through 1,879,048,191. The first build’s task UID range, 3,000,001 through 3,999,999, falls within it. The measurements do not record an actual collision. | [systemd UID/GID assignments, per-container ranges and summary](https://systemd.io/UIDS-GIDS/) |
| Dynamic service UIDs | The default dynamic-service range starts at 61,184 and ends at 65,519. | [systemd UID/GID assignments, summary](https://systemd.io/UIDS-GIDS/) |
| Dynamic service lifetime | With DynamicUser enabled, systemd assigns the user and group when the unit starts. They are “released as soon as it is stopped.” | [systemd.exec, DynamicUser](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#DynamicUser=) |
| Android app identity | Android “assigns a unique user ID (UID) to each Android app.” The kernel uses that identity to isolate app resources. | [Android Application Sandbox](https://source.android.com/docs/security/app-sandbox) |
| Windows agent identity | In the experimental agent workspace, each agent has its own account, scoped authorization and a separate Windows session in which it can act for the user. | [Microsoft, Experimental Agentic Features](https://support.microsoft.com/en-us/windows/ai/ai-features/experimental-agentic-features) |
| Claude Code sandbox | “The sandbox covers shell commands only.” The vendor lists built-in file tools among the things that run outside that sandbox. | [Claude Code, Configure the sandboxed Bash tool](https://code.claude.com/docs/en/sandboxing.md) |
| Debian package scripts | Debian explains that the package manager “runs all the maintainer scripts as root.” The local package counts identify installed packages with a postinst file. | [Debian, UntrustedDebs](https://wiki.debian.org/UntrustedDebs) |
