# Observations on 8 December 2026

Times below are CST. The two cell scripts ran in disposable guests. The package counts concern the build server itself. The process identity samples concern a separate desktop system.

| Measurement | First observation | Second observation | What can be checked |
|---|---|---|---|
| Process identity, usual and empty cell descriptions | [12:35](look.out) | [15:46](look-rerun.out) | Compare the service record with the kernel and login manager, then read the home and network listings. The transcripts also preserve a historical comparison with a broadly shared home. The [script](look.sh) covers the usual and empty cell descriptions. |
| Project-local Python library and system installation | [14:07](lib2.out) | [15:47](lib2-rerun.out) | Both runs imported six from the project. The package database query found no system package. [Script](lib2.sh) |
| Desktop process identities | [15:48](laptop-ids.txt) | [16:11](laptop-ids-2.txt) | The first sample lists UIDs for the agent programs. The second also checks the audit session of each sampled agent program process. Stable aliases preserve equality of the original local identifiers. [Commands](process-ids.sh) |
| Debian server packages | [15:48](server-packages.txt) | [16:11](server-packages-2.txt) | The earlier sample counted 2,298 database entries. Filtering for installed packages gives 2,294. Of these, 480 have a post-installation script. [Commands](package-counts.sh) |

In the archived shell pipelines, a status printed after piping a command to `head` or `tail` may be the exit status of that last utility. For the system-wide Python import, read the exception and the independent package query. For login identity, the audit fields of the root-launched process and the login manager's list of registered users answer different questions. No login session was registered for the task UID.
