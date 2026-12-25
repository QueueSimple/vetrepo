# VmBox

Vets an outside repo in an empty VM that exists only in memory, and brings back a report.

```bash
bun VmBox.ts <https-repo-url|folder> [--ref <branch|tag|sha>] [--texts] [--run <script in the repo>] [--json] [--console <debug-file>]
```

| Want | Flag |
|---|---|
| Vet one exact version | `--ref <sha>`, for a web repo only. A local folder is vetted as it is on disk, and `--ref` with it is refused |
| Text copies for AgentText and the readers | `--texts` |
| The report on stdout, and nothing else | `--json` (the report's path goes to stderr) |
| Run one script with bun, for 45 seconds at most, and see what it changes in the repo | `--run <path>` |
| See why a VM will not start | `--console <file>` |

Every run leaves a run folder with `report.json` and, when a file name is odd, an owner-only `path-ids.json`.

Only a run with `--texts` also leaves `texts/agents/` and `texts/other/`: a `<sha256>.txt` for each file that is text, the exact bytes the VM scanned. Files with the same bytes share one.
The next step of a vet reads those copies, so it needs a run with `--texts`: `bun AgentText.ts <run-dir>/report.json`.

The first line says how many files were read and how many were not. Binaries, LFS pointers, git symlinks, submodules, links and pipes are never counted as read.

Exit 0: the rules saw nothing, which is not "safe". Exit 3: refused. Exit 2: no verdict, and nothing ran on this machine. A report with a missing field, numbers that do not add up, or no proof that the network was cut is no verdict.

Needs `qemu-kvm-core`, `bwrap`, `cpio`, `ncat` and a usable `/dev/kvm`. Parts: `VmGuest.ts` is the program inside the VM, `VmScan.ts` is its scan step, `VmReport.ts` is the check every report must pass, `Refusals.ts` holds the stop rules.

Limits: only https git repos and local folders. A folder that holds VmBox's own work folder (`~/.cache/vetrepo-vm`), such as your home folder, is refused. A site that serves skill zips cannot be fetched yet. The VM is Linux, so code that waits for Windows can stay quiet in `--run`.

`--run` compares the repo's files, links, folders, modes and owners, and its `.git`, before the script and at the moment it ends. It does not see a change the script makes later or outside the repo. The script is root in the VM and could fake the answer, so "none" is a lead, never proof.
