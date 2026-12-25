# ISA: VetRepo

What the software must do, and what counts as a defect, is the threat model below. Judge every finding against it: anything it names as trusted or out of scope is not a finding.

# Threat model

VetRepo reads a stranger's repository before you adopt it. It ships 4 tools: VmBox, Contain, Census and AgentText. Contain and Census run inside the VM that VmBox starts.

## What we defend against

The candidate repository is hostile. It may hold:

- Code that runs on install, build, test, checkout or a git hook.
- Text written to steer an AI agent (prompt injection), hidden in any file, in any encoding.
- Files shaped to break or mislead our scanners: huge files, deep trees, odd bytes, symlinks, look-alike names.
- Supply-chain tricks in manifests and lockfiles.

The defenses:

1. An outside repository is downloaded, opened and scanned only inside an empty VM held in memory: no disk, no shared folder, no login, no secret, and no network during the scan. With no VM there is no verdict. The VM's report is treated as hostile: size-capped, parsed, and odd strings replaced by ids. No candidate code runs, except one script you name with `VmBox.ts --run`, and that runs only in the VM. Git hooks, filters and lifecycle scripts are off during the clone.
2. Candidate text reaches a model in two ways only. AgentText sends it inside data markers to a model with no tools at all. Every other read goes to a read-only reader, an agent with Read, Grep and Glob and nothing else: no shell, no writes or edits, no agents, no web. The orchestrating agent never opens a candidate file; it reads tool output and reader reports.
3. Our output never repeats bytes from the candidate. Findings carry kind, file, line, column and length. A file name that is not plain printable ASCII is shown as a stable id (`path#<hash>`), mapped back only in an owner-only `path-ids.json` that no agent is told to read. Author names appear only as a count and short hashes. A git failure prints a fixed error class and exit code; git's own message goes to an owner-only log.
4. A scanner that cannot read something names it as unread. It is never counted as clean. Git symlinks, Git LFS pointers and submodules are recorded from the commit's own tree and named unread with their kind.

The residual risk, stated plainly: a reader can be steered by the text it reads into misreporting it, by leaving out a finding or by calling a dangerous line harmless. It cannot act on the machine, but its report reaches an agent that can. That is why every CRITICAL or HIGH finding is refuted by a second, independent read-only reader, and why the operator's own read of the cited line is the final check. The reader's tool limit is set by the agent definition the operator installs; VetRepo cannot enforce it from inside a run.

## What we trust

- The operator, their machine, their shell, their git install and their Claude Code setup, hooks included. A hook the operator installed is the operator's choice, not an attack path.
- The model vendor the operator chose to send text to. AgentText sends candidate text to that model on purpose. That is the tool's job.
- The Linux kernel, KVM, QEMU and bubblewrap. A flaw in them that lets a guest out of the VM is theirs, not a finding here.

## Requirements, on purpose

- Linux on x86_64 with KVM. Without it VmBox gives no verdict; that refusal is on purpose.
- git 2.41 or newer. Contain checks out with the attributes of an empty tree, so the candidate's own `.gitattributes` cannot re-encode or filter files. An older git cannot do that, so Contain refuses it before cloning. It never falls back to a weaker checkout.
- A reader's limit is the kind of tool, not where it can look. Read, Grep and Glob can open any file the operator's account can open, and nothing outside the prompt keeps a reader inside the clone. A reader steered by the candidate could read the operator's own files and put them in its report. Run vets from an account, container or machine that holds no secrets you would not show the model vendor you chose.
- Git's own error text is kept in an owner-only log (mode 0600) for the operator. It never reaches stdout, a result file or an agent. Keeping it is a choice: the operator may need it to debug a failed clone.

## Out of scope

- Credentials in the source URL. Contain refuses them. Use SSH or a credential helper.
- A local attacker who already runs as the operator.
- Proving a repository is safe. VetRepo gives leads to read and a verdict to weigh. A clean run is not a guarantee.

## Severity for reviewers

- **Blocker:** a hostile repository can run code, write outside the contained clone, get its bytes into our output, or make a scanner report a file as read when it was not.
- **Major:** a hostile repository can hide a lead from a scanner without the scanner saying so.
- Anything that needs the operator to attack themselves, or that only affects trusted parts, is not a finding.
