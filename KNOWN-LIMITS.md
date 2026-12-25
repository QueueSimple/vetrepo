# Known limits

Open problems we know of and have not fixed yet. Each is a reason to read by hand, not a reason to trust a clean result.

- VmBox.ts: tested on Fedora only. Paths for the kernel, certificates and git helpers are Fedora's.
- VmBox.ts: only https repos on port 443 at a public IPv4 address can be vetted. A private repo, or a site that serves skill zip files, cannot.
- VmBox.ts: a script started with `--run` is root in the VM, so it could fake the before and after comparison. A change it makes after it ends, or outside the repo, is not seen. The scan report has already left the VM by then, so the script cannot touch that.
- Refusals.ts: the rules match known attack shapes by text. A new shape, or a known one split across files, can pass with no stop.
- Census.ts: a human-facing prose file (a README) that embeds a system prompt example is not picked for the AgentText read by default, so its embedded instructions go unread unless you pass `--all-prose`.
- Census.ts: text that is not UTF-8 is read with each bad byte replaced by a placeholder, so words written in another encoding are not matched by a lens and reach the extractor garbled.
- Census.ts: npm also builds a package that has a `binding.gyp` and no install script. That build is not listed as a lifecycle script.
- Census.ts: the PNG and JPEG trailing-bytes check counts from the last end-marker-shaped sequence, so appended data that itself ends in an end marker hides the extra bytes.
- Census.ts: a tree holding only symlinks fails the empty-tree check before the ledger is built, so AgentText stops without naming the symlinks it did not read.
- Census.ts: in a partial census, a path whose stat fails gets no ledger row, so the ledger alone does not show that file (an AGENTS.md, say) as unread.
- AgentText.ts: a line longer than one part (24,000 characters) is cut into pieces that do not overlap, so an instruction that sits right on a cut is whole in neither piece. Nor does a part repeat a line of 3,000 characters or more from the part before. A file with such lines needs a read by hand.
- AgentText.ts: the check that `--out` lies outside the candidate tree compares paths as written. A symlink you create that leads into the clone passes it. You choose `--out`; point it at a plain folder beside the clone.
- Contain.ts: global and system git config are switched off for safety, so a credential helper set up there is not used and a private HTTPS clone fails to authenticate.
