# Known limits

Open problems we know of and have not fixed yet. Each is a reason to read by hand, not a reason to trust a clean result.

- Census.ts: a human-facing prose file (a README) that embeds a system prompt example is not picked for the AgentText read by default, so its embedded instructions go unread unless you pass `--all-prose`.
- Census.ts: the PNG and JPEG trailing-bytes check counts from the last end-marker-shaped sequence, so appended data that itself ends in an end marker hides the extra bytes.
- Census.ts: a tree holding only symlinks fails the empty-tree check before the ledger is built, so AgentText stops without naming the symlinks it did not read.
- Census.ts: in a partial census (`--allow-unreadable`), a lockfile that was queued but could not be read is still reported as read, and the npm lockfile check still tries to parse it.
- Census.ts: in a partial census, a path whose stat fails gets no ledger row, so the ledger alone does not show that file (an AGENTS.md, say) as unread.
- AgentText.ts: the check that `--out` lies outside the candidate tree compares paths as written. A symlink you create that leads into the clone, or a folder name starting with two dots, passes it. You choose `--out`; point it at a plain folder beside the clone.
- Contain.ts: global and system git config are switched off for safety, so a credential helper set up there is not used and a private HTTPS clone fails to authenticate.
