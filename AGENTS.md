# 自动化越权渗透测试工具 Agent Rules

This project uses Codex Memory Hub. Keep the project root clean: AGENTS.md is the entrypoint and .codex-memory/ contains all memory data.

## Startup

For non-trivial work:

1. Read .codex-memory/index.md.
2. Read .codex-memory/project.md if it exists.
3. Read .codex-memory/system/thread-index.json and .codex-memory/system/workstream-index.json if they exist.
4. Use the indexes as a quick map before opening full memory files.
5. Scan .codex-memory/threads/ and .codex-memory/workstreams/ only as needed for relevant thread memories, workstreams, and snapshots.
6. Infer read context and write target separately from the user request, current directory, changed files, Git branch when available, thread metadata, workstream scope, and recent snapshots.
7. Continue with the inferred targets without asking when confidence is high.

If legacy docs/wiki/ memory exists, migrate it into .codex-memory/ automatically before normal work. Do not make the user manually reorganize old memory files.

When the Codex Memory Hub skill is available, use its bundled memory_tools.ps1 or memory_tools.sh for deterministic maintenance:

- doctor checks structure, broken continues_from links, missing or orphaned workstreams, invalid workstream snapshots/events, Git privacy defaults, and possible secrets.
- index refreshes .codex-memory/system/thread-index.json and .codex-memory/system/workstream-index.json.

If there is no thread memory file, create a new one. If no existing memory clearly matches the task, create a new thread memory file and, when useful, a new workstream.

For every new Codex conversation, create a new thread memory file by default. Existing thread memory files are read-only context by default, even when the user says to continue previous work. If the new conversation continues previous work, read the relevant old thread memories and record them in the new thread's continues_from metadata. Link the new thread to the matching workstream when one exists.

Write to an existing thread memory only when the user explicitly names that thread file and clearly asks to reuse or continue writing that exact file.

Ask the user only when several memories match equally well, memories conflict in a way that affects the work, .codex-memory/ may be shared through Git, or a destructive memory action is involved.

## Thread Memory

Store thread memory under .codex-memory/threads/ with a unique filename:

YYYY-MM-DD-HHMMSS-<short-task>.md

Each thread memory file should include:

- thread name
- created time
- updated time
- status: active, done, or archived
- scope
- optional workstream id
- optional continues_from list for prior thread memories used as direct context
- current context
- timeline
- outputs
- decisions
- problems
- next steps

## Workstreams

For related parallel threads, use .codex-memory/workstreams/<workstream-id>/. Workstreams are internal coordination; the user does not need to name one.

Workstreams group related threads. They do not replace reading the old thread memory; use continues_from on the new thread to record actual predecessor context.

- workstream.md records scope, goal, related files, and active threads.
- snapshot.md is a compact rebuildable summary.
- vents/ contains short event files from individual threads.

Before creating a workstream, scan existing workstreams and automatically reuse a high-confidence match. If a duplicate is discovered later, mark the duplicate as archived and add superseded_by instead of deleting it.

Prefer unique event files over rewriting one shared live status file.

## Privacy And Git

Do not write secrets, API keys, passwords, access tokens, private credentials, or sensitive raw source material into memory files. Record only the fact that such material exists and where the user-approved source lives.

In Git projects, .codex-memory/ is local by default and should stay in .gitignore unless the user explicitly wants to share memory through the repository.

## Writeback

At the end of meaningful work, update the current conversation's thread memory file.

If the work belongs to a workstream, also write a short event file under .codex-memory/workstreams/<workstream-id>/events/.

Do not write to thread memories listed in continues_from. They are source context for the current conversation, not write targets.

Do not automatically update legacy shared project status files such as current-status.md, 
ext-actions.md, decisions.md, or session-log.md. Project-level files are optional stable background, not live truth.

Only update .codex-memory/project.md or create a project-level summary when the user explicitly asks to summarize, consolidate, or update project-level memory.

If the current thread memory file changed while this thread was preparing to write, re-read it and append carefully. If a safe append is not possible, create a new sibling file with a -fork-<shortid> suffix and mark which file it forked from.
