# AI skills

`ja4ke/SKILL.md` teaches an AI coding assistant to use ja4ke well: which
of the 19 desktop and mobile profiles to pick, the rules that keep requests
looking like the browser, streaming, WebSockets, HTTP/3, and the ladder for pages that need JavaScript
(`run_js`, then `Session.browse`).

It follows the Agent Skills format (a folder with a
`SKILL.md`), so it works with Claude Code, Claude apps and other tools that
read skills.

**Claude Code**, for every project:

```bash
mkdir -p ~/.claude/skills && cp -r skills/ja4ke ~/.claude/skills/
```

or for one project: copy it into that project's `.claude/skills/`.

**Claude apps** (claude.ai, desktop): zip the `ja4ke` folder and upload it
as a custom skill in the app's settings.

**Other assistants**: put the contents of `SKILL.md` in the assistant's
instructions or rules file.
