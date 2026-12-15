# Ambashador

[![Release](https://github.com/smlx/ambashador/actions/workflows/release.yaml/badge.svg)](https://github.com/smlx/ambashador/actions/workflows/release.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/smlx/ambashador.svg)](https://pkg.go.dev/github.com/smlx/ambashador)

Opinionated Bash hook for Crush and Claude Code.

Ambashador detects the harness from its `PreToolUse` JSON request on stdin. An
explicit positional command (`ambashador 'pwd'`) takes precedence and produces
Crush-format output. Empty, malformed, or unrelated input produces `{}` and
leaves permissions to the harness. Environment variables are not used as input.

## Configure Crush

With `ambashador` on `PATH`, add this hook to `crush.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "^bash$", "command": "ambashador" }
    ]
  }
}
```

To check the stdin path without launching Crush:

```sh
printf '%s\n' '{"event":"PreToolUse","hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"command":"pwd"}}' | ambashador
```

The expected output is `{"decision":"allow"}`.

## Configure Claude Code

With `ambashador` on `PATH`, add this hook to `.claude/settings.json` for the
project or `~/.claude/settings.json` for your user:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "ambashador" }]
      }
    ]
  }
}
```

To check the stdin path without launching Claude Code:

```sh
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Bash","permission_mode":"default","tool_input":{"command":"pwd"}}' | ambashador
```

The expected output is `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`.

Claude Code can run its Bash tool under Bash or Zsh. Ambashador only
pre-approves bare `pwd`, `true`, and `false` there, and falls through for
background requests or unrecognized tool options. For Git and tar rewrites,
Ambashador returns the complete tool input with only `command` changed, without
pre-approving it. The binary inspection rewrites below behave the same way.
Ambashador does not return rewrites in auto mode or other non-default permission
modes. Claude Code still applies its own permission rules.

## Philosophy

In Crush, Ambashador auto-approves selected shell commands, including common
file operations, Git inspection, and reading local archives, binaries, and
manual pages. Approval depends on the command and its arguments, not just the
program name. Anything outside the [allowlist](internal/hook/commands.go) falls
through to Crush's normal permission flow.

Allowlisted Git subcommands accept preceding `-C <directory>` options with
literal paths. `git ls-remote` is auto-approved for explicit HTTPS URLs without
user info, option flags, or wildcard patterns, with optional literal refs. Git
approval assumes trusted configuration in the selected repository, including
`.git/config` and any files it includes.

Static `for <var> in <items>; do ...; done` loops over literal items without
whitespace or glob metacharacters are unrolled and validated per item, allowing
simple `$var` / `${var}` references inside the loop body. Read-only `gh api`
`GET` requests against relative REST paths are auto-approved (using the local
`gh` authentication token, which may have read access to private repositories);
mutation flags, `--hostname`, full URLs, `graphql`, and `..` path segments are
rejected.

Some commands are rewritten to limit side effects, such as ignoring tar's
environment defaults, disabling separate debug-file lookup, or inserting
`--sandbox` into `sed` invocations (which requires GNU `sed`; in-place `-i` /
`--in-place` edits are rejected). Git rewrites disable the filesystem monitor,
not other Git helpers, and require Git 2.36 or later.
