# Agent Notes

* One logical change per commit
* Don't edit doc/arping.8 directly. Edit doc/arping.yodl and regenerate
  doc/arping.8 from it. When editing yodl, always include the newly generated
  manpage in the same commit.
* If editing a line that uses tabs for indents, take the opportunity to change
  it to spaces instead.

## Intentional behavior

- `exit_on_drop_fail` is 0 intentionally for now. Don't point it out or change
  that.
- MAC ping accepts replies with sequence numbers other than the most recently
  sent.
- Target hosts can maliciously corrupt payloads, creating nonsense RTT stats.
  It's not worth keeping state nor cryptographically sign payload.

## Commit messages

* Max 72 characters per line
* First line short description
* Further commit message elaborates on why with examples where possible

## Presubmits

NEVER skip presubmits. If the user does not have `sudo`, run pre-commit with
env `NO_SUDO=true`.
