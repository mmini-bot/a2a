<!-- Follow CONTRIBUTING.md. Keep exploit details private and follow SECURITY.md. -->

## Problem and solution

What problem does this solve? Explain the change and link any related issue.

## Compatibility and migration

Describe the impact on existing nodes and adapters, including any upgrade
steps. Write "None" if there is no impact.

## Verification

List the commands you ran, their results and any checks you skipped.

<!--
Run ./scripts/check.sh for the local checks.
For daemon or wire protocol changes, run go test ./... before opening the PR.
TestT5NoThirdParty needs a separate capture as described in CONTRIBUTING.md.
For affected adapters, run the relevant Python 3.11 tests:
python -m unittest discover -s tools/memory
python -m unittest discover -s tools/responder
-->

## Checklist

- [ ] I kept transport changes separate from adapter changes.
- [ ] I added tests for new behavior.
- [ ] I updated docs/SPEC.md and tests together for protocol changes, or docs/adapters.md for adapter-only behavior.
- [ ] Comments, documentation and error messages are in English.
- [ ] Examples are synthetic. The changes contain no private data, secrets or generated runtime files.
