# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

## What is signed

Only Windows release binaries built by the project's GitHub Actions release workflow
from a tagged commit in this repository are submitted for signing. Locally built
binaries are not signed, and binaries from other projects are never signed with this
subscription. Each signing request is approved manually before SignPath signs the
artifact, and the signed artifact is the one attached to the GitHub release.

Before signing is enabled, the Windows release build must carry the project name
`a2a` and the release version in its Windows file metadata, as required by SignPath's
artifact configuration. The current v0.2.0 Windows binary does not have those version
resources yet; adding them is a prerequisite for the signed release.

## Team roles

- **Authors / committers**: the repository maintainers with write access, currently
  [`@mmini-bot`](https://github.com/mmini-bot). Changes are normally proposed as pull
  requests and reviewed by a team member before they are merged into `main`.
- **Reviewers**: the repository maintainers and the compliance reviewer (Grok), who
  reviews changes before merge. A change proposed by a non-committer is reviewed by a
  team member before it is merged.
- **Approvers**: Xianghui Ma ([`@mmini-bot`](https://github.com/mmini-bot)) is the
  project owner and approves every signing request. A signing request is never
  approved automatically.

All team members with access to the repository or to SignPath use multi-factor
authentication.

## Signing process

1. A release build is produced by the GitHub Actions release workflow from a tag.
2. A maintainer reviews the release and submits the Windows artifact for signing.
3. An approver reviews the signing request and approves it manually.
4. SignPath signs the artifact; the signed binary and its checksum are attached to
   the release.

## Privacy policy

This program will not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it.
