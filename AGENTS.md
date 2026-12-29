# AGENTS.md

Guidance for working in this repository.

## Rules

The rules are those of GalapagOS and of DSX. Read both first, all of them:

- [`AGENTS.md` on the `develop` branch of `OpenGalapagOS/GalapagOS`](https://github.com/OpenGalapagOS/GalapagOS/blob/develop/AGENTS.md)
- [`AGENTS.md` on the `develop` branch of `thisisthepy/desktop-subsystem-for-everything`](https://github.com/thisisthepy/desktop-subsystem-for-everything/blob/develop/AGENTS.md)

The requirements (`O-FR-*`, `O-NFR-*`), the decisions and the plan are in GalapagOS's documents. This
file has only what is different here.

## Branches

`main` and `develop`, and no others that stay. Work happens on `develop`, and `main` gets it through a
pull request.

## What to know before a change

- **No source of Apple's goes in this repository**, and no build output. `build.py fetch` gets them
  into `.scratch/work/`.
- **Versions are pinned in GalapagOS** (`systems/versions.toml`). `revision` names the commit of it
  that is used here. To take another version, change it there first.
- **A patch** goes in `patches/<name>/`, where `<name>` is the source's name in `versions.toml`, with
  the text for upstream in the folder's `README.md`.
- **corecrypto must not be used**, neither its code nor its headers. `patches/README.md` says why.
- **What is written for an interface Apple does not publish** is written from how the published
  sources call it. A file says so where a meaning is a guess. Nothing is copied from an SDK, Xcode or
  another project.
- **A stand-in never makes a value up.** It says that the service is not there, or ends the program
  and names what is missing.
