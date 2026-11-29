# OS toolchain pins

The deployment defaults in `deployment/group_vars/all.yml` select a Kali package snapshot and
explicit upstream versions. The roles under `deployment/roles/` install them;
`TOOL-INVENTORY.md` documents their installation methods, sources and compatibility requirements.
These pages are documentation and are not read at deploy time.

## Updating a pin

Check that the package or upstream artifact exists for the supported Kali architecture. Update
the owning role and its version or checksum, then provision a disposable environment and exercise
the tool operation DAST uses. A successful install or `--help` alone does not verify runtime
compatibility. Record the upstream reference and validation result with the change.

Keep machine inventories, engagement observations and deployment history in private instance
records. They are not part of the distributable engine toolchain documentation.
