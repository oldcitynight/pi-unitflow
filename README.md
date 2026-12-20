# pi-unitflow

Pi extension for UnitFlowCore Host Protocol 1.0 on Linux, Windows and macOS. Use Node 22.19+ on the 22.x line or Node 24+. Install the tarball matching your Pi release alongside `unitflow-core@^0.1.0-rc2`. In a checkout, the four runtime dependencies can be linked under `node_modules/`, including `unitflow-core -> ../../UnitFlowCore`.

Run `/task-graph <task description>` to record a task and choose how execution proceeds. Use `/task-graph status`, `pause`, `approve` or `continue`. A reopened session requires an explicit continuation. The extension exports its factory as the default and as `unitFlowExtension`. SDK callers can pass a second options argument, for example `{ config: { storageFormat: 'files', storageRoot: absolutePath } }`. The default private store is under Pi’s agent directory, partitioned by workspace and session ID.

| Boundary | Pi integration | Adapter implementation |
|---|---|---|
| Workflow and presentation | Command, Core control tools, event handlers, status, widgets, prompts and report messages | Core owns graph transitions, planning, supervision, compaction, delivery checks and crash recovery. Widgets use Core projections. |
| Session | Read the current branch and append custom entries. SDK embeddings can use the era-aware session factory exported from `pi-unitflow/host`. | Private SQLite records commit synchronously even in ephemeral Pi sessions. Pi receives receipt references. |
| Model | Resolve the active model and credentials via ModelRegistry and AuthStorage. Embedders can inject a raw single-exchange client with exact usage and reasoning support. | OpenAI chat-completions Direct transport, SSE reasoning, HTTP status, redirect refusal and exact serialized byte count. A configured exact tokenizer endpoint is required for hard input-token caps. Other Pi model protocols require a suitable raw client or explicit compatible endpoint. |
| Worker tools | Pi tool definitions and injected operations for read, write, edit, find and ls. The active tool set and optional integration-specific authorization are checked on execution. | Atomic file publication and shell/grep subprocesses run inside a probed OS backend. Pi's grep operation hooks do not intercept the rg subprocess. Managed sessions block direct native calls and user shell escapes. |
| Storage and workspace | Pi session ID and cwd identify a workflow | SQLite or files ledger, SQLite journal, POSIX logical keys, exclusive leases and pinned public reads. ZIP metadata, SHA-256 and entries come from one open file. |

Pi's extension hooks, ordinary local BashOperations and `pi.exec` provide no OS confinement. The adapter first challenges an optional embedding sandbox (`options.sandbox.confine`), then tries the following backends in order. Each selected backend must pass launch and confinement probes. Failure returns `DIRECT_SANDBOX_UNAVAILABLE` with the individual probe results.

| OS | Independent backend order |
|---|---|
| Linux | Bubblewrap + seccomp (`full`), then Landlock + seccomp (`full` on kernel ABI 6 or later with signal/abstract-UNIX-socket scoping; `partial` on ABI 1–5 without signal/IPC scoping). x64 and arm64 ship packaged cBPF filters for Bubblewrap; other architectures and Landlock use system Python 3 and libseccomp. |
| Windows | MXC ProcessContainer, AppContainer/LPAC + kill-on-close Job Object, then restricted token + Low Integrity workspace label (`S-1-16-4096`), private-root deny ACEs and Job Object. Native ACL launchers compile and cache a Win32 `.exe` via inbox .NET Framework `csc.exe` (falling back to PowerShell `-ExecutionPolicy Bypass -EncodedCommand` if needed) with staged `--payload-file` transport and koffi filesystem checks. |
| macOS | Native Seatbelt (`sandbox_init` via koffi), `/usr/bin/sandbox-exec` + SBPL, then operator-signed App Sandbox helper (`platform/native/app-sandbox-helper` built from `AppSandboxHelper.swift`) with workspace bookmarks at `.unitflow-bookmarks/read-only.bookmark` (created with `.securityScopeAllowOnlyReadAccess` and kernel-verified read-only) and `.unitflow-bookmarks/workspace-write.bookmark` in the private store (`danger-full-access` is rejected). |

See `platform/native/` for launcher and helper prerequisites. Execution leases use `flock` on Linux (and macOS when installed) or SQLite Windows VFS byte-range locking on Windows, falling back to an atomic exclusive owner sentinel. The adapter masks Pi agent credentials and configured private roots and constructs a restricted subprocess environment. Set `options.credentials.hostFile` for a custom file-backed AuthStorage. Point `config.direct.endpoint` and optionally `apiKeyEnv` at an explicit provider. Pi credentials are scoped to the selected Pi model route.

## Release matrix

| Slot | Pi baseline through representative | SDK era |
|---:|---|---|
| 0 | 0.73.0–0.73.1 | Runtime/services |
| 1 | 0.72.0–0.72.1 | Runtime/services |
| 2 | 0.71.0–0.71.1 | Runtime/services |
| 3 | 0.70.0–0.70.6 | Runtime/services |
| 4 | 0.69.0 | Runtime/services |
| 5 | 0.68.0–0.68.1 | Runtime/services |
| 6 | 0.67.0–0.67.6, 0.67.67–0.67.68 | Runtime/services |
| 7 | 0.66.0–0.66.1 | Runtime/services |
| 8 | 0.65.0–0.65.2 | Runtime/services |
| 9 | 0.64.0 | Legacy createAgentSession |

The matrix records published patch numbers and declaration differences from the npm tarballs. Legacy session replacement uses switch/fork events. From 0.65 it uses session start/shutdown and runtime-owned replacement. Execution mode becomes available in 0.67.68. SDK tool lists use names from 0.68. The extension uses JSON Schema and the string-array widget overload shared across releases. It needs no editor replacement. Command argument completions also work on lines preceding the 0.69 autocomplete provider API.

## Verify and pack

From this directory:

```sh
npm test
node scripts/pack-line.mjs --all --check
node scripts/pack-line.mjs --all
node scripts/pack-line.mjs --slots 0,9 --out ./dist-endpoints
```

Each pack stamps the version and Pi peer range, extracts the archive and checks every staged file. Release output includes one compatibility receipt per archive and aggregate `PI-COMPATIBILITY.json` and `SHA256SUMS.json`. Check mode uses disposable archives.

To repeat the real Pi smoke test, install the corresponding upstream release in a temporary directory and run `node test/real-pi.mjs dist/pi-unitflow-0.1.0-rc20.tgz /path/to/pi-install`. It loads the archive through Pi's resource loader, executes the slash command, validates the registered schema with pi-ai, and exercises all seven worker tools. It uses an in-memory session and AuthStorage and removes its disposable workspace. The grep worker requires rg on PATH.

The declaration inventory and npm tarball integrity strings for all 31 published patches are in `compat/lines.json`. SDK default-tool arrays changed to name lists in 0.68.0, the schema library changed from `@sinclair/typebox` to `typebox` in 0.69.0, and the auth-guidance module appeared in 0.70.0.
