# Fork Notes (`tariqaq/a-better-antivirus`)

This repository tracks [`vulnix0x4/a-better-antivirus`](https://github.com/vulnix0x4/a-better-antivirus) (`upstream/main`, currently synced through `d0d5564` / `v0.11.0+`) and carries additional Windows hardening, security fixes, and reliability patches built locally from source.

## Patches Carried in This Fork

### 1. v0.11.0 Security & Runtime Fixes
- **Native elevated confirmation in Windows Desktop App (`cmd/aba-app/bridge_windows.go`, `cmd/aba-app/confirm_windows.go`):** Enforces a native elevated `confirmBox` dialog outside the medium-integrity WebView2 renderer before executing destructive, trust/resume/release, protection-weakening, or secret-revealing actions in `API.Act()`.
- **ETW network record zombie-process eviction (`internal/netrec/netrec.go`):** Adds fallback stalest-entry eviction in `trim()` when dropped ETW stop events push `r.nprocs` over `maxProcs`, and evicts silent un-exited entries older than 24h in `Prune()`.
- **NetShield TCP connection bounding & clean stop (`internal/netshield/server.go`):** Acquires the concurrency semaphore before spawning TCP client goroutines and closes active TCP client sockets on `Stop()`.
- **Event Log watcher cleanup & wait guard (`internal/evtlog/evtlog_windows.go`):** Exits the `ctx.Done()` cancellation goroutine via `done`/`watcherDone` channels before closing the `stop` event handle, and guards `WaitForMultipleObjects` with `ev != windows.WAIT_OBJECT_0` so `EvtNext` is never called when unsignaled.
- **Service bounds (`internal/service/service.go`, `internal/engine/engine.go`):** Caps `server.said` at 4096 entries with 24h pruning, and checks `ProtectedProcess` inside `SuspendMore`.

### 2. Re-ported Fork Hardening Patches
*(Upstream v0.11.0 adopted most bait filesystem no-reparse ops via `internal/baits/guard_windows.go`, handle-based `CleanRecent` via `internal/baits/recent_windows.go`, and browser metadata size caps; the surviving gaps below remain carried.)*
- **No-reparse handles & junction tamper alerting (`internal/winsec/safepath_windows.go`, `internal/winsec/winsec_windows.go`, `internal/instant/instant_windows.go`, `internal/baits/apply.go`, `internal/service/health.go`):** Opens bait files without following NTFS junctions/symlinks in `SetBaitAudit`, `ClearAudit`, `HasBaitAudit`, `instant.Arm`, and `instant.Holders`; `baits.Check` reports `Kind: "reparse"` and `healthCheck` raises a deduplicated critical `KindTamper` alert.
- **Strict Authenticode signer verification (`internal/classify/classify.go`):** Requires `sig != nil && sig.Valid` before matching `IgnoreRule.Signer` in `SweepExempt`, `TricksAllowed`, and `decide`.
- **Clipboard bait hardening (`internal/clipbait/guard_windows.go`, `internal/clipbait/address.go`, `internal/clipbait/suspects_windows.go`, `internal/service/clipboard_windows.go`):** Filters named clipboard candidates through `protectedClipPID` / `protectedClipImage` before `pauseTest`, enforces pre-allocation `GlobalSize` budget checks (`readFormatLimit`), caps `Looks` at 256 bytes before trimming, trims `Finding.Replacement`, logs `sc.Err()` in `listenClipGuard`, and uses the neutral `ClipboardSyncHost` window class.
- **Bounds & delivery hardening (`internal/baits/recent.go`, `internal/alerts/alerts.go`, `internal/engine/engine.go`, `internal/notify/phone.go`):** Rejects `size < 28` in `LnkTarget`, rejects empty/traversal alert IDs in `alerts.Load`, prunes and caps `engine.seen` at 4096 entries, and truncates Discord embed titles/descriptions to 250/4000 runes.

## Fork Releases & Auto-Updates (Windows)

This fork publishes signed Windows releases (`ABA-Setup.exe`, `aba_<tag>_windows_<arch>.exe`, `aba-app_<tag>_windows_<arch>.exe`, `miner-pools.txt`, `SHA256SUMS.txt`, and `SHA256SUMS.txt.sig`) from `tariqaq/a-better-antivirus` using `vX.Y.Z-fork.N` tags (for example `v0.11.0-fork.1`).

- **Install with installer:** Download `ABA-Setup.exe` from `https://github.com/tariqaq/a-better-antivirus/releases/latest/download/ABA-Setup.exe`.
- **Install with PowerShell:**
  ```powershell
  irm https://raw.githubusercontent.com/tariqaq/a-better-antivirus/main/install.ps1 | iex
  ```
- **CLI-only (without `aba-app.exe`):** Set `$env:ABA_NO_APP = '1'` before running `install.ps1`; future automatic updates preserve this choice.
- **Trust chain:** `install.ps1` and `aba update` verify `SHA256SUMS.txt.sig` against this fork's Ed25519 public key (`internal/update/update.go`). Upstream releases cannot pass signature verification on fork installs.

### Publishing a Fork Release

After auditing and rebasing onto `upstream/main` and verifying tests:

```powershell
git tag v0.11.0-fork.1
git push origin main v0.11.0-fork.1
```

`.github/workflows/release.yml` triggers only on `v*-fork.*` tags, builds the Windows artifacts, signs `SHA256SUMS.txt` with the `ABA_SIGNING_KEY` repository secret, and publishes the release as `Latest`.

## Local Build & Update (Windows)

```powershell
go vet ./...
go test ./...
go build -o dist\aba.exe ./cmd/aba
Copy-Item internal\minertrap\miner-pools.txt dist\miner-pools.txt
```

Install or update the local service from an Administrator PowerShell prompt while keeping existing settings:

```powershell
& 'c:\Users\trqboi\Documents\a-better-antivirus\dist\aba.exe' install --yes --keep-settings
```

## Upstream Sync Workflow

```powershell
git fetch upstream main --tags
git log HEAD..upstream/main --oneline
```
