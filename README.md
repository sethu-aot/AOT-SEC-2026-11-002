# AOT-SEC-2026-11-002 — PolinRider / Shai-Hulud laptop check

Read-only check for the PolinRider / Shai-Hulud / CHAINDROP npm supply-chain worm
(AOT incident **AOT-SEC-2026-11-001**, November 2026).

The scripts look only at your own machine; they **read** files, process lists,
network connections and git repositories. They **never write, delete, upload or
change anything** — the only output is a report file saved to your Desktop.

- Exit code `0` = PASS (no indicator found)
- Exit code `2` = REVIEW (warnings only; send the report to IT)
- Exit code `3` = INFECTED (critical finding; stop, disconnect, call IT)

Full scan of `$HOME` + every fixed drive, parallelized across every CPU core,
each step prints its findings as it completes. Typical runtime: **2–5 minutes**
on a modern laptop.

---

## Run directly from GitHub — no download needed

### Windows (PowerShell)

Open **Windows PowerShell** (right-click Start → Windows PowerShell) and paste this single line:

```powershell
iex (irm https://raw.githubusercontent.com/sethu-aot/AOT-SEC-2026-11-002/main/polinRider-check.ps1)
```

If your laptop has a strict execution policy, use this instead:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "iex (irm https://raw.githubusercontent.com/sethu-aot/AOT-SEC-2026-11-002/main/polinRider-check.ps1)"
```

### macOS and Linux (Terminal)

Open **Terminal** (⌘-Space → Terminal on Mac; Ctrl-Alt-T on Linux) and paste this single line:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sethu-aot/AOT-SEC-2026-11-002/main/polinRider-check.sh)
```

If your shell does not support `<(...)` process substitution (very old `sh`,
some locked-down corporate shells), use this fallback:

```bash
curl -fsSL https://raw.githubusercontent.com/sethu-aot/AOT-SEC-2026-11-002/main/polinRider-check.sh | bash
```

---

## Where the report goes

Both scripts write to your Desktop, two files per run:

- `PolinRider-Check-<HOST>-<yyyymmdd-hhmm>.txt`  — the human-readable report
- `PolinRider-Check-<HOST>-<yyyymmdd-hhmm>.json` — the same findings as JSON

The exact paths are printed at the top of the run, before the scan starts.

---

## What to do with the result

| Result at the bottom of the report | What it means | Your next step |
|---|---|---|
| `All checks passed` | PASS — no PolinRider indicator found | Send the `.txt` to IT as confirmation. |
| `Warnings only` / exit code 2 | REVIEW | Send the `.txt` to IT. Don't run `npm run dev` / `npm run build` in any flagged repo until IT confirms. |
| `INFECTED` / exit code 3 | A critical indicator was found | **1.** Don't type or copy any passwords on this laptop. **2.** Close VS Code / Cursor and stop dev servers; **don't run npm**. **3.** Disconnect from the network (Wi-Fi off). **4.** Send the `.txt` to IT from **another device**. **5.** Change your GitHub and other passwords from **another device**. **Don't delete anything** — IT needs the evidence. |

---

## What the scripts check

1. Microsoft Defender detection history (Windows) / XProtect + unified log (macOS) / ClamAV + journald (Linux)
2. Hidden malware folders `~/.node_module(s)` + first-infection marker in `%TEMP%` / `/tmp`
3. Credential dump folders in the npm cache (`$...$` named sub-folders)
4. Injected `npm cli.js` across every Node install (nvm, Volta, fnm, Homebrew, scoop, pnpm, system, …)
5. Injected VS Code / Cursor / Antigravity / Windsurf / Discord / GitHub Desktop + editor history copies
6. Running processes: `node -` stdin RAT, inline `global.i=` stage, `-skipwarn` helpers, clipboard pollers
7. Established TCP connections to the ten known C2 IPs + DNS cache lookups of the BSC RPC hosts
8. `npm` debug logs containing the `-skipwarn` marker
9. Config files across every project tree (`next.config.*`, `webpack.config.*`, `vite.config.*`, `.eslintrc.*`, 25 patterns) scanned for the 24 known malware marker strings — **parallel across all CPU cores**
10. Every local git repository for (a) known forged BCBC commit SHAs reachable in history, and (b) malware marker strings in any ref (`git grep -F -f --all`)
11. Known evidence folders left by the AOT investigation (so they are reported as INFO, not treated as fresh infection)

---

## Safety / integrity

Both scripts are read-only. They do **not** invoke `npm` (which would itself trigger
the malware on an infected machine), do **not** need admin / root, and do **not**
upload anything — the only output is the local report file on your Desktop.

If you want to verify the file before running, download it manually and compare
the SHA-256 against the hash published by IT in the Endpoint Central runbook:

```powershell
# Windows
(Invoke-WebRequest https://raw.githubusercontent.com/sethu-aot/AOT-SEC-2026-11-002/main/polinRider-check.ps1 -UseBasicParsing).Content | Out-File polinRider-check.ps1 -Encoding utf8
Get-FileHash -Algorithm SHA256 .\polinRider-check.ps1
```

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/sethu-aot/AOT-SEC-2026-11-002/main/polinRider-check.sh -o polinRider-check.sh
shasum -a 256 polinRider-check.sh
```

---

## Reporting questions back

- Incident ID: **AOT-SEC-2026-11-001**
- Incident Commander: **Sethu Satheesh** (DevOps)
- Send reports to IT (Endpoint Central) and CC the incident commander.
