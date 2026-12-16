# ironclad-doctor

**A zero-dependency, deterministic system doctor for one Linux field laptop.**

`ironclad-doctor` checks six areas of a Linux laptop in parallel, in about a second:
network, storage, system, hardware, serial ports and the offline AI stack. It links
symptoms to root causes, then walks you through fixes with hard safety rails. It's
written in Rust with **no crates at all**, only the standard library, and has
122 tests.

It was built for **IRONCLAD-01**, my rugged Dell Latitude 7414 field laptop (Linux Mint,
NetworkManager, Tailscale, a Samba share over Tailscale, Ollama and Kiwix). A lot of its
knowledge is specific to that setup, so read it as a worked example of how to build a
trustworthy diagnostician for *your* machine, not a drop-in tool for every laptop.

## What it does

```text
$ ironclad-doctor
┌────────────────────────────────────────────────────────────┐
│ IRONCLAD-DOCTOR v0.1.0                                     │
│ Situation: Mobile on Battery | Probe: 708ms | Total: 708ms │
└────────────────────────────────────────────────────────────┘
Telemetry: Net: wlp1s0 (-42dBm) | WAN: ok | AI-Shared: mounted/ok
           CPU: 38C BAT (71%) | RAM: 14% | /: 75% | ThermalLock: 3/3 [LOCKED]

ROOT-CAUSE FINDINGS (0 active, 0 suppressed) ──────────────
  [OK  ] No active faults detected across scanned domains.
```

- **It fixes the cause, not the symptoms.** Findings are linked in a cause → effect graph.
  If Tailscale is down, the stalled SMB share and the failing MagicDNS lookups are shown as
  consequences of that one problem instead of three separate faults.
- **It knows your situation.** On battery, at home, offline/air-gapped, running a local
  LLM, on a serial bench or remote over Tailscale: the situation changes which findings
  matter and which tune-ups are suggested.
- **You can ask in plain English, offline.** `ironclad-doctor why is my wifi slow` routes
  the question to the right checks with a fixed keyword router, no AI involved. If you ask
  about something it has no checks for (Bluetooth, sound, display…), it **says so**
  instead of implying everything is healthy.
- **Baseline and drift.** Save a snapshot while everything works; later it lists exactly
  what changed (router MAC, DNS servers, failed services, mounts…).
- **History.** It remembers which fixes worked, which didn't help, and which were rolled back.

## Safety model

Every fix step has a safety tier:

| Tier | Meaning |
|---|---|
| `READ-ONLY` / `AUTO-SAFE` | May run unattended with `fix --auto-safe` |
| `CONFIRM` | Asks y/N first |
| `REVERTABLE` | Asks first; has an undo command it offers if the fix doesn't help or makes things worse |
| `SUDO` | Asks first; needs your password |
| `MANUAL` | Instructions only, never executed |
| `LOCKED` | Refused, always |

Rules enforced in code and covered by adversarial tests:

- Anything with a revert command, or anything that needs `sudo`/`pkexec`/`doas`, is
  **never** auto-safe.
- A **Thermal/Power Lock** refuses any command that touches the laptop's fan-control
  services or Intel RAPL power limits, even when the user asks for it.
- `rm -rf /`, `mkfs`, `dd if=` and `wipefs` are blocked outright.
- An empty answer or end of input at a prompt means **No**.

## Usage

```bash
ironclad-doctor                         # scan everything (read-only)
ironclad-doctor why is my wifi slow     # plain-English question
ironclad-doctor fix                     # walk through fixes, y/N per step
ironclad-doctor fix --auto-safe         # run only AUTO-SAFE steps
ironclad-doctor fix --dry-run           # show what would run, change nothing
ironclad-doctor optimize                # situational tune-ups
ironclad-doctor baseline save           # snapshot while healthy
ironclad-doctor baseline drift          # what changed since then
ironclad-doctor history                 # past faults and fixes
ironclad-doctor locks                   # audit the Thermal/Power Lock
ironclad-doctor-gui                     # desktop window (GTK 3)
```

Every command takes `--json` for scripting, and `--plain` for 7-bit ASCII output.

The desktop window shows the same results as health tiles and problem cards, with
**Ask**, **Tune-ups**, **History** and **Baseline** tabs. Fixes still go through the CLI's
own fix engine and safety gate.

## Install

Requirements: Linux, Rust (stable, 2021 edition), NetworkManager. Optional: Tailscale,
Ollama, Kiwix, and `python3-gi` with GTK 3 for the desktop window.

```bash
git clone https://github.com/bariley914-pixel/ironclad-doctor.git
cd ironclad-doctor
./install.sh        # builds, links into ~/.local/bin, adds a menu entry
```

Configuration (environment variables):

| Variable | Default | Purpose |
|---|---|---|
| `IRONCLAD_SMB_PATH` | `~/AI-Shared` | The SMB/CIFS share to watch for stalls |
| `IRONCLAD_DOCTOR_HOME` | `~/.local/state/ironclad-doctor` | Baseline and history |
| `NO_COLOR` | unset | Disable ANSI colors |

## How it's built

- `src/probes/`: read-only probes for each area, run in parallel. Every command has a
  hard timeout, and the process is killed if it hangs (for example `stat` on a dead SMB mount).
- `src/engine/rules.rs`: the fixed, ordered rule table. The same facts always give the
  same findings.
- `src/engine/dag.rs`: links causes to the symptoms they explain.
- `src/engine/router.rs`: the plain-English keyword router.
- `src/safety.rs`: safety tiers, the Thermal/Power Lock and command validation.
- `src/exec.rs`: the `CommandRunner` trait, with a `MockRunner` so every probe and rule
  can be tested without touching the real system.
- `tests/curveballs.rs`: adversarial scenarios, such as malformed tool output, hung mounts,
  locked commands disguised in wrappers, and fixes that make things worse and must be
  rolled back.

## License

MIT. See [LICENSE](LICENSE).
