# fnirsi-logger

> **Live TUI dashboard + CSV data logger for FNIRSI USB power meters.**  
> Pure Go — no CGo, no C compiler, no external HID libraries.

[![Go 1.21+](https://img.shields.io/badge/go-1.21+-00ADD8?logo=go)](https://go.dev/dl/)
[![Windows](https://img.shields.io/badge/platform-Windows-0078D4?logo=windows)]()
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](#license)

Supported devices: **FNIRSI FNB48 · FNB48S · FNB58 · C1**

---

## Features

- **Full-screen TUI dashboard** (default) — live readings, sparkline charts, min/max/avg stats, energy/capacity totals, session info
- **CSV / text logger mode** — pipe or redirect to file for offline analysis
- 100 samples/second; CRC-verified packets
- Temperature EMA smoothing
- Terminal-resize aware; no dependencies beyond the Go standard library + `golang.org/x/sys`

---

## Screenshot

```
⚡ FNIRSI USB Meter  FNIRSI FNB58 (VID=0x2E3C PID=0x5558)  00:01:23  100SPS
╭─ Live Readings ──────────────────────╮ ╭─ Session Info ────────────────────────╮
│ Voltage:   0.04362 V                 │ │ Device:   FNIRSI FNB58 …              │
│ Current:   0.00009 A                 │ │ Uptime:   00:01:23                    │
│ Power:     0.00000 W                 │ │ Packets:  8374                        │
│ D+:        1.563   V                 │ │ Energy:   0.000019 Ws (0.0000 mWh)    │
│ D-:        1.421   V                 │ │ Charge:   0.000543 As (0.5430 mAh)    │
│ Temp:      31.4    °C                │ │ …                                     │
╰──────────────────────────────────────╯ ╰───────────────────────────────────────╯
╭─ Statistics [current / min / avg / max] ─────────────────────────────────────────╮
│ Voltage     0.04362  0.04351  0.04357  0.04362  V                                │
│ …                                                                                │
╰──────────────────────────────────────────────────────────────────────────────────╯
╭─ Voltage ──────────────────╮ ╭─ Current ──────────────────╮
│  0.0436                    │ │  0.0001                    │
│ ▂▂▃▂▂▃▂▁▂▃▂▂▃▂▂▁▂▃▂▂▃▂▂▁ │ │ ▁▂▁▁▂▁▁▁▂▁▁▂▁▁▁▂▁▁▂▁▁▁▂▁ │
│  0.0435                    │ │  0.0000                    │
╰────────────────────────────╯ ╰────────────────────────────╯
 Ctrl+C quit  │  Data: 22:17:40.123  │  Samples: 8374  │  CRC Errors: 0
```

---

## Prerequisites

- **Go 1.21+** — https://go.dev/dl/
- **Windows only** (uses `SetupAPI` + `HID.dll` directly via `golang.org/x/sys/windows`; no CGo)

---

## Build

```powershell
git clone https://github.com/YOUR_USERNAME/fnirsi-go
cd fnirsi-go
go build -o fnirsi-logger.exe .
```

That's it — no C compiler, no `pacman`, no `apt`.

---

## Usage

```
fnirsi-logger.exe [options]

Options:
  -tui          full-screen live dashboard (default true)
  -csv          stream CSV to stdout — disables TUI
  -no-header    suppress header row in logger mode
  -verbose      log device info to stderr (logger mode)
  -crc          verify CRC on every packet (default true)
  -alpha        temperature EMA smoothing 0..1 (default 0.9)
  -refresh      TUI redraw interval (default 50ms)
```

### TUI dashboard (default)

```powershell
.\fnirsi-logger.exe
```

Press **Ctrl+C** to exit cleanly (restores the terminal).

### CSV logger

```powershell
.\fnirsi-logger.exe -csv > session.csv
```

### Space-separated text stream

```powershell
.\fnirsi-logger.exe -tui=false -verbose
```

### Output columns (logger mode)

| Column | Description |
|---|---|
| `timestamp` | Unix epoch seconds (ms resolution) |
| `sample_i` | Sample index within packet (0–3) |
| `voltage_V` | Bus voltage, V |
| `current_A` | Bus current, A |
| `dp_V` | USB D+ line voltage, V |
| `dn_V` | USB D- line voltage, V |
| `temp_C` | Device temperature (EMA-smoothed), °C |
| `power_W` | Instantaneous power = V × I, W |
| `energy_Ws` | Cumulative energy, Ws |
| `capacity_As` | Cumulative charge, As |

---

## Protocol notes

All packets are 64 bytes. The tool communicates via raw USB HID using the Windows
`SetupAPI` + `HID.dll` without any third-party library.

**Handshake** (sent once at startup):

```
AA 81 00×61 8E
AA 82 00×61 96
AA 83 00×61 9E   ← FNB58/FNB48S send AA 82 again here
```

**Refresh trigger** (every ~3 ms for FNB48/C1, every ~1 s for FNB58/FNB48S):

```
AA 83 00×61 9E
```

**Incoming data packet** (`0xAA 0x04 ...`):

```
Offset  Len  Description
0       1    0xAA vendor marker
1       1    0x04 packet type (data)
2       60   4 × 15-byte samples (little-endian):
               [0-3]   voltage  = uint32 / 100000  V
               [4-7]   current  = uint32 / 100000  A
               [8-9]   D+       = uint16 / 1000    V
               [10-11] D-       = uint16 / 1000    V
               [12]    unknown  (PD protocol flags?)
               [13-14] temp     = uint16 / 10      °C
62      1    semi-constant (purpose unknown)
63      1    CRC-8 (poly=0x39, init=0x42, covers bytes [1..62])
```

Protocol reverse-engineered from `UsbMeter.exe` (Qt, v0.0.7) and cross-referenced
with community Python implementations.

---

## License

MIT — see [LICENSE](LICENSE)
