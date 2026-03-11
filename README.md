# fnirsi-logger

A minimal Go CLI data logger for FNIRSI USB power meters, reverse-engineered from
the official `UsbMeter.exe` Windows application (v0.0.7).

Supported devices: **FNIRSI FNB48, FNB48S, FNB58, C1**

## How it works

The meter streams 64-byte HID packets at 100 samples/second. Each packet contains
4 back-to-back measurement samples (voltage, current, D+/D-, temperature) plus a
CRC-8 checksum. This tool opens the HID device, sends the three-packet initialization
handshake, then reads and decodes the stream indefinitely.

## Output columns

Space-separated (default) or CSV (`-csv`):

```
timestamp   sample_i   voltage_V   current_A   dp_V   dn_V   temp_C   power_W   energy_Ws   capacity_As
```

| Column        | Description                               |
|---------------|-------------------------------------------|
| timestamp     | Unix epoch seconds (ms resolution)        |
| sample_i      | Sample index within packet (0–3)          |
| voltage_V     | Bus voltage in volts                      |
| current_A     | Bus current in amps                       |
| dp_V          | USB D+ line voltage                       |
| dn_V          | USB D- line voltage                       |
| temp_C        | Device temperature (EMA-smoothed), °C     |
| power_W       | Instantaneous power = V × I              |
| energy_Ws     | Cumulative energy in watt-seconds         |
| capacity_As   | Cumulative charge in amp-seconds          |

## Prerequisites

### Go toolchain

Go 1.21 or later — https://go.dev/dl/

### C compiler (required for CGo / go-hid)

`github.com/sstallion/go-hid` wraps the C `hidapi` library via CGo.

**Windows:** Install [MSYS2](https://www.msys2.org/) then run:

```
pacman -S mingw-w64-ucrt-x86_64-gcc
```

Add `C:\msys64\ucrt64\bin` to your `PATH` and set `CC=gcc` before building.

**Linux:**

```
sudo apt install libhidapi-dev   # Debian/Ubuntu
sudo dnf install hidapi-devel    # Fedora
```

**macOS:**

```
brew install hidapi
```

### Linux udev rule (Linux only)

Allow non-root access to the device:

```
echo 'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="0483", MODE="0666"' \
    | sudo tee /etc/udev/rules.d/99-fnirsi.rules
echo 'SUBSYSTEM=="hidraw", ATTRS{idVendor}=="2e3c", MODE="0666"' \
    | sudo tee -a /etc/udev/rules.d/99-fnirsi.rules
sudo udevadm control --reload-rules && sudo udevadm trigger
```

## Build

```sh
cd fnirsi-go
go mod tidy          # downloads go-hid and generates go.sum
go build -o fnirsi-logger .
```

On Windows with MSYS2 MinGW shell:

```sh
CGO_ENABLED=1 CC=gcc go build -o fnirsi-logger.exe .
```

## Usage

```
fnirsi-logger [options]

Options:
  -crc         verify CRC on every incoming packet (default true)
  -alpha       temperature EMA smoothing factor 0..1 (default 0.9)
  -csv         output CSV instead of space-separated text
  -no-header   suppress the column header line
  -verbose     log device info and errors to stderr
```

### Examples

Stream to terminal:
```
./fnirsi-logger -verbose
```

Capture to CSV file:
```
./fnirsi-logger -csv > session.csv
```

Pipe to gnuplot for live voltage plot:
```
./fnirsi-logger -no-header | awk '{print $1, $3}' | gnuplot -persist -e "plot '-' with lines"
```

Press **Ctrl+C** to stop. With `-verbose`, session energy and capacity totals are
printed to stderr on exit.

## Protocol notes

Handshake (sent once at startup, 64-byte packets each):

```
AA 81 00*61 8E
AA 82 00*61 96
AA 83 00*61 9E   (FNB58/FNB48S send AA 82 again instead)
```

Refresh trigger (resent every ~3 ms to keep the data stream alive):

```
AA 83 00*61 9E
```

Incoming data packet structure:

```
Offset  Len  Description
0       1    0xAA vendor marker
1       1    0x04 packet type (data)
2       60   4 × 15-byte samples (little-endian):
               [0-3]   voltage  = uint32 / 100000 V
               [4-7]   current  = uint32 / 100000 A
               [8-9]   D+ volt  = uint16 / 1000 V
               [10-11] D- volt  = uint16 / 1000 V
               [12]    unknown  (PD protocol flags?)
               [13-14] temp     = uint16 / 10 °C
62      1    semi-constant (purpose unknown)
63      1    CRC-8 (poly=0x39, init=0x42, covers bytes [1..62])
```
