// fnirsi-logger: Windows CLI data logger for FNIRSI USB power meters (FNB48, C1, FNB58, FNB48S).
// Pure Go — no CGo, no external C libraries required.
//
// Protocol reverse-engineered from UsbMeter.exe (Qt/CH375-based Windows app, v0.0.7).
// The device exposes a USB HID interface that sends 64-byte packets containing 4 samples
// each at 100 samples/second.
//
// Packet layout (64 bytes, little-endian):
//
//	[0]    0xaa  vendor marker
//	[1]    type  0x04 = data packet
//	[2..61] 4 × 15-byte samples:
//	          [0..3]   voltage   uint32 / 100000 → V
//	          [4..7]   current   uint32 / 100000 → A
//	          [8..9]   D+ volt   uint16 / 1000   → V
//	          [10..11] D- volt   uint16 / 1000   → V
//	          [12]     unknown (PD info)
//	          [13..14] tempC     uint16 / 10     → °C
//	[62]   semi-constant (unknown purpose)
//	[63]   CRC-8 (poly=0x39, init=0x42, covers bytes [1..62])
//
// Init sequence (sent once on connect):
//
//	\xaa\x81 + 61×\x00 + \x8e
//	\xaa\x82 + 61×\x00 + \x96
//	\xaa\x83 + 61×\x00 + \x9e   (FNB58/FNB48S: \x82 again)
//
// Refresh command (sent every ~3 ms to keep data flowing):
//
//	\xaa\x83 + 61×\x00 + \x9e
package main

import (
	"encoding/binary"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// USB device identifiers.
const (
	vidFNIRSI uint16 = 0x0483
	pidFNB48  uint16 = 0x003A
	pidC1     uint16 = 0x003B

	vidFNB58  uint16 = 0x2E3C
	pidFNB58  uint16 = 0x5558

	vidFNB48S uint16 = 0x2E3C
	pidFNB48S uint16 = 0x0049

	packetSize = 64
	sps        = 100 // samples per second (device fixed rate)
	dt         = 1.0 / sps
)

// -----------------------------------------------------------------------------
// Windows native HID via SetupAPI + HID.dll — no CGo required
// -----------------------------------------------------------------------------

// hidClassGUID is the well-known GUID for the HID device class.
// {4D1E55B2-F16F-11CF-88CB-001111000030}
var hidClassGUID = windows.GUID{
	Data1: 0x4D1E55B2,
	Data2: 0xF16F,
	Data3: 0x11CF,
	Data4: [8]byte{0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30},
}

const (
	digcfPresent         = 0x00000002
	digcfDeviceInterface = 0x00000010
	waitTimeout          = uint32(0x00000102) // WAIT_TIMEOUT from Win32
)

var (
	setupAPI = windows.NewLazySystemDLL("setupapi.dll")
	hidDLL   = windows.NewLazySystemDLL("hid.dll")

	procSetupDiGetClassDevs             = setupAPI.NewProc("SetupDiGetClassDevsW")
	procSetupDiEnumDeviceInterfaces     = setupAPI.NewProc("SetupDiEnumDeviceInterfaces")
	procSetupDiGetDeviceInterfaceDetail = setupAPI.NewProc("SetupDiGetDeviceInterfaceDetailW")
	procSetupDiDestroyDeviceInfoList    = setupAPI.NewProc("SetupDiDestroyDeviceInfoList")
	procHidDGetAttributes              = hidDLL.NewProc("HidD_GetAttributes")
	procHidDSetNumInputBuffers         = hidDLL.NewProc("HidD_SetNumInputBuffers")
)

// spDeviceInterfaceData mirrors WIN32 SP_DEVICE_INTERFACE_DATA.
type spDeviceInterfaceData struct {
	CbSize             uint32
	InterfaceClassGuid windows.GUID
	Flags              uint32
	Reserved           uintptr
}

// hiddAttributes mirrors WIN32 HIDD_ATTRIBUTES.
type hiddAttributes struct {
	Size          uint32
	VendorID      uint16
	ProductID     uint16
	VersionNumber uint16
}

// HIDDevice wraps a Windows HID handle with overlapped I/O helpers.
type HIDDevice struct {
	h windows.Handle
}

// openHIDDevice enumerates all HID devices and opens the first matching vid/pid.
func openHIDDevice(vid, pid uint16) (*HIDDevice, error) {
	hdev, _, errno := procSetupDiGetClassDevs.Call(
		uintptr(unsafe.Pointer(&hidClassGUID)),
		0, 0,
		digcfPresent|digcfDeviceInterface,
	)
	if hdev == ^uintptr(0) {
		return nil, fmt.Errorf("SetupDiGetClassDevs: %v", errno)
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hdev)

	for idx := uint32(0); ; idx++ {
		var iface spDeviceInterfaceData
		iface.CbSize = uint32(unsafe.Sizeof(iface))
		ret, _, _ := procSetupDiEnumDeviceInterfaces.Call(
			hdev, 0,
			uintptr(unsafe.Pointer(&hidClassGUID)),
			uintptr(idx),
			uintptr(unsafe.Pointer(&iface)),
		)
		if ret == 0 {
			break // no more interfaces
		}

		// First call: query required buffer size.
		var reqSize uint32
		procSetupDiGetDeviceInterfaceDetail.Call(
			hdev, uintptr(unsafe.Pointer(&iface)),
			0, 0,
			uintptr(unsafe.Pointer(&reqSize)), 0,
		)
		if reqSize == 0 {
			continue
		}

		// Second call: fill the detail buffer.
		// cbSize of the fixed header = 8 on 64-bit, 6 on 32-bit.
		detail := make([]byte, reqSize)
		hdrSize := uint32(8)
		if unsafe.Sizeof(uintptr(0)) == 4 {
			hdrSize = 6
		}
		*(*uint32)(unsafe.Pointer(&detail[0])) = hdrSize
		ret, _, _ = procSetupDiGetDeviceInterfaceDetail.Call(
			hdev, uintptr(unsafe.Pointer(&iface)),
			uintptr(unsafe.Pointer(&detail[0])), uintptr(reqSize),
			uintptr(unsafe.Pointer(&reqSize)), 0,
		)
		if ret == 0 {
			continue
		}

		// DevicePath is a null-terminated UTF-16 string starting at byte 4.
		pathPtr := (*uint16)(unsafe.Pointer(&detail[4]))
		path := windows.UTF16PtrToString(pathPtr)
		pathW, err := windows.UTF16PtrFromString(path)
		if err != nil {
			continue
		}

		// Open with overlapped flag for timeout support.
		h, err := windows.CreateFile(
			pathW,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED, 0,
		)
		if err != nil {
			continue
		}

		// Check VID/PID.
		var attrs hiddAttributes
		attrs.Size = uint32(unsafe.Sizeof(attrs))
		r, _, _ := procHidDGetAttributes.Call(uintptr(h), uintptr(unsafe.Pointer(&attrs)))
		if r == 0 || attrs.VendorID != vid || attrs.ProductID != pid {
			windows.CloseHandle(h)
			continue
		}

		// Increase input report buffer to reduce packet loss under load.
		procHidDSetNumInputBuffers.Call(uintptr(h), 512)
		return &HIDDevice{h: h}, nil
	}
	return nil, fmt.Errorf("device VID=0x%04X PID=0x%04X not found", vid, pid)
}

func (d *HIDDevice) Close() {
	windows.CloseHandle(d.h)
}

// Write sends a HID output report (data[0] = report ID, 0x00 for unnamed reports).
func (d *HIDDevice) Write(data []byte) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateEvent: %w", err)
	}
	defer windows.CloseHandle(ev)

	ov := &windows.Overlapped{HEvent: ev}
	var n uint32
	err = windows.WriteFile(d.h, data, &n, ov)
	if err != nil && err != windows.ERROR_IO_PENDING {
		return 0, fmt.Errorf("WriteFile: %w", err)
	}
	res, werr := windows.WaitForSingleObject(ev, 5000)
	if werr != nil {
		return 0, werr
	}
	if res == waitTimeout {
		windows.CancelIoEx(d.h, ov)
		windows.WaitForSingleObject(ev, windows.INFINITE)
		return 0, fmt.Errorf("write timeout")
	}
	if err = windows.GetOverlappedResult(d.h, ov, &n, false); err != nil {
		return 0, fmt.Errorf("GetOverlappedResult(write): %w", err)
	}
	return int(n), nil
}

// ReadWithTimeout reads a HID input report, blocking up to timeoutMs milliseconds.
func (d *HIDDevice) ReadWithTimeout(buf []byte, timeoutMs int) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateEvent: %w", err)
	}
	defer windows.CloseHandle(ev)

	// Heap-allocate Overlapped: it must outlive any OS reference.
	ov := &windows.Overlapped{HEvent: ev}
	var n uint32
	err = windows.ReadFile(d.h, buf, &n, ov)
	if err != nil && err != windows.ERROR_IO_PENDING {
		return 0, fmt.Errorf("ReadFile: %w", err)
	}
	res, werr := windows.WaitForSingleObject(ev, uint32(timeoutMs))
	if werr != nil {
		return 0, werr
	}
	if res == waitTimeout {
		windows.CancelIoEx(d.h, ov)
		windows.WaitForSingleObject(ev, windows.INFINITE) // wait for cancellation
		return 0, fmt.Errorf("read timeout")
	}
	if err = windows.GetOverlappedResult(d.h, ov, &n, false); err != nil {
		return 0, fmt.Errorf("GetOverlappedResult(read): %w", err)
	}
	return int(n), nil
}

// -----------------------------------------------------------------------------
// CRC-8
// Parameters from reverse engineering: poly=0x39, init=0x42,
// refin=false, refout=false, xorout=0x00
// -----------------------------------------------------------------------------

func crc8(data []byte) byte {
	crc := byte(0x42)
	for _, b := range data {
		crc ^= b
		for i := 0; i < 8; i++ {
			if crc&0x80 != 0 {
				crc = (crc << 1) ^ 0x39
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// -----------------------------------------------------------------------------
// HID packet building
// -----------------------------------------------------------------------------

// buildPacket returns a 65-byte slice: [reportID=0x00][0xaa][cmd][0x00…0x00][checksum].
// The extra leading 0x00 is the HID report ID required by the hidapi write call.
func buildPacket(cmd, checksum byte) []byte {
	pkt := make([]byte, packetSize+1) // +1 for HID report ID
	pkt[0] = 0x00                     // HID report ID (unnamed report)
	pkt[1] = 0xaa                     // vendor marker
	pkt[2] = cmd
	// bytes 3..63 are already zero
	pkt[packetSize] = checksum
	return pkt
}

// -----------------------------------------------------------------------------
// Data types
// -----------------------------------------------------------------------------

// Sample holds one decoded measurement snapshot.
type Sample struct {
	Voltage float64 // volts
	Current float64 // amps
	DP      float64 // D+ line voltage, volts
	DN      float64 // D- line voltage, volts
	TempC   float64 // temperature, °C
}

// Accumulator tracks running totals and smoothed temperature.
type Accumulator struct {
	Energy   float64 // watt-seconds (Ws)
	Capacity float64 // amp-seconds (As)
	TempEMA  float64 // exponential moving average of temperature
	alpha    float64 // EMA factor (0 = no smoothing, 1 = never update)
	hasTemp  bool
}

func newAccumulator(alpha float64) *Accumulator {
	return &Accumulator{alpha: alpha}
}

func (a *Accumulator) update(s Sample) {
	a.Energy += s.Voltage * s.Current * dt
	a.Capacity += s.Current * dt
	if !a.hasTemp {
		a.TempEMA = s.TempC
		a.hasTemp = true
	} else {
		a.TempEMA = s.TempC*(1.0-a.alpha) + a.TempEMA*a.alpha
	}
}

// -----------------------------------------------------------------------------
// Packet parsing
// -----------------------------------------------------------------------------

// normalizePacket strips an optional HID report-ID prefix byte (0x00) that some
// platforms prepend to the read buffer, returning a slice starting at 0xaa.
func normalizePacket(buf []byte, n int) []byte {
	data := buf[:n]
	if len(data) >= 2 && data[0] == 0x00 && data[1] == 0xaa {
		data = data[1:]
	}
	return data
}

// parseDataPacket decodes 4 samples from a 64-byte data packet.
// Returns nil when the packet is not a valid type-0x04 data packet.
func parseDataPacket(data []byte, verifyCRC bool) []Sample {
	if len(data) < packetSize {
		return nil
	}
	if data[0] != 0xaa {
		return nil
	}
	if data[1] != 0x04 {
		return nil // e.g. type 0x03 (device info/ack), silently ignored
	}
	if verifyCRC {
		expected := crc8(data[1 : packetSize-1])
		got := data[packetSize-1]
		if got != expected {
			log.Printf("CRC mismatch: expected 0x%02x got 0x%02x — dropping packet", expected, got)
			return nil
		}
	}

	samples := make([]Sample, 4)
	for i := 0; i < 4; i++ {
		off := 2 + 15*i
		samples[i] = Sample{
			Voltage: float64(binary.LittleEndian.Uint32(data[off:off+4])) / 100_000.0,
			Current: float64(binary.LittleEndian.Uint32(data[off+4:off+8])) / 100_000.0,
			DP:      float64(binary.LittleEndian.Uint16(data[off+8:off+10])) / 1_000.0,
			DN:      float64(binary.LittleEndian.Uint16(data[off+10:off+12])) / 1_000.0,
			// data[off+12] = unknown byte (possibly PD protocol flags)
			TempC: float64(binary.LittleEndian.Uint16(data[off+13:off+15])) / 10.0,
		}
	}
	return samples
}

// -----------------------------------------------------------------------------
// Output helpers
// -----------------------------------------------------------------------------

var columnHeaders = []string{
	"timestamp", "sample_i",
	"voltage_V", "current_A",
	"dp_V", "dn_V",
	"temp_C", "power_W",
	"energy_Ws", "capacity_As",
}

type printer struct {
	csv *csv.Writer
}

func newPrinter(useCSV bool) *printer {
	p := &printer{}
	if useCSV {
		p.csv = csv.NewWriter(os.Stdout)
	}
	return p
}

func (p *printer) printHeader() {
	if p.csv != nil {
		_ = p.csv.Write(columnHeaders)
		p.csv.Flush()
	} else {
		for i, h := range columnHeaders {
			if i > 0 {
				fmt.Print(" ")
			}
			fmt.Print(h)
		}
		fmt.Println()
	}
}

func (p *printer) printRow(ts float64, idx int, s Sample, acc *Accumulator) {
	power := s.Voltage * s.Current
	if p.csv != nil {
		_ = p.csv.Write([]string{
			fmt.Sprintf("%.3f", ts),
			strconv.Itoa(idx),
			fmt.Sprintf("%.5f", s.Voltage),
			fmt.Sprintf("%.5f", s.Current),
			fmt.Sprintf("%.3f", s.DP),
			fmt.Sprintf("%.3f", s.DN),
			fmt.Sprintf("%.3f", acc.TempEMA),
			fmt.Sprintf("%.5f", power),
			fmt.Sprintf("%.6f", acc.Energy),
			fmt.Sprintf("%.6f", acc.Capacity),
		})
		p.csv.Flush()
	} else {
		fmt.Printf("%.3f %d %.5f %.5f %.3f %.3f %.3f %.5f %.6f %.6f\n",
			ts, idx,
			s.Voltage, s.Current,
			s.DP, s.DN,
			acc.TempEMA,
			power,
			acc.Energy, acc.Capacity,
		)
	}
}

// -----------------------------------------------------------------------------
// Main
// -----------------------------------------------------------------------------

func main() {
	flagVerbose  := flag.Bool("verbose", false, "log extra info to stderr")
	flagCRC      := flag.Bool("crc", true, "verify CRC on every incoming packet")
	flagAlpha    := flag.Float64("alpha", 0.9, "temperature EMA smoothing factor [0..1]; 0 = raw, 1 = frozen")
	flagCSV      := flag.Bool("csv", false, "output in CSV format (default: space-separated)")
	flagNoHeader := flag.Bool("no-header", false, "suppress column header line")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: fnirsi-logger [options]\n\nOptions:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Supported devices:
  FNIRSI FNB48   VID=0x0483 PID=0x003A
  FNIRSI C1      VID=0x0483 PID=0x003B
  FNIRSI FNB58   VID=0x2E3C PID=0x5558
  FNIRSI FNB48S  VID=0x2E3C PID=0x0049
`)
	}
	flag.Parse()

	// --- Device discovery ------------------------------------------------

	type candidate struct {
		vid, pid uint16
		isFNB58  bool // FNB58 / FNB48S need a slightly different init sequence
		name     string
	}
	candidates := []candidate{
		{vidFNIRSI, pidFNB48, false, "FNIRSI FNB48"},
		{vidFNIRSI, pidC1, false, "FNIRSI C1"},
		{vidFNB58, pidFNB58, true, "FNIRSI FNB58"},
		{vidFNB48S, pidFNB48S, true, "FNIRSI FNB48S"},
	}

	var dev *HIDDevice
	var isFNB58 bool

	for _, c := range candidates {
		d, err := openHIDDevice(c.vid, c.pid)
		if err == nil {
			dev = d
			isFNB58 = c.isFNB58
			if *flagVerbose {
				log.Printf("found %s (VID=0x%04X PID=0x%04X)", c.name, c.vid, c.pid)
			}
			break
		}
	}
	if dev == nil {
		log.Fatal("no supported FNIRSI device found — is it connected and powered on?")
	}
	defer dev.Close()

	// --- Initialization sequence -----------------------------------------
	// The init handshake tells the meter to start streaming data.

	send := func(label string, pkt []byte) {
		if _, err := dev.Write(pkt); err != nil {
			log.Fatalf("init write (%s): %v", label, err)
		}
	}
	send("0x81", buildPacket(0x81, 0x8e))
	send("0x82", buildPacket(0x82, 0x96))
	if isFNB58 {
		send("0x82 (FNB58)", buildPacket(0x82, 0x96))
	} else {
		send("0x83", buildPacket(0x83, 0x9e))
	}

	// --- Main read loop --------------------------------------------------

	// Refresh packet keeps data streaming; must be sent periodically.
	refreshPkt := buildPacket(0x83, 0x9e)
	refreshInterval := 3 * time.Millisecond
	if isFNB58 {
		refreshInterval = time.Second
	}
	nextRefresh := time.Now().Add(refreshInterval)

	acc := newAccumulator(*flagAlpha)
	p := newPrinter(*flagCSV)
	if !*flagNoHeader {
		p.printHeader()
	}

	buf := make([]byte, packetSize+1)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

loop:
	for {
		select {
		case <-sigCh:
			break loop
		default:
		}

		n, err := dev.ReadWithTimeout(buf, 5000)
		if err != nil {
			if *flagVerbose {
				log.Printf("read: %v", err)
			}
			continue
		}
		if n == 0 {
			continue
		}

		data := normalizePacket(buf, n)
		samples := parseDataPacket(data, *flagCRC)
		if samples == nil {
			continue
		}

		// Each packet contains 4 evenly-spaced samples.
		// Timestamps are back-calculated from now.
		t0 := time.Now().Add(-time.Duration(4 * dt * float64(time.Second)))
		for i, s := range samples {
			acc.update(s)
			ts := float64(t0.Add(time.Duration(float64(i)*dt*float64(time.Second))).UnixNano()) / 1e9
			p.printRow(ts, i, s, acc)
		}

		if time.Now().After(nextRefresh) {
			nextRefresh = time.Now().Add(refreshInterval)
			if _, err := dev.Write(refreshPkt); err != nil && *flagVerbose {
				log.Printf("refresh write: %v", err)
			}
		}
	}

	if *flagVerbose {
		log.Printf("session totals — energy: %.4f Ws (%.6f Wh)  capacity: %.4f As (%.6f Ah)",
			acc.Energy, acc.Energy/3600,
			acc.Capacity, acc.Capacity/3600,
		)
	}
}
