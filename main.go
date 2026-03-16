// fnirsi-logger: Windows CLI data logger / TUI dashboard for FNIRSI USB power meters.
// Supports FNB48, FNB48S, FNB58, C1. Pure Go — no CGo required.
//
// Protocol reverse-engineered from UsbMeter.exe (Qt v0.0.7).
//
// Modes:
//   -tui     beautiful full-screen live dashboard (default)
//   -csv     stream CSV to stdout
//   (none)   stream space-separated rows to stdout
//
// USB packet layout (64 bytes, little-endian):
//   [0]    0xaa  vendor marker
//   [1]    0x04  data packet type
//   [2..61] 4 × 15-byte samples
//              [0-3]   voltage  uint32/100000 V
//              [4-7]   current  uint32/100000 A
//              [8-9]   D+       uint16/1000   V
//              [10-11] D-       uint16/1000   V
//              [12]    unknown (PD flags)
//              [13-14] temp     uint16/10     °C
//   [62]   semi-constant
//   [63]   CRC-8 (poly=0x39 init=0x42, bytes 1..62)
package main

import (
	"encoding/binary"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ─── USB identifiers ─────────────────────────────────────────────────────────

const (
	vidFNIRSI uint16 = 0x0483
	pidFNB48  uint16 = 0x003A
	pidC1     uint16 = 0x003B
	vidFNB58  uint16 = 0x2E3C
	pidFNB58  uint16 = 0x5558
	vidFNB48S uint16 = 0x2E3C
	pidFNB48S uint16 = 0x0049

	packetSize = 64
	sps        = 100
	dt         = 1.0 / sps
)

// ─── Windows HID (pure Go — SetupAPI + HID.dll) ───────────────────────────────

var hidClassGUID = windows.GUID{
	Data1: 0x4D1E55B2, Data2: 0xF16F, Data3: 0x11CF,
	Data4: [8]byte{0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30},
}

const (
	digcfPresent         = 0x00000002
	digcfDeviceInterface = 0x00000010
	waitTimeout          = uint32(0x00000102)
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

type spDeviceInterfaceData struct {
	CbSize             uint32
	InterfaceClassGuid windows.GUID
	Flags              uint32
	Reserved           uintptr
}

type hiddAttributes struct {
	Size          uint32
	VendorID      uint16
	ProductID     uint16
	VersionNumber uint16
}

type HIDDevice struct{ h windows.Handle }

func openHIDDevice(vid, pid uint16) (*HIDDevice, error) {
	hdev, _, errno := procSetupDiGetClassDevs.Call(
		uintptr(unsafe.Pointer(&hidClassGUID)), 0, 0, digcfPresent|digcfDeviceInterface,
	)
	if hdev == ^uintptr(0) {
		return nil, fmt.Errorf("SetupDiGetClassDevs: %v", errno)
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hdev)

	for idx := uint32(0); ; idx++ {
		var iface spDeviceInterfaceData
		iface.CbSize = uint32(unsafe.Sizeof(iface))
		ret, _, _ := procSetupDiEnumDeviceInterfaces.Call(
			hdev, 0, uintptr(unsafe.Pointer(&hidClassGUID)),
			uintptr(idx), uintptr(unsafe.Pointer(&iface)),
		)
		if ret == 0 {
			break
		}
		var reqSize uint32
		procSetupDiGetDeviceInterfaceDetail.Call(
			hdev, uintptr(unsafe.Pointer(&iface)),
			0, 0, uintptr(unsafe.Pointer(&reqSize)), 0,
		)
		if reqSize == 0 {
			continue
		}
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
		pathPtr := (*uint16)(unsafe.Pointer(&detail[4]))
		path := windows.UTF16PtrToString(pathPtr)
		pathW, err := windows.UTF16PtrFromString(path)
		if err != nil {
			continue
		}
		h, err := windows.CreateFile(
			pathW,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0,
		)
		if err != nil {
			continue
		}
		var attrs hiddAttributes
		attrs.Size = uint32(unsafe.Sizeof(attrs))
		r, _, _ := procHidDGetAttributes.Call(uintptr(h), uintptr(unsafe.Pointer(&attrs)))
		if r == 0 || attrs.VendorID != vid || attrs.ProductID != pid {
			windows.CloseHandle(h)
			continue
		}
		procHidDSetNumInputBuffers.Call(uintptr(h), 512)
		return &HIDDevice{h: h}, nil
	}
	return nil, fmt.Errorf("VID=0x%04X PID=0x%04X not found", vid, pid)
}

func (d *HIDDevice) Close() { windows.CloseHandle(d.h) }

func (d *HIDDevice) Write(data []byte) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	var n uint32
	err = windows.WriteFile(d.h, data, &n, ov)
	if err != nil && err != windows.ERROR_IO_PENDING {
		return 0, err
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
		return 0, err
	}
	return int(n), nil
}

func (d *HIDDevice) ReadWithTimeout(buf []byte, ms int) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	var n uint32
	err = windows.ReadFile(d.h, buf, &n, ov)
	if err != nil && err != windows.ERROR_IO_PENDING {
		return 0, err
	}
	res, werr := windows.WaitForSingleObject(ev, uint32(ms))
	if werr != nil {
		return 0, werr
	}
	if res == waitTimeout {
		windows.CancelIoEx(d.h, ov)
		windows.WaitForSingleObject(ev, windows.INFINITE)
		return 0, fmt.Errorf("read timeout")
	}
	if err = windows.GetOverlappedResult(d.h, ov, &n, false); err != nil {
		return 0, err
	}
	return int(n), nil
}

// ─── Protocol ────────────────────────────────────────────────────────────────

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

func buildPacket(cmd, checksum byte) []byte {
	pkt := make([]byte, packetSize+1)
	pkt[0] = 0x00
	pkt[1] = 0xaa
	pkt[2] = cmd
	pkt[packetSize] = checksum
	return pkt
}

// ─── Data model ──────────────────────────────────────────────────────────────

// Sample is one decoded measurement point.
type Sample struct {
	Voltage float64
	Current float64
	DP      float64
	DN      float64
	TempC   float64
}

// Stats tracks live, min, max, avg for a single scalar series.
type Stats struct {
	cur, min, max, sum float64
	count              int64
	init               bool
}

func (s *Stats) Push(v float64) {
	s.cur = v
	s.sum += v
	s.count++
	if !s.init {
		s.min, s.max, s.init = v, v, true
	} else {
		if v < s.min {
			s.min = v
		}
		if v > s.max {
			s.max = v
		}
	}
}

func (s *Stats) Avg() float64 {
	if s.count == 0 {
		return 0
	}
	return s.sum / float64(s.count)
}

// RingBuffer is a fixed-width FIFO of float64 for sparkline charts.
type RingBuffer struct {
	data []float64
	head int
	full bool
}

func newRing(cap int) *RingBuffer { return &RingBuffer{data: make([]float64, cap)} }

func (r *RingBuffer) Push(v float64) {
	r.data[r.head] = v
	r.head = (r.head + 1) % len(r.data)
	if r.head == 0 {
		r.full = true
	}
}

// Slice returns values in chronological order.
func (r *RingBuffer) Slice() []float64 {
	if !r.full {
		return r.data[:r.head]
	}
	out := make([]float64, len(r.data))
	copy(out, r.data[r.head:])
	copy(out[len(r.data)-r.head:], r.data[:r.head])
	return out
}

// State holds all live data shared between the USB goroutine and the renderer.
type State struct {
	mu sync.Mutex

	DeviceName string
	StartTime  time.Time
	SampleRate int // measured samples/sec

	V, I, P, DP, DN, T Stats

	Energy   float64 // Ws
	Capacity float64 // As

	TempEMA float64
	alpha   float64
	hasTemp bool

	RingV, RingI, RingP, RingT *RingBuffer

	Packets    int64
	CRCErrors  int64
	SamplesCnt int64

	Latest Sample
}

func newState(alpha float64, ringW int) *State {
	return &State{
		alpha:     alpha,
		StartTime: time.Now(),
		RingV:     newRing(ringW),
		RingI:     newRing(ringW),
		RingP:     newRing(ringW),
		RingT:     newRing(ringW),
	}
}

func (st *State) Push(s Sample) {
	st.mu.Lock()
	defer st.mu.Unlock()

	st.Latest = s
	st.V.Push(s.Voltage)
	st.I.Push(s.Current)
	pwr := s.Voltage * s.Current
	st.P.Push(pwr)
	st.DP.Push(s.DP)
	st.DN.Push(s.DN)
	st.T.Push(s.TempC)

	st.Energy += pwr * dt
	st.Capacity += s.Current * dt
	st.SamplesCnt++

	if !st.hasTemp {
		st.TempEMA, st.hasTemp = s.TempC, true
	} else {
		st.TempEMA = s.TempC*(1-st.alpha) + st.TempEMA*st.alpha
	}

	st.RingV.Push(s.Voltage)
	st.RingI.Push(s.Current)
	st.RingP.Push(pwr)
	st.RingT.Push(st.TempEMA)
}

// ─── Packet parsing ───────────────────────────────────────────────────────────

func normalizePacket(buf []byte, n int) []byte {
	d := buf[:n]
	if len(d) >= 2 && d[0] == 0x00 && d[1] == 0xaa {
		return d[1:]
	}
	return d
}

func parseDataPacket(data []byte) []Sample {
	if len(data) < packetSize || data[0] != 0xaa || data[1] != 0x04 {
		return nil
	}
	samples := make([]Sample, 4)
	for i := 0; i < 4; i++ {
		o := 2 + 15*i
		samples[i] = Sample{
			Voltage: float64(binary.LittleEndian.Uint32(data[o:o+4])) / 100_000,
			Current: float64(binary.LittleEndian.Uint32(data[o+4:o+8])) / 100_000,
			DP:      float64(binary.LittleEndian.Uint16(data[o+8:o+10])) / 1_000,
			DN:      float64(binary.LittleEndian.Uint16(data[o+10:o+12])) / 1_000,
			TempC:   float64(binary.LittleEndian.Uint16(data[o+13:o+15])) / 10,
		}
	}
	return samples
}

// ─── USB stream loop ─────────────────────────────────────────────────────────

// SampleEvent carries a decoded sample plus metadata for the logger mode.
type SampleEvent struct {
	Ts  float64
	Idx int
	S   Sample
	St  *State
}

// runStream opens the device, sends init, then calls onSample for every sample
// until the done channel is closed. Returns with a non-nil error on USB failure.
func runStream(dev *HIDDevice, isFNB58 bool, verifyCRC bool, st *State,
	done <-chan struct{}, onSample func(SampleEvent)) error {

	send := func(pkt []byte) error {
		_, err := dev.Write(pkt)
		return err
	}
	if err := send(buildPacket(0x81, 0x8e)); err != nil {
		return err
	}
	if err := send(buildPacket(0x82, 0x96)); err != nil {
		return err
	}
	if isFNB58 {
		if err := send(buildPacket(0x82, 0x96)); err != nil {
			return err
		}
	} else {
		if err := send(buildPacket(0x83, 0x9e)); err != nil {
			return err
		}
	}

	refreshPkt := buildPacket(0x83, 0x9e)
	refreshInterval := 3 * time.Millisecond
	if isFNB58 {
		refreshInterval = time.Second
	}
	nextRefresh := time.Now().Add(refreshInterval)

	buf := make([]byte, packetSize+1)

	// Measure actual sample rate over rolling 1-second window.
	var rateCount int
	rateReset := time.Now()

	for {
		select {
		case <-done:
			return nil
		default:
		}

		n, err := dev.ReadWithTimeout(buf, 5000)
		if err != nil {
			// On timeout keep looping (device may have nothing to send momentarily).
			continue
		}
		if n == 0 {
			continue
		}

		data := normalizePacket(buf, n)
		if len(data) < packetSize || data[0] != 0xaa || data[1] != 0x04 {
			continue
		}

		if verifyCRC {
			expected := crc8(data[1 : packetSize-1])
			if data[packetSize-1] != expected {
				st.mu.Lock()
				st.CRCErrors++
				st.mu.Unlock()
				continue
			}
		}

		samples := parseDataPacket(data)
		if samples == nil {
			continue
		}

		st.mu.Lock()
		st.Packets++
		st.mu.Unlock()

		t0 := time.Now().Add(-time.Duration(4 * dt * float64(time.Second)))
		for i, s := range samples {
			st.Push(s)
			ts := float64(t0.Add(time.Duration(float64(i)*dt*float64(time.Second))).UnixNano()) / 1e9
			onSample(SampleEvent{Ts: ts, Idx: i, S: s, St: st})
			rateCount++
		}

		// Update measured sample rate.
		if elapsed := time.Since(rateReset).Seconds(); elapsed >= 1.0 {
			st.mu.Lock()
			st.SampleRate = int(float64(rateCount) / elapsed)
			st.mu.Unlock()
			rateCount = 0
			rateReset = time.Now()
		}

		if time.Now().After(nextRefresh) {
			nextRefresh = time.Now().Add(refreshInterval)
			dev.Write(refreshPkt) //nolint:errcheck
		}
	}
}

// ─── TUI renderer ────────────────────────────────────────────────────────────

const (
	// ANSI colour/style helpers
	reset     = "\033[0m"
	bold      = "\033[1m"
	dim       = "\033[2m"
	clrScreen = "\033[2J\033[H"
	hideCur   = "\033[?25l"
	showCur   = "\033[?25h"
	altOn     = "\033[?1049h"
	altOff    = "\033[?1049l"

	cBlue    = "\033[38;5;39m"
	cGreen   = "\033[38;5;46m"
	cYellow  = "\033[38;5;220m"
	cRed     = "\033[38;5;196m"
	cCyan    = "\033[38;5;51m"
	cMagenta = "\033[38;5;201m"
	cOrange  = "\033[38;5;214m"
	cGray    = "\033[38;5;245m"
	cWhite   = "\033[38;5;255m"

	bgPanel = "\033[48;5;234m" // dark grey panel bg
	bgTitle = "\033[48;5;17m"  // dark blue title bg
)

var sparkChars = []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

func sparkline(vals []float64, width int) string {
	if len(vals) == 0 {
		return strings.Repeat(" ", width)
	}
	mn, mx := vals[0], vals[0]
	for _, v := range vals {
		if v < mn {
			mn = v
		}
		if v > mx {
			mx = v
		}
	}
	rng := mx - mn
	if rng == 0 {
		rng = 1
	}
	// Use last `width` values.
	if len(vals) > width {
		vals = vals[len(vals)-width:]
	}
	sb := &strings.Builder{}
	for _, v := range vals {
		idx := int((v - mn) / rng * float64(len(sparkChars)-1))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sparkChars) {
			idx = len(sparkChars) - 1
		}
		sb.WriteRune(sparkChars[idx])
	}
	// Pad left if shorter than width.
	pad := width - len(vals)
	if pad > 0 {
		return strings.Repeat(" ", pad) + sb.String()
	}
	return sb.String()
}

// move positions the cursor (1-based row, col).
func move(row, col int) string { return fmt.Sprintf("\033[%d;%dH", row, col) }

// box draws a Unicode border box.
func box(row, col, h, w int, title, colour string) string {
	sb := &strings.Builder{}
	// top border
	topLine := "╭" + "─" + title + strings.Repeat("─", w-2-len([]rune(title))-1) + "╮"
	sb.WriteString(move(row, col) + colour + bold + topLine + reset)
	for r := 1; r < h-1; r++ {
		sb.WriteString(move(row+r, col) + colour + "│" + reset + strings.Repeat(" ", w-2) + colour + "│" + reset)
	}
	sb.WriteString(move(row+h-1, col) + colour + "╰" + strings.Repeat("─", w-2) + "╯" + reset)
	return sb.String()
}

// hl returns a value highlighted in a colour based on thresholds (red if > warn).
func hl(v, warn float64, colour, warnColour, fmt_ string) string {
	s := fmt.Sprintf(fmt_, v)
	if v > warn {
		return warnColour + bold + s + reset
	}
	return colour + bold + s + reset
}

// statsRow formats cur/min/avg/max for one metric.
func statsRow(label, unit string, s Stats, colour string, fmtStr string) string {
	fv := func(v float64) string { return fmt.Sprintf(fmtStr, v) }
	return fmt.Sprintf("%s%-11s%s %s%s%s  %s%s%s  %s%s%s  %s%s%s %s%s%s",
		cGray, label, reset,
		colour+bold, fv(s.cur), reset,
		cGray+dim, fv(s.min), reset,
		cGray+dim, fv(s.Avg()), reset,
		cGray+dim, fv(s.max), reset,
		cGray, unit, reset,
	)
}

func renderTUI(st *State, termW, termH int) string {
	st.mu.Lock()
	defer st.mu.Unlock()

	sb := &strings.Builder{}
	sb.WriteString(clrScreen)

	elapsed := time.Since(st.StartTime)
	h, m, sec := int(elapsed.Hours()), int(elapsed.Minutes())%60, int(elapsed.Seconds())%60

	// ── Title bar ────────────────────────────────────────────────────────────
	title := fmt.Sprintf(" ⚡ FNIRSI USB Meter  %s  %s  %02d:%02d:%02d  %s %dSPS %s",
		bold+cYellow+st.DeviceName+reset+bgTitle,
		cGray,
		h, m, sec,
		cGreen, st.SampleRate, reset+bgTitle,
	)
	sb.WriteString(move(1, 1) + bgTitle + bold + cWhite)
	line := fmt.Sprintf("%-*s", termW, title)
	sb.WriteString(line + reset)

	// Layout constants
	leftW := termW/2 - 1
	rightW := termW - leftW - 1
	const chartH = 5

	// ── Big live values (top-left) ────────────────────────────────────────────
	bRow, bCol := 2, 1
	sb.WriteString(box(bRow, bCol, 10, leftW, " Live Readings ", cBlue))

	v := st.Latest.Voltage
	i := st.Latest.Current
	pwr := v * i

	vColour := cGreen
	if v > 20 {
		vColour = cRed
	} else if v > 5 {
		vColour = cYellow
	}
	iColour := cCyan
	if i > 3 {
		iColour = cRed
	} else if i > 1 {
		iColour = cYellow
	}
	pColour := cMagenta
	if pwr > 60 {
		pColour = cRed
	} else if pwr > 18 {
		pColour = cYellow
	}

	bigFmt := func(label, valStr, unit, colour string, row int) {
		sb.WriteString(move(bRow+row, bCol+2))
		sb.WriteString(fmt.Sprintf("%s%-9s%s %s%s%s %s%s%s",
			cGray, label, reset,
			colour+bold, valStr, reset,
			dim+cGray, unit, reset,
		))
	}
	bigFmt("Voltage:", fmt.Sprintf("%8.5f", v), "V", vColour, 1)
	bigFmt("Current:", fmt.Sprintf("%8.5f", i), "A", iColour, 2)
	bigFmt("Power:  ", fmt.Sprintf("%8.5f", pwr), "W", pColour, 3)
	bigFmt("D+ :    ", fmt.Sprintf("%8.3f", st.Latest.DP), "V", cOrange, 4)
	bigFmt("D- :    ", fmt.Sprintf("%8.3f", st.Latest.DN), "V", cOrange, 5)
	bigFmt("Temp:   ", fmt.Sprintf("%8.1f", st.TempEMA), "°C", cYellow, 6)
	bigFmt("Energy: ", fmt.Sprintf("%8.4f", st.Energy), "Ws", cCyan, 7)
	bigFmt("Charge: ", fmt.Sprintf("%8.4f", st.Capacity*1000), "mAs", cBlue, 8)

	// ── Session meta (top-right) ──────────────────────────────────────────────
	mRow, mCol := 2, leftW+2
	sb.WriteString(box(mRow, mCol, 10, rightW, " Session Info ", cCyan))

	wh := st.Energy / 3600
	ah := st.Capacity / 3600
	mwh := wh * 1000
	mah := ah * 1000

	mRow++
	metaLine := func(label, val string) {
		sb.WriteString(move(mRow, mCol+2))
		sb.WriteString(fmt.Sprintf("%s%-20s%s %s%s%s", cGray, label, reset, cWhite+bold, val, reset))
		mRow++
	}
	metaLine("Device:", st.DeviceName)
	metaLine("Uptime:", fmt.Sprintf("%02d:%02d:%02d", h, m, sec))
	metaLine("Packets received:", fmt.Sprintf("%d", st.Packets))
	metaLine("CRC errors:", fmt.Sprintf("%d", st.CRCErrors))
	metaLine("Total samples:", fmt.Sprintf("%d", st.SamplesCnt))
	metaLine("Sample rate:", fmt.Sprintf("%d SPS", st.SampleRate))
	metaLine("Energy:", fmt.Sprintf("%.6f Ws  (%.4f mWh)", st.Energy, mwh))
	metaLine("Charge:", fmt.Sprintf("%.6f As  (%.4f mAh)", st.Capacity, mah))

	// ── Min/Max/Avg table ─────────────────────────────────────────────────────
	tRow := 12
	sb.WriteString(box(tRow, 1, 9, termW, " Statistics  [current / min / avg / max] ", cMagenta))
	sb.WriteString(move(tRow+1, 3))
	sb.WriteString(fmt.Sprintf("%s%-11s  %-14s  %-14s  %-14s  %-14s  %s%s",
		bold+cGray, "Metric", "Current", "Min", "Avg", "Max", "Unit", reset))

	tableData := []struct {
		label, unit string
		s           Stats
		colour      string
		fmtStr      string
	}{
		{"Voltage", "V", st.V, cGreen, "%.5f"},
		{"Current", "A", st.I, cCyan, "%.5f"},
		{"Power", "W", st.P, cMagenta, "%.5f"},
		{"D+", "V", st.DP, cOrange, "%.3f"},
		{"D-", "V", st.DN, cOrange, "%.3f"},
		{"Temp (EMA)", "°C", st.T, cYellow, "%.2f"},
	}
	for r, d := range tableData {
		sb.WriteString(move(tRow+2+r, 3))
		sb.WriteString(statsRow(d.label, d.unit, d.s, d.colour, d.fmtStr))
	}

	// ── Sparkline charts ─────────────────────────────────────────────────────
	chartRow := 21
	chartW := termW/2 - 2
	charts := []struct {
		label, unit string
		ring        *RingBuffer
		colour      string
		fmtStr      string
		mn, mx      float64
	}{
		{"Voltage", "V", st.RingV, cGreen, "%.5f", st.V.min, st.V.max},
		{"Current", "A", st.RingI, cCyan, "%.5f", st.I.min, st.I.max},
		{"Power", "W", st.RingP, cMagenta, "%.5f", st.P.min, st.P.max},
		{"Temperature", "°C", st.RingT, cYellow, "%.2f", st.T.min, st.T.max},
	}

	for ci, ch := range charts {
		col := 1 + (ci%2)*(chartW+2)
		row := chartRow + (ci/2)*(chartH+1)
		vals := ch.ring.Slice()
		spark := sparkline(vals, chartW-2)
		cur := ch.mn
		if len(vals) > 0 {
			cur = vals[len(vals)-1]
		}
		label := fmt.Sprintf(" %s%s%s %s(%s%.4f %s / %s%.4f %s)%s ",
			ch.colour+bold, ch.label, reset,
			cGray, ch.colour, cur, ch.unit,
			ch.colour, ch.mx, ch.unit, reset,
		)
		sb.WriteString(box(row, col, chartH, chartW, label, ch.colour))
		// chart line 1: scale
		sb.WriteString(move(row+1, col+1))
		sb.WriteString(fmt.Sprintf("%s %s%.4f%s", dim+cGray, ch.colour, ch.mx, reset))
		// chart lines 2-3: sparkline
		sb.WriteString(move(row+2, col+1))
		sb.WriteString(ch.colour + spark + reset)
		// chart line 4: bottom scale
		sb.WriteString(move(row+3, col+1))
		sb.WriteString(fmt.Sprintf("%s %s%.4f%s", dim+cGray, ch.colour, ch.mn, reset))
	}

	// ── Footer ────────────────────────────────────────────────────────────────
	footRow := termH
	sb.WriteString(move(footRow, 1))
	footer := fmt.Sprintf(" %sCtrl+C%s quit  │  %sData: %s  │  Samples: %d  │  CRC Errors: %d%s",
		bold+cYellow, reset+dim+cGray,
		cGreen, time.Now().Format("15:04:05.000"),
		st.SamplesCnt, st.CRCErrors, reset,
	)
	sb.WriteString(bgPanel + dim + cGray + fmt.Sprintf("%-*s", termW, footer) + reset)

	return sb.String()
}

// getTermSize queries the terminal width/height via Windows console API.
func getTermSize() (w, h int) {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getConsoleScreenBufferInfo := kernel32.NewProc("GetConsoleScreenBufferInfo")

	type coord struct{ X, Y int16 }
	type smallRect struct{ Left, Top, Right, Bottom int16 }
	type consoleScreenBufferInfo struct {
		Size              coord
		CursorPosition    coord
		Attributes        uint16
		Window            smallRect
		MaximumWindowSize coord
	}
	var info consoleScreenBufferInfo
	h1, _ := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	ret, _, _ := getConsoleScreenBufferInfo.Call(uintptr(h1), uintptr(unsafe.Pointer(&info)))
	if ret == 0 {
		return 120, 40 // safe fallback
	}
	return int(info.Window.Right-info.Window.Left+1),
		int(info.Window.Bottom-info.Window.Top+1)
}

// ─── Logger mode output ───────────────────────────────────────────────────────

var logHeaders = []string{
	"timestamp", "sample_i",
	"voltage_V", "current_A",
	"dp_V", "dn_V",
	"temp_C", "power_W",
	"energy_Ws", "capacity_As",
}

type logPrinter struct{ csv *csv.Writer }

func newLogPrinter(useCSV bool) *logPrinter {
	p := &logPrinter{}
	if useCSV {
		p.csv = csv.NewWriter(os.Stdout)
	}
	return p
}

func (p *logPrinter) printHeader() {
	if p.csv != nil {
		_ = p.csv.Write(logHeaders)
		p.csv.Flush()
	} else {
		fmt.Println(strings.Join(logHeaders, " "))
	}
}

func (p *logPrinter) printRow(ev SampleEvent) {
	s := ev.S
	st := ev.St
	st.mu.Lock()
	energy := st.Energy
	cap_ := st.Capacity
	tempEMA := st.TempEMA
	st.mu.Unlock()
	power := s.Voltage * s.Current

	if p.csv != nil {
		_ = p.csv.Write([]string{
			fmt.Sprintf("%.3f", ev.Ts),
			strconv.Itoa(ev.Idx),
			fmt.Sprintf("%.5f", s.Voltage),
			fmt.Sprintf("%.5f", s.Current),
			fmt.Sprintf("%.3f", s.DP),
			fmt.Sprintf("%.3f", s.DN),
			fmt.Sprintf("%.3f", tempEMA),
			fmt.Sprintf("%.5f", power),
			fmt.Sprintf("%.6f", energy),
			fmt.Sprintf("%.6f", cap_),
		})
		p.csv.Flush()
	} else {
		fmt.Printf("%.3f %d %.5f %.5f %.3f %.3f %.3f %.5f %.6f %.6f\n",
			ev.Ts, ev.Idx,
			s.Voltage, s.Current,
			s.DP, s.DN,
			tempEMA, power,
			energy, cap_,
		)
	}
}

// ─── Main ─────────────────────────────────────────────────────────────────────

func main() {
	flagTUI      := flag.Bool("tui", true, "full-screen live dashboard (default on)")
	flagCSV      := flag.Bool("csv", false, "stream CSV to stdout (disables TUI)")
	flagNoHeader := flag.Bool("no-header", false, "suppress header in logger mode")
	flagVerbose  := flag.Bool("verbose", false, "log USB info to stderr (logger mode)")
	flagCRC      := flag.Bool("crc", true, "verify packet CRC")
	flagAlpha    := flag.Float64("alpha", 0.9, "temperature EMA smoothing [0..1]")
	flagRefresh  := flag.Duration("refresh", 50*time.Millisecond, "TUI refresh interval")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: fnirsi-logger [options]\n\nOptions:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Supported devices:
  FNIRSI FNB48   VID=0x0483 PID=0x003A
  FNIRSI C1      VID=0x0483 PID=0x003B
  FNIRSI FNB58   VID=0x2E3C PID=0x5558
  FNIRSI FNB48S  VID=0x2E3C PID=0x0049

Keys (TUI mode):  Ctrl+C  quit
`)
	}
	flag.Parse()

	// -csv or explicit -tui=false → logger mode.
	tuiMode := *flagTUI && !*flagCSV

	// ── Device discovery ─────────────────────────────────────────────────────

	type candidate struct {
		vid, pid uint16
		isFNB58  bool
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
	var devName string

	for _, c := range candidates {
		d, err := openHIDDevice(c.vid, c.pid)
		if err == nil {
			dev = d
			isFNB58 = c.isFNB58
			devName = fmt.Sprintf("%s (VID=0x%04X PID=0x%04X)", c.name, c.vid, c.pid)
			if *flagVerbose || !tuiMode {
				log.Printf("found %s", devName)
			}
			break
		}
	}
	if dev == nil {
		log.Fatal("no supported FNIRSI device found — is it connected and powered on?")
	}
	defer dev.Close()

	// ── Setup ────────────────────────────────────────────────────────────────

	termW, termH := getTermSize()
	ringW := termW/2 - 4
	if ringW < 20 {
		ringW = 20
	}

	st := newState(*flagAlpha, ringW)
	st.DeviceName = devName

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	done := make(chan struct{})

	// ── TUI mode ─────────────────────────────────────────────────────────────

	if tuiMode {
		// Enable alternate screen buffer and hide cursor.
		fmt.Print(altOn + hideCur)
		defer fmt.Print(showCur + altOff)

		// USB goroutine — pushes data into state only.
		go func() {
			if err := runStream(dev, isFNB58, *flagCRC, st, done, func(SampleEvent) {}); err != nil {
				log.Printf("stream error: %v", err)
			}
		}()

		ticker := time.NewTicker(*flagRefresh)
		defer ticker.Stop()

		for {
			select {
			case <-sigCh:
				close(done)
				return
			case <-ticker.C:
				tw, th := getTermSize()
				// Recompute ring width if terminal resized.
				if tw != termW || th != termH {
					termW, termH = tw, th
					newW := termW/2 - 4
					if newW < 20 {
						newW = 20
					}
					st.mu.Lock()
					if newW != len(st.RingV.data) {
						st.RingV = newRing(newW)
						st.RingI = newRing(newW)
						st.RingP = newRing(newW)
						st.RingT = newRing(newW)
					}
					st.mu.Unlock()
				}
				fmt.Print(renderTUI(st, termW, termH))
			}
		}
	}

	// ── Logger mode ──────────────────────────────────────────────────────────

	lp := newLogPrinter(*flagCSV)
	if !*flagNoHeader {
		lp.printHeader()
	}

	go func() {
		err := runStream(dev, isFNB58, *flagCRC, st, done, func(ev SampleEvent) {
			lp.printRow(ev)
		})
		if err != nil {
			log.Printf("stream: %v", err)
		}
	}()

	<-sigCh
	close(done)

	if *flagVerbose {
		st.mu.Lock()
		defer st.mu.Unlock()
		log.Printf("totals: energy=%.4f Ws (%.6f Wh)  capacity=%.4f As (%.6f Ah)",
			st.Energy, st.Energy/3600, st.Capacity, st.Capacity/3600)
	}
}

// Silence unused import warning for math (used transitively via _ below).
var _ = math.Pi
