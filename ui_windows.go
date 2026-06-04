//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

type resultTableModel struct {
	walk.TableModelBase
	rows []ScanResult
}

func (m *resultTableModel) RowCount() int {
	return len(m.rows)
}

func (m *resultTableModel) Value(row, col int) any {
	r := m.rows[row]
	switch col {
	case 0:
		return resultStatus(r)
	case 1:
		return r.IP
	case 2:
		return r.Origin
	case 3:
		return r.TLS
	case 4:
		return r.ALPN
	case 5:
		return r.Curve
	case 6:
		return r.CertDomain
	case 7:
		return r.CertIssuer
	case 8:
		return r.GeoCode
	case 9:
		return resultDetails(r)
	default:
		return ""
	}
}

func launchUI() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))

	var mw *walk.MainWindow
	var purposeCB *walk.ComboBox
	var modeHintLbl *walk.Label
	var sourceCB *walk.ComboBox
	var targetsTE *walk.TextEdit
	var portNE, threadNE, timeoutNE, maxNE *walk.NumberEdit
	var outputLE, dnsLE, sniLE, alpnLE *walk.LineEdit
	var curveCB *walk.ComboBox
	var ipv6CB, verboseCB, tls13CB, h2CB *walk.CheckBox
	var startPB, stopPB, clearPB *walk.PushButton
	var statusLbl, scannedLbl, foundLbl, rateLbl *walk.Label
	var resultsTV *walk.TableView
	var logTE *walk.TextEdit
	model := &resultTableModel{}
	var cancel context.CancelFunc
	var running bool
	var started time.Time
	var scanned int64
	var feasibleFound int
	var logLines []string
	var mu sync.Mutex
	var discoveryMode bool

	appendLog := func(text string) {
		line := time.Now().Format("15:04:05") + "  " + text
		logLines = append(logLines, line)
		if len(logLines) > 300 {
			logLines = logLines[len(logLines)-300:]
		}
		logTE.SetText(strings.Join(logLines, "\r\n"))
	}

	applyBeginnerPreset := func() {
		purposeCB.SetCurrentIndex(1)
		discoveryMode = true
		ipv6CB.SetChecked(false)
		verboseCB.SetChecked(true)
		tls13CB.SetChecked(true)
		h2CB.SetChecked(true)
		dnsLE.SetText("")
		sniLE.SetText("")
		alpnLE.SetText("h2,http/1.1")
		curveCB.SetCurrentIndex(1)
		portNE.SetValue(443)
		threadNE.SetValue(8)
		timeoutNE.SetValue(10)
		maxNE.SetValue(100)
		statusLbl.SetText("Find SNI mode loaded. Add domains or a target list, then click Start.")
		modeHintLbl.SetText("Find new SNI candidates: scan public domains/IPs and use the Cert domain from Good rows as Reality serverName.")
		appendLog("Find SNI preset: shows all attempts, IPv6 off, requires TLS 1.3 and HTTP/2.")
	}

	applyIranPreset := func() {
		purposeCB.SetCurrentIndex(1)
		discoveryMode = true
		ipv6CB.SetChecked(false)
		verboseCB.SetChecked(true)
		tls13CB.SetChecked(true)
		h2CB.SetChecked(true)
		dnsLE.SetText("1.1.1.1")
		sniLE.SetText("")
		alpnLE.SetText("h2,http/1.1")
		curveCB.SetCurrentIndex(1)
		portNE.SetValue(443)
		threadNE.SetValue(4)
		timeoutNE.SetValue(15)
		maxNE.SetValue(100)
		statusLbl.SetText("Iran SNI discovery preset loaded. Add many domains, then click Start.")
		modeHintLbl.SetText("Iran SNI discovery: slower scan, custom DNS, IPv6 off. Good rows are SNI candidates.")
		appendLog("Iran SNI preset: conservative speed, custom DNS, classic TLS curve, shows all attempts.")
	}

	updatePurpose := func() {
		discoveryMode = purposeCB.CurrentIndex() == 1
		if discoveryMode {
			sniLE.SetEnabled(false)
			modeHintLbl.SetText("Find new SNI candidates: scan public domains/IPs. Good rows show recommended SNI in Cert domain.")
			statusLbl.SetText("Discovery mode: use Cert domain from Good rows as Reality serverName.")
		} else {
			sniLE.SetEnabled(true)
			modeHintLbl.SetText("Test existing Reality config: target is your server address, SNI override is your Reality serverName.")
			statusLbl.SetText("Test mode: fill target and SNI override, then click Start.")
		}
	}

	setRunning := func(value bool) {
		running = value
		startPB.SetEnabled(!value)
		stopPB.SetEnabled(value)
		clearPB.SetEnabled(!value)
	}

	updateStats := func() {
		scannedLbl.SetText(strconv.FormatInt(scanned, 10))
		foundLbl.SetText(strconv.Itoa(feasibleFound))
		elapsed := time.Since(started).Seconds()
		if elapsed < 1 {
			elapsed = 1
		}
		rateLbl.SetText(fmt.Sprintf("%.0f/s", float64(scanned)/elapsed))
	}

	buildConfig := func() (ScanConfig, error) {
		cfg := DefaultScanConfig()
		cfg.Port = int(portNE.Value())
		cfg.Threads = int(threadNE.Value())
		cfg.Timeout = int(timeoutNE.Value())
		cfg.MaxTargets = int(maxNE.Value())
		cfg.OutputPath = strings.TrimSpace(outputLE.Text())
		cfg.EnableIPv6 = ipv6CB.Checked()
		cfg.DNSServer = strings.TrimSpace(dnsLE.Text())
		if purposeCB.CurrentIndex() == 0 {
			cfg.ServerName = strings.TrimSpace(sniLE.Text())
		}
		cfg.ALPN = SplitCSVValues(alpnLE.Text())
		cfg.CurveProfile = strings.ToLower(strings.TrimSpace(curveCB.Text()))
		cfg.Verbose = verboseCB.Checked()
		cfg.RequireTLS13 = tls13CB.Checked()
		cfg.RequireH2 = h2CB.Checked()
		target := strings.TrimSpace(targetsTE.Text())
		switch sourceCB.CurrentIndex() {
		case 0:
			cfg.Addr = target
		case 1:
			if _, err := os.Stat(target); err == nil {
				cfg.InputPath = target
			} else {
				cfg.InputText = target
			}
		case 2:
			cfg.URL = target
		}
		return cfg, nil
	}

	startScan := func() {
		if running {
			return
		}
		cfg, err := buildConfig()
		if err != nil {
			walk.MsgBox(mw, "Invalid settings", err.Error(), walk.MsgBoxIconError)
			return
		}
		model.rows = nil
		model.PublishRowsReset()
		logLines = nil
		logTE.SetText("")
		scanned = 0
		feasibleFound = 0
		started = time.Now()
		updateStats()
		ctx, cancelScan := context.WithCancel(context.Background())
		cancel = cancelScan
		setRunning(true)
		statusLbl.SetText("Scanning...")
		if purposeCB.CurrentIndex() == 1 {
			appendLog("Mode: find new Reality SNI candidates. Good rows show candidate domains in Cert domain.")
		} else {
			appendLog("Mode: test known Reality target/SNI.")
		}
		appendLog("Scan started. Target: " + strings.ReplaceAll(strings.TrimSpace(targetsTE.Text()), "\r\n", " | "))

		go func() {
			err := RunScan(ctx, cfg, ScanCallbacks{
				OnStatus: func(msg string) {
					mw.Synchronize(func() {
						statusLbl.SetText(msg)
						appendLog(msg)
					})
				},
				OnResult: func(result ScanResult) {
					mu.Lock()
					scanned++
					if result.Feasible {
						feasibleFound++
					}
					scannedSnapshot := scanned
					foundSnapshot := feasibleFound
					mu.Unlock()
					mw.Synchronize(func() {
						if result.Feasible || cfg.Verbose {
							model.rows = append(model.rows, result)
							model.PublishRowsReset()
							if len(model.rows) > 0 {
								resultsTV.EnsureItemVisible(len(model.rows) - 1)
							}
						}
						updateStats()
						if discoveryMode {
							statusLbl.SetText(fmt.Sprintf("Scanned %d targets, found %d SNI candidates", scannedSnapshot, foundSnapshot))
						} else {
							statusLbl.SetText(fmt.Sprintf("Scanned %d targets, found %d matching results", scannedSnapshot, foundSnapshot))
						}
						appendLog(formatResultLog(result))
					})
				},
			})
			mw.Synchronize(func() {
				setRunning(false)
				if err != nil && !errors.Is(err, context.Canceled) {
					statusLbl.SetText("Scan failed: " + err.Error())
					appendLog("Scan failed: " + err.Error())
					walk.MsgBox(mw, "Scan failed", err.Error(), walk.MsgBoxIconError)
				} else if errors.Is(err, context.Canceled) {
					statusLbl.SetText(fmt.Sprintf("Stopped. Scanned %d, good %d.", scanned, feasibleFound))
					appendLog(fmt.Sprintf("Stopped. Scanned %d, good %d.", scanned, feasibleFound))
				} else {
					statusLbl.SetText(fmt.Sprintf("Completed. Scanned %d targets, found %d good rows.", scanned, feasibleFound))
					appendLog(fmt.Sprintf("Completed. Scanned %d, good %d.", scanned, feasibleFound))
				}
			})
		}()
	}

	stopScan := func() {
		if cancel != nil {
			cancel()
		}
		statusLbl.SetText("Stopping...")
	}

	copySelectedSNI := func() {
		index := resultsTV.CurrentIndex()
		if index < 0 || index >= len(model.rows) {
			walk.MsgBox(mw, "No row selected", "Select a Good row first, then copy the recommended SNI.", walk.MsgBoxIconInformation)
			return
		}
		sni := strings.TrimSpace(model.rows[index].CertDomain)
		if sni == "" {
			walk.MsgBox(mw, "No SNI available", "This row does not have a certificate domain to copy.", walk.MsgBoxIconInformation)
			return
		}
		if err := walk.Clipboard().SetText(sni); err != nil {
			walk.MsgBox(mw, "Copy failed", err.Error(), walk.MsgBoxIconError)
			return
		}
		statusLbl.SetText("Copied SNI: " + sni)
		appendLog("Copied SNI: " + sni)
	}

	clearResults := func() {
		model.rows = nil
		scanned = 0
		feasibleFound = 0
		logLines = nil
		model.PublishRowsReset()
		logTE.SetText("")
		scannedLbl.SetText("0")
		foundLbl.SetText("0")
		rateLbl.SetText("0/s")
		statusLbl.SetText("Ready")
	}

	pickTargets := func() {
		dlg := walk.FileDialog{Title: "Select target list"}
		if ok, _ := dlg.ShowOpen(mw); ok {
			sourceCB.SetCurrentIndex(1)
			targetsTE.SetText(dlg.FilePath)
		}
	}

	pickOutput := func() {
		dlg := walk.FileDialog{
			Title:    "Select CSV output",
			FilePath: outputLE.Text(),
			Filter:   "CSV files (*.csv)|*.csv|All files (*.*)|*.*",
		}
		if ok, _ := dlg.ShowSave(mw); ok {
			outputLE.SetText(dlg.FilePath)
		}
	}

	err := MainWindow{
		AssignTo: &mw,
		Title:    "RealiTLScanner",
		MinSize:  Size{Width: 1120, Height: 720},
		Size:     Size{Width: 1280, Height: 780},
		Layout:   VBox{MarginsZero: true},
		Children: []Widget{
			HSplitter{
				Children: []Widget{
					Composite{
						MinSize: Size{Width: 360, Height: 0},
						Layout:  VBox{Margins: Margins{Left: 14, Top: 14, Right: 14, Bottom: 14}},
						Children: []Widget{
							Label{Text: "RealiTLScanner", Font: Font{PointSize: 16, Bold: true}},
							Label{Text: "Step 1: choose the purpose. Step 2: add targets. Step 3: Start."},
							ComboBox{AssignTo: &purposeCB, Model: []string{"Test my existing Reality config", "Find new Reality SNI domains"}, CurrentIndex: 1},
							Label{AssignTo: &modeHintLbl, Text: "Find new SNI candidates: scan public domains/IPs. Good rows show recommended SNI in Cert domain."},
							ComboBox{AssignTo: &sourceCB, Model: []string{"Scan one website or IP", "Scan a list", "Find domains from a URL"}, CurrentIndex: 0},
							TextEdit{AssignTo: &targetsTE, MinSize: Size{Height: 120}, Text: "www.microsoft.com"},
							PushButton{Text: "Load target file", OnClicked: pickTargets},
							Composite{
								Layout: HBox{},
								Children: []Widget{
									PushButton{Text: "Beginner preset", OnClicked: applyBeginnerPreset},
									PushButton{Text: "Iran network preset", OnClicked: applyIranPreset},
								},
							},
							Composite{
								Layout: Grid{Columns: 2},
								Children: []Widget{
									Label{Text: "HTTPS port"}, NumberEdit{AssignTo: &portNE, MinValue: 1, MaxValue: 65535},
									Label{Text: "Speed"}, NumberEdit{AssignTo: &threadNE, MinValue: 1, MaxValue: 512},
									Label{Text: "Wait seconds"}, NumberEdit{AssignTo: &timeoutNE, MinValue: 1, MaxValue: 120},
									Label{Text: "Scan limit"}, NumberEdit{AssignTo: &maxNE, MinValue: 0, MaxValue: 1000000},
								},
							},
							LineEdit{AssignTo: &outputLE, Text: "out.csv"},
							PushButton{Text: "Choose output CSV", OnClicked: pickOutput},
							Label{Text: "Reality / network controls", Font: Font{Bold: true}},
							LineEdit{AssignTo: &dnsLE, CueBanner: "DNS resolver, e.g. 1.1.1.1 or 8.8.8.8"},
							LineEdit{AssignTo: &sniLE, CueBanner: "Only for Test mode: your Reality serverName"},
							LineEdit{AssignTo: &alpnLE, Text: "h2,http/1.1"},
							ComboBox{AssignTo: &curveCB, Model: []string{"hybrid", "classic", "p256"}, CurrentIndex: 0},
							Composite{
								Layout: Grid{Columns: 2},
								Children: []Widget{
									CheckBox{AssignTo: &ipv6CB, Text: "IPv6"},
									CheckBox{AssignTo: &verboseCB, Text: "Show all attempts", Checked: true},
									CheckBox{AssignTo: &tls13CB, Text: "Require TLS 1.3", Checked: true},
									CheckBox{AssignTo: &h2CB, Text: "Require HTTP/2"},
								},
							},
							Composite{
								Layout: HBox{},
								Children: []Widget{
									PushButton{AssignTo: &startPB, Text: "Start", OnClicked: startScan},
									PushButton{AssignTo: &stopPB, Text: "Stop", Enabled: false, OnClicked: stopScan},
									PushButton{AssignTo: &clearPB, Text: "Clear", OnClicked: clearResults},
								},
							},
							Label{AssignTo: &statusLbl, Text: "Ready"},
						},
					},
					Composite{
						Layout: VBox{Margins: Margins{Left: 10, Top: 14, Right: 14, Bottom: 14}},
						Children: []Widget{
							Composite{
								Layout: Grid{Columns: 6},
								Children: []Widget{
									Label{Text: "Scanned", Font: Font{Bold: true}}, Label{AssignTo: &scannedLbl, Text: "0"},
									Label{Text: "Good", Font: Font{Bold: true}}, Label{AssignTo: &foundLbl, Text: "0"},
									Label{Text: "Rate", Font: Font{Bold: true}}, Label{AssignTo: &rateLbl, Text: "0/s"},
								},
							},
							PushButton{Text: "Copy selected recommended SNI", OnClicked: copySelectedSNI},
							VSplitter{
								Children: []Widget{
									TableView{
										AssignTo: &resultsTV,
										Model:    model,
										Columns: []TableViewColumn{
											{Title: "Status", Width: 95},
											{Title: "IP", Width: 125},
											{Title: "Target", Width: 170},
											{Title: "TLS", Width: 80},
											{Title: "Protocol", Width: 75},
											{Title: "Curve", Width: 120},
											{Title: "Recommended SNI / Cert domain", Width: 230},
											{Title: "Issuer", Width: 170},
											{Title: "Geo", Width: 55},
											{Title: "Why", Width: 260},
										},
									},
									TextEdit{
										AssignTo: &logTE,
										ReadOnly: true,
										MinSize:  Size{Height: 150},
									},
								},
							},
						},
					},
				},
			},
		},
	}.Create()
	if err != nil {
		slog.Error("Cannot create Windows UI", "err", err)
		return
	}
	portNE.SetValue(443)
	threadNE.SetValue(8)
	timeoutNE.SetValue(10)
	maxNE.SetValue(256)
	purposeCB.CurrentIndexChanged().Attach(updatePurpose)
	applyBeginnerPreset()
	mw.Run()
}

func resultStatus(r ScanResult) string {
	if r.Feasible {
		return "Good"
	}
	if r.Error != "" {
		return "Failed"
	}
	return "Not match"
}

func resultDetails(r ScanResult) string {
	if r.Feasible {
		return "Saved to CSV"
	}
	if r.Error != "" {
		return r.Error
	}
	return "Connected, but did not match selected requirements"
}

func formatResultLog(r ScanResult) string {
	if r.Error != "" {
		return fmt.Sprintf("Failed %s: %s", firstNonEmpty(r.IP, r.Origin), r.Error)
	}
	return fmt.Sprintf("%s %s TLS=%s Protocol=%s Domain=%s", resultStatus(r), firstNonEmpty(r.IP, r.Origin), r.TLS, r.ALPN, r.CertDomain)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "-"
}
