//go:build !windows

package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var webFiles embed.FS

type scanSession struct {
	id     string
	cancel context.CancelFunc
	events chan scanEvent
}

type scanEvent struct {
	Type    string     `json:"type"`
	Status  string     `json:"status,omitempty"`
	Result  ScanResult `json:"result,omitempty"`
	Scanned int64      `json:"scanned,omitempty"`
	Found   int        `json:"found,omitempty"`
	Error   string     `json:"error,omitempty"`
}

var sessions = struct {
	sync.Mutex
	items map[string]*scanSession
}{items: map[string]*scanSession{}}

func launchUI() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(webFiles)))
	mux.HandleFunc("/api/scans", startScanHandler)
	mux.HandleFunc("/api/scans/", scanActionHandler)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		slog.Error("Cannot start UI server", "err", err)
		return
	}
	url := "http://" + listener.Addr().String() + "/web/"
	fmt.Println("RealiTLScanner app: " + url)
	openBrowser(url)
	if err := http.Serve(listener, mux); err != nil {
		slog.Error("UI server stopped", "err", err)
	}
}

func startScanHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg ScanConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	id := strconv.FormatInt(time.Now().UnixNano(), 36)
	session := &scanSession{id: id, cancel: cancel, events: make(chan scanEvent, 256)}
	sessions.Lock()
	sessions.items[id] = session
	sessions.Unlock()

	go runUIScan(ctx, cfg, session)
	writeJSON(w, map[string]string{"id": id})
}

func scanActionHandler(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	session := getSession(parts[0])
	if session == nil {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 2 && parts[1] == "events" && r.Method == http.MethodGet {
		streamEvents(w, r, session)
		return
	}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		session.cancel()
		writeJSON(w, map[string]string{"status": "stopping"})
		return
	}
	http.NotFound(w, r)
}

func runUIScan(ctx context.Context, cfg ScanConfig, session *scanSession) {
	defer func() {
		close(session.events)
		time.AfterFunc(2*time.Minute, func() {
			sessions.Lock()
			delete(sessions.items, session.id)
			sessions.Unlock()
		})
	}()
	var scanned int64
	found := 0
	err := RunScan(ctx, cfg, ScanCallbacks{
		OnStatus: func(msg string) {
			pushEvent(session, scanEvent{Type: "status", Status: msg, Scanned: scanned, Found: found})
		},
		OnResult: func(result ScanResult) {
			scanned++
			if result.Feasible {
				found++
			}
			pushEvent(session, scanEvent{Type: "result", Result: result, Scanned: scanned, Found: found})
		},
	})
	event := scanEvent{Type: "done", Scanned: scanned, Found: found}
	if err != nil && !errors.Is(err, context.Canceled) {
		event.Type = "error"
		event.Error = err.Error()
	}
	pushEvent(session, event)
}

func streamEvents(w http.ResponseWriter, r *http.Request, session *scanSession) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case event, ok := <-session.events:
			if !ok {
				return
			}
			data, _ := json.Marshal(event)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}
	}
}

func pushEvent(session *scanSession, event scanEvent) {
	select {
	case session.events <- event:
	default:
	}
}

func getSession(id string) *scanSession {
	sessions.Lock()
	defer sessions.Unlock()
	return sessions.items[id]
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	default:
		return
	}
	_ = cmd.Start()
}
