// Command wswatch is the live peer of scripts/e2e-ops.sh: a read-only
// Yjs client (CRDT-CLIENT-PROTOCOL §2, §4) that joins a note empty, waits
// for SyncStep2, then applies every remote update until the note's text
// contains -want. It never sends a doc-changing update.
//
//	wswatch -server http://127.0.0.1:18080 -token T -vault V -note N \
//	        -want '- [x] escrever' [-ready FILE] [-timeout 20s]
//
// It writes FILE once synced (so the caller knows when to run the op) and
// exits 0 when the text matched, 1 on timeout or error.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/fasthttp/websocket"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

func main() {
	server := flag.String("server", "", "server base URL")
	token := flag.String("token", "", "session token (X-Lumi-Token)")
	vault := flag.String("vault", "", "vault id")
	note := flag.String("note", "", "note id")
	want := flag.String("want", "", "substring to wait for")
	ready := flag.String("ready", "", "file to create once synced")
	timeout := flag.Duration("timeout", 20*time.Second, "give up after")
	flag.Parse()
	if err := run(*server, *token, *vault, *note, *want, *ready, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, "wswatch:", err)
		os.Exit(1)
	}
}

func run(server, token, vault, note, want, ready string, timeout time.Duration) error {
	base, err := url.Parse(server)
	if err != nil {
		return err
	}
	// 1. A single-use read ticket (§2.2).
	body, _ := json.Marshal(map[string]string{"mode": "read"})
	req, _ := http.NewRequest("POST", server+"/api/vaults/"+vault+"/notes/"+note+"/ws-ticket", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Lumi-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	var tk struct {
		Ticket string `json:"ticket"`
	}
	err = json.NewDecoder(resp.Body).Decode(&tk)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || err != nil || tk.Ticket == "" {
		return fmt.Errorf("ws-ticket: HTTP %d %v", resp.StatusCode, err)
	}

	// 2. Join empty: SyncStep1 with an empty state vector, wait for SyncStep2.
	ws := *base
	ws.Scheme = strings.Replace(ws.Scheme, "http", "ws", 1)
	ws.Path = strings.TrimRight(ws.Path, "/") + "/api/vaults/" + vault + "/notes/" + note + "/sync"
	ws.RawQuery = "ticket=" + url.QueryEscape(tk.Ticket)
	conn, _, err := websocket.DefaultDialer.Dial(ws.String(), nil)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	doc := crdt.NewDoc()
	defer doc.Close()
	sv, err := doc.StateVectorV1()
	if err != nil {
		return err
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, wsync.EncodeSyncStep1(sv)); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	synced := false
	for {
		_ = conn.SetReadDeadline(deadline)
		mt, data, err := conn.ReadMessage()
		if err != nil {
			text, _ := doc.Text()
			return fmt.Errorf("read (synced=%v, text %q): %w", synced, text, err)
		}
		if mt != websocket.BinaryMessage {
			continue
		}
		m, err := wsync.DecodeMessage(data)
		if err != nil || m.Type != wsync.MessageSync {
			continue
		}
		fmt.Printf("wswatch: %s\n", wsync.FormatMessage(m))
		switch m.SyncSub {
		case wsync.SyncStep2, wsync.SyncUpdate:
			if err := doc.ApplyUpdate(m.Body); err != nil {
				return fmt.Errorf("apply: %w", err)
			}
		default:
			continue
		}
		text, err := doc.Text()
		if err != nil {
			return err
		}
		if m.SyncSub == wsync.SyncStep2 && !synced {
			synced = true
			fmt.Printf("wswatch: synced (%d chars)\n", len(text))
			if ready != "" {
				if err := os.WriteFile(ready, []byte("ok\n"), 0o600); err != nil {
					return err
				}
			}
		}
		if synced && m.SyncSub == wsync.SyncUpdate && strings.Contains(text, want) {
			fmt.Printf("wswatch: live update observed: %q\n", want)
			return nil
		}
	}
}
