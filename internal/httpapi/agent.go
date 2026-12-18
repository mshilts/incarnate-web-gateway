package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"nhooyr.io/websocket"
)

type agentPhase struct {
	mu    sync.Mutex
	state string
}

func (s *Server) agentWS(w http.ResponseWriter, r *http.Request) {
	s.machineWS(w, r, false)
}
func (s *Server) accountWS(w http.ResponseWriter, r *http.Request) { s.machineWS(w, r, true) }
func (s *Server) machineWS(w http.ResponseWriter, r *http.Request, account bool) {
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 || r.URL.RawQuery != "" || r.ContentLength != 0 {
		writeError(w, http.StatusForbidden, "machine upgrade required")
		return
	}
	action, slots := "agent_ws", s.agentSlots
	if account {
		action, slots = "account_ws", s.accountSlots
	}
	if account && !s.accountLimit.Allow(action+":"+s.clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	if !account && !s.requireRateLimit(w, r, action) {
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		writeError(w, http.StatusServiceUnavailable, "agent capacity reached")
		return
	}
	var conn net.Conn
	var reader *bufio.Reader
	var hello json.RawMessage
	var err error
	if account {
		conn, reader, hello, err = s.java.BeginAccount(r.Context())
	} else {
		conn, reader, hello, err = s.java.BeginAgent(r.Context())
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "java agent admission rejected")
		return
	}
	defer conn.Close()
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer ws.Close(websocket.StatusInternalError, "proxy closed")
	ws.SetReadLimit(s.cfg.MaxFrameBytes)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	if err = ws.Write(ctx, websocket.MessageText, hello); err != nil {
		return
	}
	phase := &agentPhase{state: "initial"}
	if account {
		phase.state = "account_initial"
	}
	timer := time.AfterFunc(30*time.Second, func() {
		phase.mu.Lock()
		defer phase.mu.Unlock()
		if phase.state != "ready" && phase.state != "account_ready" {
			cancel()
			conn.Close()
		}
	})
	defer timer.Stop()
	errs := make(chan error, 3)
	go func() {
		var count int
		window := time.Now()
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				errs <- err
				return
			}
			if typ != websocket.MessageText || int64(len(data)) > s.cfg.MaxFrameBytes {
				errs <- errors.New("invalid frame")
				return
			}
			if time.Since(window) >= time.Second {
				count = 0
				window = time.Now()
			}
			count++
			if count > 100 {
				errs <- errors.New("rate exceeded")
				return
			}
			kind, err := strictAgentType(data)
			if err != nil {
				errs <- err
				return
			}
			phase.mu.Lock()
			allowed := false
			switch phase.state {
			case "account_initial":
				if kind == "auth_begin" {
					phase.state = "account_login"
					allowed = true
				}
				if isRecovery(kind) {
					phase.state = "recovery"
					allowed = true
				}
			case "recovery":
				allowed = isRecovery(kind)
			case "account_login":
				if kind == "auth_complete" {
					phase.state = "account_result"
					allowed = true
				}
			case "account_ready":
				allowed = isAccountOperation(kind)
			case "initial":
				if kind == "client_capabilities" {
					phase.state = "begin"
					allowed = true
				}
			case "begin":
				if kind == "auth_begin" {
					phase.state = "login"
					allowed = true
				}
				if kind == "account_create_begin" {
					phase.state = "signup"
					allowed = true
				}
			case "login":
				if kind == "auth_complete" {
					phase.state = "result"
					allowed = true
				}
			case "signup":
				if kind == "account_create_complete" {
					phase.state = "result"
					allowed = true
				}
			case "ready":
				allowed = !strings.HasPrefix(kind, "account_")
			}
			if allowed {
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				_, err = conn.Write(append(data, '\n'))
			}
			phase.mu.Unlock()
			if !allowed || err != nil {
				errs <- errors.New("agent command rejected")
				return
			}
		}
	}()
	go func() {
		for {
			line, err := readJavaLine(reader, int(s.cfg.MaxFrameBytes))
			if err != nil {
				errs <- err
				return
			}
			kind, err := strictAgentType(line)
			if err != nil {
				errs <- err
				return
			}
			phase.mu.Lock()
			if kind == "auth_result" {
				var result struct {
					Accepted bool `json:"accepted"`
				}
				if (phase.state != "result" && phase.state != "account_result") || json.Unmarshal(line, &result) != nil || !result.Accepted {
					phase.mu.Unlock()
					errs <- errors.New("authentication rejected")
					return
				}
				if account {
					phase.state = "account_ready"
				} else {
					phase.state = "ready"
				}
			}
			phase.mu.Unlock()
			writeCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			err = ws.Write(writeCtx, websocket.MessageText, line)
			stop()
			if err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				errs <- ctx.Err()
				return
			case <-ticker.C:
				pingCtx, stop := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Ping(pingCtx)
				stop()
				if err != nil {
					errs <- err
					return
				}
			}
		}
	}()
	<-errs
	cancel()
	conn.Close()
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

// Reject duplicate keys at every level, including case variants of type, and
// prohibit newlines so one frame always maps to one backend line.
func strictAgentType(data []byte) (string, error) {
	if bytes.ContainsAny(data, "\r\n") {
		return "", errors.New("multiline json")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if err := uniqueJSON(d); err != nil {
		return "", err
	}
	if _, err := d.Token(); err != io.EOF {
		return "", errors.New("trailing json")
	}
	var fields map[string]json.RawMessage
	var kind string
	if json.Unmarshal(data, &fields) != nil || json.Unmarshal(fields["type"], &kind) != nil || kind == "" || strings.TrimSpace(kind) != kind || strings.HasPrefix(kind, "gateway_") {
		return "", errors.New("invalid command")
	}
	for k := range fields {
		if k != "type" && strings.EqualFold(k, "type") {
			return "", errors.New("ambiguous type")
		}
	}
	return kind, nil
}
func uniqueJSON(d *json.Decoder) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			t, err = d.Token()
			if err != nil {
				return err
			}
			key, ok := t.(string)
			if !ok || seen[key] {
				return errors.New("duplicate key")
			}
			seen[key] = true
			if err = uniqueJSON(d); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err = uniqueJSON(d); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid json")
	}
	_, err = d.Token()
	return err
}

func isRecovery(kind string) bool {
	switch kind {
	case "account_recovery_begin", "account_recovery_verify", "account_recovery_status", "account_recovery_finalize":
		return true
	}
	return false
}
func isAccountOperation(kind string) bool {
	switch kind {
	case "account_keys", "account_pairing_begin", "account_add_key_begin", "account_add_key_complete", "account_remove_key", "account_recovery_veto":
		return true
	}
	return false
}
