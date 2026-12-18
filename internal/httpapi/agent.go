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
		s.audit.Event(r.Context(), "machine_ws_denied", "route", r.URL.Path, "reason", "machine_headers")
		writeError(w, http.StatusForbidden, "machine upgrade required")
		return
	}
	action, slots := "agent_ws", s.agentSlots
	if account {
		action, slots = "account_ws", s.accountSlots
	}
	if account && !s.accountLimit.Allow(action+":"+s.clientIP(r)) {
		s.audit.Event(r.Context(), "machine_ws_denied", "route", action, "reason", "rate_limit")
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	if !account && !s.requireRateLimit(w, r, action) {
		s.audit.Event(r.Context(), "machine_ws_denied", "route", action, "reason", "rate_limit")
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		s.audit.Event(r.Context(), "machine_ws_denied", "route", action, "reason", "capacity")
		writeError(w, http.StatusServiceUnavailable, "agent capacity reached")
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		s.audit.Event(r.Context(), "machine_ws_denied", "route", action, "reason", "upgrade")
		return
	}
	defer ws.Close(websocket.StatusInternalError, "proxy closed")
	clientLimit := s.cfg.MaxFrameBytes
	if clientLimit > 65536 {
		clientLimit = 65536
	}
	ws.SetReadLimit(clientLimit)
	started := time.Now()
	s.audit.Event(r.Context(), "machine_ws_open", "route", action)
	defer func() {
		s.audit.Event(r.Context(), "machine_ws_closed", "route", action, "duration_ms", time.Since(started).Milliseconds())
	}()
	var conn net.Conn
	var reader *bufio.Reader
	var hello json.RawMessage
	if account {
		conn, reader, hello, err = s.java.BeginAccount(r.Context())
	} else {
		conn, reader, hello, err = s.java.BeginAgent(r.Context())
	}
	if err != nil {
		s.audit.Event(r.Context(), "machine_ws_denied", "route", action, "reason", "admission")
		return
	}
	defer conn.Close()
	s.audit.Event(r.Context(), "machine_ws_admitted", "route", action, "duration_ms", time.Since(started).Milliseconds())
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	writeCtx, stop := context.WithTimeout(ctx, 10*time.Second)
	err = ws.Write(writeCtx, websocket.MessageText, hello)
	stop()
	if err != nil {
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
			if typ != websocket.MessageText || int64(len(data)) > clientLimit {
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
			allowed := phase.accept(kind)
			if allowed && kind == "account_create_begin" && !s.signupLimit.Allow(s.clientIP(r)) {
				allowed = false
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
			kind, err := javaFrameType(line)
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
	closeErr := <-errs
	s.audit.Event(r.Context(), "machine_ws_proxy_closed", "route", action, "reason", closeReason(closeErr))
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
	if err := uniqueJSON(d, 0); err != nil {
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
func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("json nesting too deep")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= 64 {
		return errors.New("json nesting too deep")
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
			if err = uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err = uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid json")
	}
	_, err = d.Token()
	return err
}

func isAccountOperation(kind string) bool {
	switch kind {
	case "account_keys", "account_pairing_begin", "account_add_key_begin", "account_add_key_complete", "account_remove_key", "account_recovery_veto", "account_recovery_status":
		return true
	}
	return false
}

// accept advances the protocol state while the caller holds p.mu.
func (p *agentPhase) accept(kind string) bool {
	switch p.state {
	case "account_initial":
		if kind == "auth_begin" {
			p.state = "account_login"
			return true
		}

	case "account_login":
		if kind == "auth_complete" {
			p.state = "account_result"
			return true
		}
	case "account_ready":
		return isAccountOperation(kind)
	case "initial":
		if kind == "client_capabilities" {
			p.state = "begin"
			return true
		}
	case "begin":
		if kind == "auth_begin" {
			p.state = "login"
			return true
		}
		if kind == "account_create_begin" {
			p.state = "signup"
			return true
		}
	case "login":
		if kind == "auth_complete" {
			p.state = "result"
			return true
		}
	case "signup":
		if kind == "account_create_complete" {
			p.state = "result"
			return true
		}
	case "ready":
		return !strings.HasPrefix(kind, "auth_") && !strings.HasPrefix(kind, "account_") && !strings.HasPrefix(kind, "god_")
	}
	return false
}

// Java is a trusted peer; decode its bounded envelope once without recursively
// allocating every value in a large map snapshot. Never relay gateway controls.
func javaFrameType(line []byte) (string, error) {
	var envelope struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(line, &envelope) != nil || envelope.Type == "" || strings.TrimSpace(envelope.Type) != envelope.Type || strings.HasPrefix(envelope.Type, "gateway_") {
		return "", errors.New("invalid backend frame")
	}
	return envelope.Type, nil
}
func closeReason(err error) string {
	if err == nil || errors.Is(err, context.Canceled) || websocket.CloseStatus(err) == websocket.StatusNormalClosure {
		return "closed"
	}
	switch err.Error() {
	case "invalid frame", "rate exceeded", "agent command rejected", "authentication rejected", "invalid backend frame":
		return err.Error()
	}
	return "transport"
}
