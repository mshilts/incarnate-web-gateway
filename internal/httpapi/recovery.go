package httpapi

import (
	"encoding/json"
	"net/http"
	"time"
)

type recoveryInput struct {
	Account string `json:"account"`
	Code    string `json:"code,omitempty"`
}

func (s *Server) recoveryRequest(w http.ResponseWriter, r *http.Request) {
	s.recovery(w, r, "account_email_request")
}

func (s *Server) recoveryVerify(w http.ResponseWriter, r *http.Request) {
	s.recovery(w, r, "account_email_verify")
}

func (s *Server) recovery(w http.ResponseWriter, r *http.Request, kind string) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOrigin(w, r) || !requireJSONContentType(w, r) {
		return
	}
	ip := s.clientIP(r)
	if !s.accountLimit.Allow("recovery:" + ip) {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	select {
	case s.accountSlots <- struct{}{}:
		defer func() { <-s.accountSlots }()
	default:
		writeError(w, http.StatusServiceUnavailable, "recovery unavailable")
		return
	}
	if !s.machineQuota.acquire("account_ws", ip, true) {
		writeError(w, http.StatusTooManyRequests, "connection limit exceeded")
		return
	}
	defer s.machineQuota.release("account_ws", ip)
	var input recoveryInput
	if !decodeJSON(w, r, &input) {
		return
	}
	if len(input.Account) > 64 || len(input.Code) > 128 {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	conn, reader, _, err := s.java.BeginAccount(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "recovery unavailable")
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	command := map[string]string{"type": kind, "account": input.Account}
	if kind == "account_email_verify" {
		command["code"] = input.Code
	}
	if err := json.NewEncoder(conn).Encode(command); err != nil {
		writeError(w, http.StatusServiceUnavailable, "recovery unavailable")
		return
	}
	for i := 0; i < 8; i++ {
		line, err := reader.ReadSlice('\n')
		if err != nil || len(line) > 65536 {
			break
		}
		var packet struct {
			Type       string `json:"type"`
			OK         bool   `json:"ok"`
			Ticket     string `json:"ticket,omitempty"`
			EligibleAt int64  `json:"eligibleAt,omitempty"`
			ExpiresAt  int64  `json:"expiresAt,omitempty"`
		}
		if json.Unmarshal(line, &packet) == nil && packet.Type == "account_email_result" {
			if kind == "account_email_request" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true})
				return
			}
			writeJSON(w, http.StatusOK, packet)
			return
		}
	}
	writeError(w, http.StatusServiceUnavailable, "recovery unavailable")
}
