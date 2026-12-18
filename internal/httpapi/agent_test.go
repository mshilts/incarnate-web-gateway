package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nhooyr.io/websocket"
)

func TestAgentStrictJSON(t *testing.T) {
	for _, s := range []string{`{"type":"ping","type":"auth_begin"}`, `{"type":"ping","Type":"x"}`, `{"type":"gateway_session_begin"}`, `{"type":"ping","nested":{"a":1,"a":2}}`, "{\n\"type\":\"ping\"}", `{"type":"ping"} {}`} {
		if _, err := strictAgentType([]byte(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if _, err := strictAgentType([]byte(`{"type":"auth_begin","nested":[1,2]}`)); err != nil {
		t.Fatal(err)
	}
}
func TestAgentDisabledAndMachineHeaders(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/agent/ws", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
	s.cfg.AgentEnabled = true
	for _, header := range []string{"Origin", "Cookie"} {
		req = httptest.NewRequest("GET", "/agent/ws", nil)
		req.Header.Set(header, "x")
		rec = httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", header, rec.Code)
		}
	}
}
func TestAgentAdmissionAndAuthentication(t *testing.T) {
	s := testServer(t)
	s.cfg.AgentEnabled = true
	s.cfg.JavaTimeout = time.Second
	received := make(chan string, 5)
	s.java.Dialer = func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer a.Close()
			rd := bufio.NewReader(a)
			line, err := rd.ReadBytes('\n')
			if err != nil {
				return
			}
			var req map[string]any
			_ = json.Unmarshal(line, &req)
			if req["type"] != "gateway_agent_begin" || req["signature"] == nil {
				received <- "bad admission"
				return
			}
			a.Write([]byte("{\"type\":\"hello\"}\n{\"type\":\"gateway_agent_result\",\"ok\":true,\"accepted\":true}\n"))
			for i := 0; i < 4; i++ {
				line, err = rd.ReadBytes('\n')
				if err != nil {
					return
				}
				received <- string(line)
				if i == 2 {
					a.Write([]byte("{\"type\":\"auth_result\",\"accepted\":true}\n"))
				}
			}
		}()
		return b, nil
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	_, hello, err := ws.Read(ctx)
	if err != nil || string(hello) != `{"type":"hello"}` {
		t.Fatalf("hello %s %v", hello, err)
	}
	for _, msg := range []string{`{"type":"client_capabilities"}`, `{"type":"auth_begin"}`, `{"type":"auth_complete"}`} {
		if err = ws.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		if got := <-received; got != msg+"\n" {
			t.Fatal(got)
		}
	}
	_, result, err := ws.Read(ctx)
	if err != nil || !strings.Contains(string(result), `"accepted":true`) {
		t.Fatalf("result %s %v", result, err)
	}
	if err = ws.Write(ctx, websocket.MessageText, []byte(`{"type":"select_character"}`)); err != nil {
		t.Fatal(err)
	}
	if got := <-received; !strings.Contains(got, "select_character") {
		t.Fatal(got)
	}
}

func TestAccountOperationAllowlist(t *testing.T) {
	for _, kind := range []string{"account_keys", "account_pairing_begin", "account_add_key_begin", "account_add_key_complete", "account_remove_key", "account_recovery_veto"} {
		if !isAccountOperation(kind) {
			t.Fatal(kind)
		}
	}
	for _, kind := range []string{"select_character", "gateway_session_begin", "account_create_begin", "account_recovery_finalize"} {
		if isAccountOperation(kind) {
			t.Fatal(kind)
		}
	}
	if !isRecovery("account_recovery_finalize") || isRecovery("account_recovery_veto") {
		t.Fatal("recovery scope")
	}
}

func TestAgentRejectsIncompleteAdmission(t *testing.T) {
	for _, reply := range []string{`{"type":"gateway_agent_result","ok":true,"accepted":false}`, `{"type":"gateway_agent_result","ok":false,"accepted":true}`} {
		t.Run(reply, func(t *testing.T) {
			s := testServer(t)
			s.cfg.AgentEnabled = true
			s.cfg.JavaTimeout = time.Second
			s.java.Dialer = func(context.Context, string) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer a.Close()
					_, _ = bufio.NewReader(a).ReadBytes('\n')
					_, _ = a.Write([]byte("{\"type\":\"hello\"}\n" + reply + "\n"))
				}()
				return b, nil
			}
			server := httptest.NewServer(s.Handler())
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ws, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/ws", nil)
			if ws != nil {
				ws.Close(websocket.StatusNormalClosure, "")
			}
			if err == nil || resp == nil || resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("err=%v response=%v", err, resp)
			}
		})
	}
}
