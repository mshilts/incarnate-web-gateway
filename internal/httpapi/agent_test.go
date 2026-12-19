package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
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
	for _, kind := range []string{"account_keys", "account_pairing_begin", "account_add_key_begin", "account_add_key_complete", "account_remove_key"} {
		if !isAccountOperation(kind) {
			t.Fatal(kind)
		}
	}
	for _, kind := range []string{"select_character", "gateway_session_begin", "account_create_begin", "account_recovery_finalize", "account_recovery_status", "account_recovery_veto"} {
		if isAccountOperation(kind) {
			t.Fatal(kind)
		}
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
			ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/agent/ws", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close(websocket.StatusNormalClosure, "")
			if _, _, err = ws.Read(ctx); err == nil {
				t.Fatal("admission failure leaked a frame")
			}

		})
	}
}

func TestMachineBadUpgradeDoesNotDial(t *testing.T) {
	s := testServer(t)
	s.cfg.AgentEnabled = true
	dialed := false
	s.java.Dialer = func(context.Context, string) (net.Conn, error) { dialed = true; return nil, errors.New("unexpected") }
	req := httptest.NewRequest("GET", "/agent/ws", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if dialed || rec.Code == http.StatusSwitchingProtocols {
		t.Fatalf("dialed=%v status=%d", dialed, rec.Code)
	}
}
func TestMachinePhases(t *testing.T) {
	p := agentPhase{state: "initial"}
	if p.accept("select_character") || !p.accept("client_capabilities") || !p.accept("auth_begin") || p.accept("select_character") || !p.accept("auth_complete") || p.accept("auth_complete") {
		t.Fatal("invalid login phase")
	}
	p.state = "ready"
	for _, kind := range []string{"auth_begin", "account_keys", "god_mode", "gateway_session_begin"} {
		if kind == "gateway_session_begin" {
			if _, err := strictAgentType([]byte(`{"type":"gateway_session_begin"}`)); err == nil {
				t.Fatal(kind)
			}
			continue
		}
		if p.accept(kind) {
			t.Fatal(kind)
		}
	}
	if !p.accept("select_character") {
		t.Fatal("play denied")
	}
	p.state = "account_initial"
	if p.accept("account_recovery_status") || p.accept("account_recovery_veto") || p.accept("account_recovery_finalize") {
		t.Fatal("unauthenticated recovery accepted")
	}
}

func TestAgentNestingBound(t *testing.T) {
	good := `{"type":"ping","data":` + strings.Repeat("[", 63) + "0" + strings.Repeat("]", 63) + "}"
	bad := `{"type":"ping","data":` + strings.Repeat("[", 64) + "0" + strings.Repeat("]", 64) + "}"
	if _, err := strictAgentType([]byte(good)); err != nil {
		t.Fatal(err)
	}
	if _, err := strictAgentType([]byte(bad)); err == nil {
		t.Fatal("accepted excessive nesting")
	}
}

func TestMachineQuotasAndIsolation(t *testing.T) {
	var q machineQuotas
	for i := 0; i < 8; i++ {
		if !q.acquire("agent_ws", "192.0.2.1", false) {
			t.Fatal(i)
		}
	}
	if q.acquire("agent_ws", "192.0.2.1", false) || !q.acquire("agent_ws", "192.0.2.2", false) {
		t.Fatal("agent quota")
	}
	for i := 0; i < 2; i++ {
		if !q.acquire("account_ws", "192.0.2.1", true) {
			t.Fatal(i)
		}
	}
	if q.acquire("account_ws", "192.0.2.1", true) {
		t.Fatal("account quota")
	}
	q.release("agent_ws", "192.0.2.1")
	if !q.acquire("agent_ws", "192.0.2.1", false) {
		t.Fatal("release")
	}
	s := testServer(t)
	s.cfg.AgentEnabled = true
	for i := 0; i < 21; i++ {
		req := httptest.NewRequest("GET", "/agent/ws", nil)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
	}
	if !s.authLimit.Allow("agent_ws:192.0.2.1") {
		t.Fatal("machine request consumed browser budget")
	}
}
func TestAccountOneOperation(t *testing.T) {
	p := agentPhase{state: "account_ready"}
	if !p.accept("account_keys") || p.accept("account_remove_key") {
		t.Fatal("multiple operations")
	}
	p.state = "account_ready"
	if !p.accept("account_add_key_begin") || p.accept("account_keys") || !p.accept("account_add_key_complete") || p.accept("account_add_key_complete") {
		t.Fatal("add key sequence")
	}
}
func TestAgentRejectsInvalidUTF8(t *testing.T) {
	data := append([]byte(`{"type":"ping","x":"`), 0xff)
	data = append(data, []byte(`"}`)...)
	if _, err := strictAgentType(data); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
}

func TestRecoveryPhasesAreSingleUse(t *testing.T) {
	for _, kind := range []string{"account_email_request", "account_email_verify"} {
		p := agentPhase{state: "account_initial"}
		if !p.accept(kind) || p.accept(kind) || p.accept("auth_begin") {
			t.Fatal("recovery phase not single use", kind)
		}
	}
	p := agentPhase{state: "account_initial"}
	if !p.accept("account_enroll_begin") || p.accept("account_email_verify") || !p.accept("account_enroll_complete") || p.accept("account_enroll_complete") {
		t.Fatal("invalid enrollment state")
	}
}

func TestAccountRecoveryOperationsRequireAuthentication(t *testing.T) {
	for _, kind := range []string{"account_email_status", "account_email_veto", "account_recovery_email_get", "account_recovery_email_set"} {
		unauthenticated := agentPhase{state: "account_initial"}
		if unauthenticated.accept(kind) {
			t.Fatalf("unauthenticated %s accepted", kind)
		}
		authenticated := agentPhase{state: "account_ready"}
		if !authenticated.accept(kind) || authenticated.accept(kind) {
			t.Fatalf("%s was not single-use", kind)
		}
	}
}

func TestBrowserOwnerCommandsForwarded(t *testing.T) {
	for _, kind := range []string{"account_agent_list", "account_agent_invite", "account_agent_revoke", "account_email_status", "account_email_veto"} {
		actual, err := browserCommandType([]byte(`{"type":"` + kind + `"}`))
		if err != nil || actual != kind {
			t.Fatalf("rejected %s: %v", kind, err)
		}
	}
}
