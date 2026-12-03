package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mshilts/incarnate-web-gateway/internal/config"
)

// This opt-in integration test uses a Java fixture with a synthetic live owner,
// real signed command dispatch and scoped egress, a disposable PostgreSQL
// credential, and a controllable object reader. It does not exercise websocket
// BeginSession; the fixture and gateway are deliberately given the same IDs.
func TestTerrainBatchJavaAuthorizationIntegration(t *testing.T) {
	classpath := os.Getenv("INCARNATE_TERRAIN_FIXTURE_CLASSPATH")
	if classpath == "" {
		t.Skip("set INCARNATE_TERRAIN_FIXTURE_CLASSPATH to the compiled Java fixture")
	}
	s := testServer(t)
	s.java.Timeout = 10 * time.Second
	record, err := s.sessions.Create("matt", "fixture-credential", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	attachment := strings.Repeat("a", 43)
	s.attachments[attachment] = record.ID
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "java", "-cp", classpath, "incarnate.ai.GatewayTerrainHttpFixture", record.ID, attachment)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = fmt.Fprintln(input, "QUIT")
		_ = input.Close()
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("fixture stderr: %s", stderr.String())
		}
	})
	lines := bufio.NewScanner(output)
	read := func() string {
		t.Helper()
		if !lines.Scan() {
			t.Fatalf("fixture ended: %v", lines.Err())
		}
		return lines.Text()
	}
	ready := strings.Fields(read())
	if len(ready) != 2 || ready[0] != "READY" {
		t.Fatalf("invalid fixture readiness %q", ready)
	}
	s.java.Addr = "127.0.0.1:" + ready[1]
	control := func(op, want string) {
		t.Helper()
		if _, e := fmt.Fprintln(input, op); e != nil {
			t.Fatal(e)
		}
		if got := read(); got != want {
			t.Fatalf("%s returned %q, want %q", op, got, want)
		}
	}
	request := func() *httptest.ResponseRecorder {
		key := "terrain-mask/" + strings.Repeat("a", 64)
		body := fmt.Sprintf(`{"attachmentId":%q,"mapId":"World","viewportRevision":1,"cells":[{"x":1,"y":2,"maskAssetKey":%q}]}`, attachment, key)
		req := httptest.NewRequest(http.MethodPost, "/play/terrain-masks", strings.NewReader(body))
		req.Header.Set("Origin", config.DefaultPublicOrigin)
		req.AddCookie(&http.Cookie{Name: config.DefaultSessionCookieName, Value: record.ID})
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	// Before revocation, the actual HTTP handler must receive and validate the
	// scoped Java response and return a nonempty immutable WebP.
	ok := request()
	if ok.Code != http.StatusOK || ok.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("positive status %d body %s", ok.Code, ok.Body.String())
	}
	var result struct {
		Files []struct {
			Data string `json:"data"`
		} `json:"files"`
	}
	if err = json.Unmarshal(ok.Body.Bytes(), &result); err != nil || len(result.Files) != 1 {
		t.Fatalf("invalid positive response: %v %s", err, ok.Body.String())
	}
	decoded, err := base64.StdEncoding.DecodeString(result.Files[0].Data)
	if err != nil || len(decoded) == 0 {
		t.Fatal("positive response missing bytes")
	}
	// A concurrent catalog write must wait for authorized socket egress.
	// The fixture performs a no-op UPDATE so the next case sees unchanged data.
	control("ARM", "OK")
	editRead := make(chan *httptest.ResponseRecorder, 1)
	go func() { editRead <- request() }()
	control("WAIT_STARTED", "STARTED")
	control("START_EDIT", "OK")
	control("EXPECT_EDIT_BLOCKED", "BLOCKED")
	control("RELEASE", "OK")
	select {
	case response := <-editRead:
		if response.Code != http.StatusOK {
			t.Fatalf("concurrent edit response status %d: %s", response.Code, response.Body.String())
		}
	case <-ctx.Done():
		t.Fatal("authorized concurrent edit request did not finish")
	}
	control("WAIT_EDIT", "DONE")
	// Arm a fresh uncached object read, revoke the credential only after the
	// reader has started, then ensure the eventual response contains no artwork.
	control("ARM", "OK")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request() }()
	control("WAIT_STARTED", "STARTED")
	control("REVOKE", "OK")
	control("RELEASE", "OK")
	select {
	case denied := <-done:
		if denied.Code == http.StatusOK || bytes.Contains(denied.Body.Bytes(), []byte(result.Files[0].Data)) {
			t.Fatalf("revoked request leaked bytes: %d %s", denied.Code, denied.Body.String())
		}
	case <-ctx.Done():
		t.Fatal("revoked request did not finish")
	}
	_, _ = io.Discard.Write(decoded)
}
