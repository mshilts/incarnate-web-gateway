package httpapi

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mshilts/incarnate-web-gateway/internal/config"
	"github.com/mshilts/incarnate-web-gateway/internal/javawire"
)

func TestTerrainMaskBatchRequiresLiveBoundSessionAndValidBytes(t *testing.T) {
	for _, mode := range []string{"ok", "wrong-session", "missing-cookie", "bad-origin", "revoked-during-read", "wrong-sha", "backend-reject", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			s := testServer(t)
			record, err := s.sessions.Create("matt", "cred", "phone")
			if err != nil {
				t.Fatal(err)
			}
			s.attachments["attachment"] = record.ID
			if mode == "wrong-session" {
				s.attachments["attachment"] = "other"
			}
			key := "terrain-mask/" + strings.Repeat("a", 64)
			raw := []byte("RIFF1234WEBPhello")
			hash := sha256.Sum256(raw)
			digest := hex.EncodeToString(hash[:])
			if mode == "wrong-sha" {
				digest = strings.Repeat("b", 64)
			}
			s.java.Dialer = func(context.Context, string) (net.Conn, error) {
				left, right := net.Pipe()
				go func() {
					defer left.Close()
					line, _ := bufio.NewReader(left).ReadBytes('\n')
					var req map[string]any
					_ = json.Unmarshal(line, &req)
					valid, e := javawire.Verify([]byte(testConfig().HMACSecret), req)
					if e != nil || !valid {
						t.Error("request not signed")
					}
					if req["gatewaySessionId"] != record.ID || req["gatewayAttachmentId"] != "attachment" {
						t.Error("incorrect session binding")
					}
					if mode == "revoked-during-read" {
						s.attachmentMu.Lock()
						delete(s.attachments, "attachment")
						s.attachmentMu.Unlock()
					}
					result := map[string]any{"type": "gateway_terrain_mask_result", "ok": mode != "backend-reject", "gatewayAttachmentId": "attachment", "mapId": "World", "viewportRevision": 1, "files": []any{map[string]any{"maskAssetKey": key, "sha256": digest, "data": base64.StdEncoding.EncodeToString(raw)}}}
					body, _ := json.Marshal(result)
					_, _ = left.Write(append(body, '\n'))
				}()
				return right, nil
			}
			body := `{"attachmentId":"attachment","mapId":"World","viewportRevision":1,"cells":[{"x":1,"y":2,"maskAssetKey":"` + key + `"}]}`
			if mode == "duplicate" {
				body = `{"attachmentId":"attachment","mapId":"World","viewportRevision":1,"cells":[{"x":1,"y":2,"maskAssetKey":"` + key + `"},{"x":1,"y":2,"maskAssetKey":"` + key + `"}]}`
			}
			req := httptest.NewRequest(http.MethodPost, "/play/terrain-masks", strings.NewReader(body))
			req.Header.Set("Origin", config.DefaultPublicOrigin)
			if mode == "bad-origin" {
				req.Header.Set("Origin", "https://attacker.example")
			}
			if mode != "missing-cookie" {
				req.AddCookie(&http.Cookie{Name: config.DefaultSessionCookieName, Value: record.ID})
			}
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			want := http.StatusForbidden
			switch mode {
			case "ok":
				want = http.StatusOK
			case "missing-cookie":
				want = http.StatusUnauthorized
			case "wrong-sha":
				want = http.StatusBadGateway
			case "duplicate":
				want = http.StatusBadRequest
			}
			if rec.Code != want {
				t.Fatalf("got %d want %d body %s", rec.Code, want, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing no-store")
			}
			if mode != "ok" && strings.Contains(rec.Body.String(), base64.StdEncoding.EncodeToString(raw)) {
				t.Fatal("rejected request leaked bytes")
			}
		})
	}
}
