package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
)

const terrainMaskMaxResponse = 1 << 20

var terrainMaskKey = regexp.MustCompile(`^terrain-mask/[0-9a-f]{64}$`)
var terrainMaskSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

type terrainCell struct {
	X            int    `json:"x"`
	Y            int    `json:"y"`
	MaskAssetKey string `json:"maskAssetKey"`
}
type terrainBatch struct {
	AttachmentID     string        `json:"attachmentId"`
	MapID            string        `json:"mapId"`
	ViewportRevision int64         `json:"viewportRevision"`
	Cells            []terrainCell `json:"cells"`
}
type terrainFile struct {
	MaskAssetKey string `json:"maskAssetKey"`
	SHA256       string `json:"sha256"`
	Data         string `json:"data"`
}

func randomAttachmentID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *Server) ownsAttachment(attachment, session string) bool {
	s.attachmentMu.RLock()
	defer s.attachmentMu.RUnlock()
	owner, ok := s.attachments[attachment]
	return ok && owner == session
}

func (s *Server) terrainMasks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOrigin(w, r) {
		return
	}
	cookie, err := r.Cookie(s.cfg.SessionCookieName)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "valid session is required")
		return
	}
	record, err := s.sessions.Get(cookie.Value)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "valid session is required")
		return
	}
	var batch terrainBatch
	if !decodeJSON(w, r, &batch) {
		return
	}
	if batch.AttachmentID == "" || len(batch.MapID) == 0 || len(batch.MapID) > 256 || batch.ViewportRevision < 0 || len(batch.Cells) == 0 || len(batch.Cells) > 64 {
		writeError(w, http.StatusBadRequest, "invalid terrain request")
		return
	}
	requested := make(map[string]bool)
	bindings := make(map[terrainCell]bool)
	for _, cell := range batch.Cells {
		if bindings[cell] || !terrainMaskKey.MatchString(cell.MaskAssetKey) {
			writeError(w, http.StatusBadRequest, "invalid terrain request")
			return
		}
		bindings[cell] = true
		requested[cell.MaskAssetKey] = true
	}
	if !s.ownsAttachment(batch.AttachmentID, record.ID) {
		writeError(w, http.StatusForbidden, "attachment is no longer active")
		return
	}
	select {
	case s.terrainRequests <- struct{}{}:
		defer func() { <-s.terrainRequests }()
	default:
		writeError(w, http.StatusTooManyRequests, "terrain service busy")
		return
	}
	// Java owns authorization: its response is admitted only after a second live
	// disclosure/selection check. A digest or gateway session alone grants nothing.
	result, err := s.java.TerrainMaskBatch(r.Context(), record.Account, record.ID, batch.AttachmentID, batch.MapID, batch.ViewportRevision, batch.Cells)
	if err != nil {
		writeError(w, http.StatusForbidden, "terrain request rejected")
		return
	}
	if result.AttachmentID != batch.AttachmentID || result.MapID != batch.MapID || result.ViewportRevision != batch.ViewportRevision || len(result.Files) != len(requested) {
		writeError(w, http.StatusBadGateway, "invalid terrain response")
		return
	}
	files := make([]terrainFile, 0, len(result.Files))
	for _, f := range result.Files {
		if !requested[f.MaskAssetKey] || !terrainMaskSHA.MatchString(f.SHA256) {
			writeError(w, http.StatusBadGateway, "invalid terrain response")
			return
		}
		delete(requested, f.MaskAssetKey)
		data, err := base64.StdEncoding.Strict().DecodeString(f.Data)
		if err != nil || len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
			writeError(w, http.StatusBadGateway, "invalid terrain response")
			return
		}
		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != f.SHA256 {
			writeError(w, http.StatusBadGateway, "invalid terrain response")
			return
		}
		files = append(files, terrainFile{MaskAssetKey: f.MaskAssetKey, SHA256: f.SHA256, Data: f.Data})
	}
	body, err := json.Marshal(map[string]any{"files": files})
	if err != nil || len(body) > terrainMaskMaxResponse {
		writeError(w, http.StatusBadGateway, "invalid terrain response")
		return
	}
	if _, err = s.sessions.Get(record.ID); err != nil || !s.ownsAttachment(batch.AttachmentID, record.ID) {
		writeError(w, http.StatusForbidden, "attachment is no longer active")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
