package javawire

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	MaxResponseBytes = 256 * 1024
)

var (
	ErrRejected = errors.New("java gateway command rejected")
	ErrProtocol = errors.New("java gateway protocol violation")
)

type RejectedError struct {
	Message string
}

func (e RejectedError) Error() string {
	if e.Message == "" {
		return ErrRejected.Error()
	}
	return ErrRejected.Error() + ": " + e.Message
}

func (e RejectedError) Unwrap() error {
	return ErrRejected
}

func RejectionMessage(err error) string {
	var rejected RejectedError
	if errors.As(err, &rejected) {
		return strings.TrimSpace(rejected.Message)
	}
	return ""
}

type Client struct {
	Addr      string
	Signer    Signer
	Timeout   time.Duration
	MaxLine   int
	Dialer    func(context.Context, string) (net.Conn, error)
	Now       func() time.Time
	NonceFunc func() (string, error)
}

type Credential struct {
	Label             string   `json:"label"`
	Active            bool     `json:"active,omitempty"`
	CredentialID      string   `json:"credentialId"`
	PublicKeyCOSE     string   `json:"publicKeyCose"`
	SignCount         uint32   `json:"signCount"`
	Transports        []string `json:"transports"`
	RPID              string   `json:"rpId"`
	Origin            string   `json:"origin"`
	DeviceType        string   `json:"deviceType,omitempty"`
	BackupEligible    bool     `json:"backupEligible,omitempty"`
	BackedUp          bool     `json:"backedUp,omitempty"`
	AllowedCharacters []string `json:"allowedCharacters"`
}

type LookupResult struct {
	Type        string       `json:"type"`
	OK          bool         `json:"ok"`
	Accepted    bool         `json:"accepted,omitempty"`
	Account     string       `json:"account"`
	Credentials []Credential `json:"credentials"`
	Message     string       `json:"message,omitempty"`
}

type RegisterResult struct {
	Type            string `json:"type"`
	OK              bool   `json:"ok"`
	Accepted        bool   `json:"accepted,omitempty"`
	Account         string `json:"account"`
	Label           string `json:"label"`
	Message         string `json:"message,omitempty"`
	PendingApproval bool   `json:"pendingApproval,omitempty"`
}

type PairingClaimResult struct {
	Type            string `json:"type"`
	OK              bool   `json:"ok"`
	Accepted        bool   `json:"accepted,omitempty"`
	Account         string `json:"account"`
	Message         string `json:"message,omitempty"`
	EnrollmentGrant string `json:"enrollmentGrant,omitempty"`
}

type SessionResult struct {
	Hello           json.RawMessage `json:"-"`
	Type            string          `json:"type"`
	OK              bool            `json:"ok"`
	Accepted        bool            `json:"accepted,omitempty"`
	Account         string          `json:"account"`
	CredentialLabel string          `json:"credentialLabel"`
	Message         string          `json:"message,omitempty"`
}

type CounterResult struct {
	Type            string `json:"type"`
	OK              bool   `json:"ok"`
	Accepted        bool   `json:"accepted,omitempty"`
	Message         string `json:"message,omitempty"`
	PrivilegedGrant string `json:"privilegedGrant,omitempty"`
}

type ChallengeResult struct {
	Type      string `json:"type"`
	OK        bool   `json:"ok"`
	Challenge string `json:"challenge"`
}

func (c Client) PasskeyChallenge(ctx context.Context) (string, error) {
	var result ChallengeResult
	if err := c.roundTrip(ctx, map[string]any{"type": "gateway_passkey_challenge"}, "gateway_passkey_challenge_result", &result); err != nil {
		return "", err
	}
	if !result.OK || result.Challenge == "" {
		return "", fmt.Errorf("%w: missing passkey challenge", ErrProtocol)
	}
	if _, err := base64.RawURLEncoding.DecodeString(result.Challenge); err != nil {
		return "", fmt.Errorf("%w: invalid passkey challenge", ErrProtocol)
	}
	return result.Challenge, nil
}

func (c Client) LookupPasskeys(ctx context.Context, account string) (LookupResult, error) {
	var result LookupResult
	if err := c.roundTrip(ctx, map[string]any{
		"type":    "gateway_passkey_lookup",
		"account": account,
	}, "gateway_passkey_lookup_result", &result); err != nil {
		return LookupResult{}, err
	}
	if result.Account != "" && result.Account != account {
		return LookupResult{}, fmt.Errorf("%w: lookup account mismatch", ErrProtocol)
	}
	return result, nil
}

func (c Client) RegisterPasskey(ctx context.Context, account, label string, credential Credential) (RegisterResult, error) {
	return c.RegisterPasskeyWithGrant(ctx, account, label, credential, "")
}

func (c Client) RegisterPasskeyWithGrant(ctx context.Context, account, label string, credential Credential, grant string) (RegisterResult, error) {
	payload := map[string]any{
		"type": "gateway_passkey_register", "account": account, "label": label, "credential": credential,
	}
	if grant != "" {
		payload["enrollmentGrant"] = grant
	}
	var result RegisterResult
	if err := c.roundTrip(ctx, payload, "gateway_passkey_register_result", &result); err != nil {
		return RegisterResult{}, err
	}
	if result.Account != "" && result.Account != account {
		return RegisterResult{}, fmt.Errorf("%w: register account mismatch", ErrProtocol)
	}
	if grant != "" && !strings.HasPrefix(grant, "email.") && !result.PendingApproval {
		return RegisterResult{}, fmt.Errorf("%w: enrollment approval missing", ErrProtocol)
	}
	return result, nil
}

func (c Client) SignupPasskey(ctx context.Context, account, label string, credential Credential) (RegisterResult, error) {
	var result RegisterResult
	if err := c.roundTrip(ctx, map[string]any{
		"type":       "gateway_passkey_signup",
		"account":    account,
		"label":      label,
		"credential": credential,
	}, "gateway_passkey_signup_result", &result); err != nil {
		return RegisterResult{}, err
	}
	if result.Account != "" && result.Account != account {
		return RegisterResult{}, fmt.Errorf("%w: signup account mismatch", ErrProtocol)
	}
	return result, nil
}

func (c Client) ClaimPairing(ctx context.Context, token string) (PairingClaimResult, error) {
	var result PairingClaimResult
	if err := c.roundTrip(ctx, map[string]any{
		"type":         "gateway_pairing_claim",
		"pairingToken": token,
	}, "gateway_pairing_claim_result", &result); err != nil {
		return PairingClaimResult{}, err
	}
	if strings.TrimSpace(result.Account) == "" {
		return PairingClaimResult{}, fmt.Errorf("%w: pairing claim returned empty account", ErrProtocol)
	}
	return result, nil
}

func (c Client) UpdateCounter(ctx context.Context, account, credentialID string, signCount uint32, assertion map[string]string) (CounterResult, error) {
	var result CounterResult
	if err := c.roundTrip(ctx, map[string]any{
		"type":               "gateway_passkey_counter",
		"account":            account,
		"credentialId":       credentialID,
		"signCount":          signCount,
		"clientDataJSON":     assertion["clientDataJSON"],
		"authenticatorData":  assertion["authenticatorData"],
		"assertionSignature": assertion["assertionSignature"],
		"challenge":          assertion["challenge"],
	}, "gateway_passkey_counter_result", &result); err != nil {
		return CounterResult{}, err
	}
	return result, nil
}

func (c Client) BeginSession(ctx context.Context, account, credentialID, credentialLabel, sessionID, attachmentID string, expiresAt time.Time, privilegedGrant string) (net.Conn, *bufio.Reader, SessionResult, error) {
	conn, reader, err := c.open(ctx)
	if err != nil {
		return nil, nil, SessionResult{}, err
	}
	closeOnError := true
	defer func() {
		if closeOnError {
			_ = conn.Close()
		}
	}()
	payload := map[string]any{
		"type":                "gateway_session_begin",
		"account":             account,
		"credentialId":        credentialID,
		"credentialLabel":     credentialLabel,
		"gatewaySessionId":    sessionID,
		"gatewayAttachmentId": attachmentID,
		"clientKind":          "browser",
		"expiresAt":           expiresAt.UnixMilli(),
	}
	if privilegedGrant != "" {
		payload["privilegedGrant"] = privilegedGrant
	}
	var result SessionResult
	if err := c.writeSigned(conn, payload); err != nil {
		return nil, nil, SessionResult{}, err
	}
	var hello json.RawMessage
	if err := c.readTypedCapturingHello(reader, "gateway_session_result", &result, &hello); err != nil {
		return nil, nil, SessionResult{}, err
	}
	if len(hello) == 0 {
		return nil, nil, SessionResult{}, fmt.Errorf("%w: missing server hello", ErrProtocol)
	}
	result.Hello = hello
	if result.Account != "" && result.Account != account {
		return nil, nil, SessionResult{}, fmt.Errorf("%w: session account mismatch", ErrProtocol)
	}
	_ = conn.SetDeadline(time.Time{})
	closeOnError = false
	return conn, reader, result, nil
}

func (c Client) roundTrip(ctx context.Context, payload map[string]any, expectedType string, dst any) error {
	conn, reader, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := c.writeSigned(conn, payload); err != nil {
		return err
	}
	return c.readTyped(reader, expectedType, dst)
}

func (c Client) open(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dial := c.Dialer
	if dial == nil {
		var d net.Dialer
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	conn, err := dial(ctx, c.Addr)
	if err != nil {
		return nil, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	maxLine := c.MaxLine
	if maxLine <= 0 {
		maxLine = MaxResponseBytes
	}
	return conn, bufio.NewReaderSize(conn, maxLine), nil
}

func (c Client) writeSigned(conn net.Conn, payload map[string]any) error {
	signer := c.Signer
	if c.Now != nil {
		signer.Now = c.Now
	}
	signed, err := signer.SignWithNonce(payload, c.NonceFunc)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	_, err = conn.Write(encoded)
	return err
}

func (c Client) readTyped(reader *bufio.Reader, expectedType string, dst any) error {
	return c.readTypedCapturingHello(reader, expectedType, dst, nil)
}

func (c Client) readTypedCapturingHello(reader *bufio.Reader, expectedType string, dst any, hello *json.RawMessage) error {
	maxLine := c.MaxLine
	if maxLine <= 0 {
		maxLine = MaxResponseBytes
	}
	for skipped := 0; skipped < 8; skipped++ {
		line, err := readLineBounded(reader, maxLine)
		if err != nil {
			return err
		}
		var envelope struct {
			Type     string `json:"type"`
			OK       bool   `json:"ok"`
			Accepted bool   `json:"accepted"`
			Message  string `json:"message"`
		}
		if err := json.Unmarshal(line, &envelope); err != nil {
			return fmt.Errorf("%w: invalid json response", ErrProtocol)
		}
		if envelope.Type != expectedType {
			if isSkippableStartupFrame(envelope.Type) {
				if envelope.Type == "hello" && hello != nil {
					if len(*hello) != 0 {
						return fmt.Errorf("%w: duplicate server hello", ErrProtocol)
					}
					*hello = append(json.RawMessage(nil), line...)
				}
				continue
			}
			return fmt.Errorf("%w: expected %s got %s", ErrProtocol, expectedType, envelope.Type)
		}
		if !envelope.OK && !envelope.Accepted {
			return RejectedError{Message: envelope.Message}
		}
		if err := json.Unmarshal(line, dst); err != nil {
			return fmt.Errorf("%w: invalid typed response", ErrProtocol)
		}
		return nil
	}
	return fmt.Errorf("%w: expected %s after startup frames", ErrProtocol, expectedType)
}

func isSkippableStartupFrame(frameType string) bool {
	switch frameType {
	case "hello", "prompt", "session_state":
		return true
	default:
		return false
	}
}

func readLineBounded(reader *bufio.Reader, maxLine int) ([]byte, error) {
	line, isPrefix, err := reader.ReadLine()
	if err != nil {
		return nil, err
	}
	if isPrefix || len(line) > maxLine {
		return nil, fmt.Errorf("%w: response line too large", ErrProtocol)
	}
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty response", ErrProtocol)
	}
	return []byte(trimmed), nil
}

func DecodeBase64URL(value string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(value)
}

func EncodeBase64URL(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

// BeginAgent binds a fresh Java connection before exposing it to a client.
func (c Client) BeginAgent(ctx context.Context) (net.Conn, *bufio.Reader, json.RawMessage, error) {
	return c.beginMachine(ctx, "agent")
}

// BeginAccount binds an account-management session.
func (c Client) BeginAccount(ctx context.Context) (net.Conn, *bufio.Reader, json.RawMessage, error) {
	return c.beginMachine(ctx, "account")
}
func (c Client) beginMachine(ctx context.Context, kind string) (net.Conn, *bufio.Reader, json.RawMessage, error) {
	conn, reader, err := c.open(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	fail := func(err error) (net.Conn, *bufio.Reader, json.RawMessage, error) {
		conn.Close()
		return nil, nil, nil, err
	}
	if err = c.writeSigned(conn, map[string]any{"type": "gateway_" + kind + "_begin"}); err != nil {
		return fail(err)
	}
	var result struct {
		OK       bool `json:"ok"`
		Accepted bool `json:"accepted"`
	}
	var hello json.RawMessage
	if err = c.readTypedCapturingHello(reader, "gateway_"+kind+"_result", &result, &hello); err != nil {
		return fail(err)
	}
	if !result.OK || !result.Accepted || len(hello) == 0 {
		return fail(fmt.Errorf("%w: agent admission rejected or missing hello", ErrProtocol))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, reader, hello, nil
}
