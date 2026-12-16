package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTelegramNotifySendsMessage(t *testing.T) {
	var got struct {
		ChatID                string `json:"chat_id"`
		Text                  string `json:"text"`
		DisableWebPagePreview bool   `json:"disable_web_page_preview"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bottoken/sendMessage" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer server.Close()

	notifier := &Telegram{
		Token:      "token",
		ChatID:     "12345",
		APIBaseURL: server.URL,
		Client:     server.Client(),
	}
	err := notifier.Notify(context.Background(), Event{
		Action:     "score_threshold",
		Kind:       "blocked",
		Email:      "alice",
		IP:         "198.51.100.10",
		Reason:     "blocked outbound hit",
		Profile:    "default",
		Score:      50,
		Threshold:  50,
		Target:     "example.com:22",
		TargetPort: 22,
		Network:    "tcp",
		Inbound:    "inbound-1",
		Outbound:   "blocked",
		Timestamp:  time.Date(2026, 6, 11, 1, 2, 3, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ChatID != "12345" {
		t.Fatalf("chat id = %s", got.ChatID)
	}
	if !got.DisableWebPagePreview {
		t.Fatal("expected disabled previews")
	}
	for _, want := range []string{
		"3x-abuse-guard - 风险通知",
		"结论: blocked 风险已达到通知阈值",
		"用户: alice",
		"来源 IP: 198.51.100.10",
		"风险类型: blocked",
		"累计分数: 50 / 50",
		"策略: default",
		"目标: example.com:22",
		"目标端口: tcp/22",
		"入站: inbound-1",
		"出站: blocked",
		"说明: 命中 blocked 高风险出站规则",
	} {
		if !strings.Contains(got.Text, want) {
			t.Fatalf("message %q missing %q", got.Text, want)
		}
	}
}

func TestNewSkipsTelegramWhenCredentialsMissing(t *testing.T) {
	if _, ok := New(Config{TelegramBotToken: "token"}).(Noop); !ok {
		t.Fatal("expected noop without chat id")
	}
	if _, ok := New(Config{TelegramChatID: "12345"}).(Noop); !ok {
		t.Fatal("expected noop without token")
	}
}

func TestMultiNotifierCallsWebhookAndTelegram(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer server.Close()

	notifier := Multi{Notifiers: []Notifier{
		NewWebhook(server.URL),
		&Telegram{
			Token:      "token",
			ChatID:     "12345",
			APIBaseURL: server.URL,
			Client:     server.Client(),
		},
	}}
	if err := notifier.Notify(context.Background(), Event{Action: "score_threshold", Timestamp: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d", calls)
	}
}

func TestWebhookReturnsStatusError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	notifier := NewWebhook(server.URL)
	err := notifier.Notify(context.Background(), Event{Action: "client_disabled", Timestamp: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "webhook returned status 503") {
		t.Fatalf("err = %v", err)
	}
}

func TestTelegramNotifyReturnsStatusError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad chat", http.StatusBadRequest)
	}))
	defer server.Close()

	notifier := &Telegram{
		Token:      "token",
		ChatID:     "12345",
		APIBaseURL: server.URL,
		Client:     server.Client(),
	}
	err := notifier.Notify(context.Background(), Event{Action: "client_disabled", Timestamp: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "telegram api returned status 400") {
		t.Fatalf("err = %v", err)
	}
}

func TestTelegramErrorsRedactToken(t *testing.T) {
	const token = "123456:test-only-secret"
	for _, tc := range []struct {
		name         string
		base         string
		response     *http.Response
		transportErr error
		want         string
	}{
		{name: "invalid URL", base: "https://[", want: "could not be created"},
		{name: "network error", transportErr: errors.New("dial failed for " + url.QueryEscape(token)), want: "request failed"},
		{name: "API error", response: &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader("bad chat for " + token))}, want: "status 400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notifier := &Telegram{
				Token: token, ChatID: "12345", APIBaseURL: tc.base,
				Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return tc.response, tc.transportErr
				})},
			}
			err := notifier.NotifyText(context.Background(), "test")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q", tc.want)
			}
			for _, form := range []string{token, url.QueryEscape(token)} {
				if strings.Contains(err.Error(), form) {
					t.Fatal("error exposes the bot token")
				}
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestTelegramNotifyTextSendsPlainMessage(t *testing.T) {
	var got struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer server.Close()

	notifier := &Telegram{
		Token:      "token",
		ChatID:     "12345",
		APIBaseURL: server.URL,
		Client:     server.Client(),
	}
	if err := notifier.NotifyText(context.Background(), "daily report"); err != nil {
		t.Fatal(err)
	}
	if got.ChatID != "12345" || got.Text != "daily report" {
		t.Fatalf("message = %#v", got)
	}
}

func TestTelegramNotifyTextSplitsLongMessage(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var got struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		if len(got.Text) > 3900 {
			t.Fatalf("chunk too long: %d", len(got.Text))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer server.Close()

	notifier := &Telegram{
		Token:      "token",
		ChatID:     "12345",
		APIBaseURL: server.URL,
		Client:     server.Client(),
	}
	if err := notifier.NotifyText(context.Background(), strings.Repeat("a", 3901)); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d", calls)
	}
}

func TestSplitTelegramTextKeepsUTF8Intact(t *testing.T) {
	text := "ab" + strings.Repeat("中", 1301)
	chunks := splitTelegramText(text, 3900)
	if len(chunks) != 2 || strings.Join(chunks, "") != text {
		t.Fatal("chunks did not preserve the message")
	}
	for _, chunk := range chunks {
		if len(chunk) > 3900 || !utf8.ValidString(chunk) {
			t.Fatal("invalid Telegram chunk")
		}
	}
}

func TestWebhookErrorsNeverIncludeEndpointOrBody(t *testing.T) {
	const secret = "test-only-secret"
	for _, tc := range []struct {
		endpoint       string
		transportError bool
	}{
		{"http://[" + secret, false}, {"https://example.invalid/" + secret + "?key=" + secret, true}, {"https://example.invalid/abc", false},
	} {
		w := Webhook{URL: tc.endpoint, Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			if tc.transportError {
				return nil, errors.New("failed " + secret)
			}
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(secret))}, nil
		})}}
		if err := w.Notify(context.Background(), Event{}); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("unsafe error: %v", err)
		}
	}
}
