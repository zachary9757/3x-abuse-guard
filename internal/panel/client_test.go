package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDisableClient(t *testing.T) {
	var disabled map[string][]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/panel/api/clients/bulkDisable":
			if err := json.NewDecoder(r.Body).Decode(&disabled); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"obj": map[string]any{
					"changed": 1,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if len(disabled["emails"]) != 1 || disabled["emails"][0] != "alice" {
		t.Fatalf("unexpected disable request: %#v", disabled)
	}
}

func TestLoginRefreshesCSRFAndRetriesExpiredSession(t *testing.T) {
	logins, requests := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/base/csrf-token":
			if logins == 0 {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "anonymous"})
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": "prelogin"})
				return
			}
			cookie, err := r.Cookie("session")
			if err != nil || cookie.Value != "authenticated" {
				http.Error(w, "wrong session", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": "postlogin"})
		case "/base/login":
			if r.Header.Get("X-CSRF-Token") != "prelogin" && logins == 0 {
				http.Error(w, "wrong login csrf", http.StatusForbidden)
				return
			}
			logins++
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "authenticated"})
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case "/base/panel/api/clients/bulkDisable":
			requests++
			if r.Header.Get("X-CSRF-Token") != "postlogin" {
				http.Error(w, "stale csrf", http.StatusForbidden)
				return
			}
			if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
				t.Error("expected an API response even when the session expires")
			}
			if requests == 2 {
				http.Error(w, "expired", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": map[string]any{"changed": 1}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewWithLogin(server.URL+"/base", "admin", "secret", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if logins != 2 || requests != 3 {
		t.Fatalf("logins=%d requests=%d, want 2 and 3", logins, requests)
	}
}

func TestLoginCSRFRefreshFailureClearsCache(t *testing.T) {
	csrfCalls, logins, mutations := 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csrf-token":
			csrfCalls++
			if csrfCalls == 2 {
				http.Error(w, "refresh failed", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": "csrf"})
		case "/login":
			logins++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case "/panel/api/clients/bulkDisable":
			mutations++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": map[string]any{"changed": 1}})
		}
	}))
	defer server.Close()
	client, err := NewWithLogin(server.URL, "admin", "secret", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err == nil {
		t.Fatal("expected csrf refresh failure")
	}
	if client.loggedIn || client.csrfToken != "" || mutations != 0 {
		t.Fatal("failed refresh retained ready state or mutated")
	}
	if err := client.DisableClient(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if logins != 2 || csrfCalls != 4 {
		t.Fatalf("logins=%d csrfCalls=%d, want 2 and 4", logins, csrfCalls)
	}
}

func TestLoginWithoutCSRFEndpoint(t *testing.T) {
	csrfCalls, logins := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csrf-token":
			csrfCalls++
			http.NotFound(w, r)
		case "/login":
			logins++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case "/panel/api/clients/bulkDisable":
			if r.Header.Get("X-CSRF-Token") != "" {
				t.Error("unexpected csrf header")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": map[string]any{"changed": 1}})
		}
	}))
	defer server.Close()
	client, err := NewWithLogin(server.URL, "admin", "secret", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if csrfCalls != 1 || logins != 1 {
		t.Fatalf("csrfCalls=%d logins=%d, want 1 each", csrfCalls, logins)
	}
}

func TestClientDisabledStrictEnable(t *testing.T) {
	for _, tc := range []struct {
		name string
		obj  any
		want bool
		fail bool
	}{
		{"disabled", map[string]any{"client": map[string]any{"enable": false}}, true, false},
		{"enabled", map[string]any{"client": map[string]any{"enable": true}}, false, false},
		{"missing client", map[string]any{}, false, true},
		{"missing enable", map[string]any{"client": map[string]any{}}, false, true},
		{"string enable", map[string]any{"client": map[string]any{"enable": "false"}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.EscapedPath() != "/panel/api/clients/get/a%2Fb@example.com" {
					t.Errorf("unexpected escaped path: %s", r.URL.EscapedPath())
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": tc.obj})
			}))
			defer server.Close()
			client, err := New(server.URL, "secret", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ClientDisabled(context.Background(), "a/b@example.com")
			if (err != nil) != tc.fail || (!tc.fail && got != tc.want) {
				t.Fatalf("disabled=%v err=%v", got, err)
			}
		})
	}
}

func TestBearerForbiddenDoesNotLoginOrFallBack(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Error("missing bearer")
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer server.Close()
	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want forbidden, got %v", err)
	}
	if len(paths) != 1 || paths[0] != "/panel/api/clients/bulkDisable" {
		t.Fatalf("unexpected requests: %v", paths)
	}
}

func TestLoginForbiddenRetriesOnceWithoutLegacyFallback(t *testing.T) {
	logins, mutations, legacy := 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csrf-token":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": "csrf"})
		case "/login":
			logins++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case "/panel/api/clients/bulkDisable":
			mutations++
			http.Error(w, "denied", http.StatusForbidden)
		default:
			legacy++
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewWithLogin(server.URL, "admin", "secret", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want forbidden, got %v", err)
	}
	if logins != 2 || mutations != 2 || legacy != 0 {
		t.Fatalf("logins=%d mutations=%d legacy=%d", logins, mutations, legacy)
	}
}

func TestDisableClientOnlyFallsBackOnNotFound(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				http.Error(w, "failure", status)
			}))
			defer server.Close()
			client, err := New(server.URL, "secret", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.DisableClient(context.Background(), "alice"); err == nil {
				t.Fatal("expected failure")
			}
			if requests != 1 {
				t.Fatalf("requests=%d, want one", requests)
			}
		})
	}
}

func TestDisableClientWithLogin(t *testing.T) {
	const csrfToken = "csrf-token"
	const sessionCookie = "session-id"
	var disabled map[string][]string
	loginSeen := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csrf-token":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: sessionCookie})
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": csrfToken})
		case "/login":
			cookie, err := r.Cookie("session")
			if err != nil || cookie.Value != sessionCookie {
				http.Error(w, "missing session cookie", http.StatusUnauthorized)
				return
			}
			if r.Header.Get("X-CSRF-Token") != csrfToken {
				http.Error(w, "missing csrf", http.StatusForbidden)
				return
			}
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["username"] != "admin" || body["password"] != "secret" {
				http.Error(w, "bad credentials", http.StatusUnauthorized)
				return
			}
			loginSeen = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case "/panel/api/clients/bulkDisable":
			if !loginSeen {
				http.Error(w, "not logged in", http.StatusUnauthorized)
				return
			}
			if r.Header.Get("X-CSRF-Token") != csrfToken {
				http.Error(w, "missing csrf", http.StatusForbidden)
				return
			}
			if err := json.NewDecoder(r.Body).Decode(&disabled); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"obj":     map[string]any{"changed": 1},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewWithLogin(server.URL, "admin", "secret", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if len(disabled["emails"]) != 1 || disabled["emails"][0] != "alice" {
		t.Fatalf("unexpected disable request: %#v", disabled)
	}
}

func TestDisableClientFallsBackForOlderPanel(t *testing.T) {
	var updated map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panel/api/clients/bulkDisable":
			http.NotFound(w, r)
		case "/panel/api/clients/get/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"obj": map[string]any{
					"client":     map[string]any{"email": "alice", "enable": true},
					"inboundIds": []int{1},
				},
			})
		case "/panel/api/clients/update/alice":
			if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if updated["enable"] != false || updated["email"] != "alice" {
		t.Fatalf("unexpected legacy update: %#v", updated)
	}
}

func TestDisableClientReportsSkippedClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": map[string]any{
				"changed": 0,
				"skipped": []map[string]string{{
					"email":  "alice",
					"reason": "client not found",
				}},
			},
		})
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err == nil {
		t.Fatal("expected skipped client error")
	}
}

func TestDisableClientRequiresOneChangedClient(t *testing.T) {
	for _, tc := range []struct {
		name string
		obj  any
	}{
		{"zero changed", map[string]any{"changed": 0}},
		{"missing result", nil},
		{"unexpected count", map[string]any{"changed": 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				response := map[string]any{"success": true}
				if tc.obj != nil {
					response["obj"] = tc.obj
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()

			client, err := New(server.URL, "secret", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.DisableClient(context.Background(), "alice"); err == nil {
				t.Fatal("expected unconfirmed disable to fail")
			}
		})
	}
}

func TestDisableClientDoesNotFallBackOnForbidden(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, "denied", http.StatusForbidden)
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DisableClient(context.Background(), "alice"); err == nil {
		t.Fatal("expected forbidden error")
	}
	if requests != 1 {
		t.Fatalf("forbidden request triggered fallback: %d requests", requests)
	}
}

func TestGetInbounds(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/panel/api/inbounds/list" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj":     []map[string]any{{"enable": true, "protocol": "tuic", "tag": "tuic-1", "nodeId": nil, "settings": `{"server":{"kernelMode":true}}`}},
		})
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	inbounds, err := client.GetInbounds(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inbounds) != 1 || inbounds[0].Tag != "tuic-1" || inbounds[0].NodeID != nil {
		t.Fatalf("unexpected inbounds: %#v", inbounds)
	}
	if string(inbounds[0].Settings) != `"{\"server\":{\"kernelMode\":true}}"` {
		t.Fatalf("settings lost: %q", inbounds[0].Settings)
	}
}

func TestGetInboundsRequiresResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetInbounds(context.Background()); err == nil {
		t.Fatal("expected missing inbounds result to fail")
	}
}

func TestAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "msg": "nope"})
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetConfigJSON(context.Background()); err == nil {
		t.Fatal("expected error")
	}
}

func TestInsecureSkipVerifyAllowsSelfSignedHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": map[string]any{
				"routing": map[string]any{},
			},
		})
	}))
	defer server.Close()

	client, err := New(server.URL, "secret", time.Second, WithInsecureSkipVerify())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetConfigJSON(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestClientDotEmailUsesQueryAlias(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/prefix/panel/api/clients/get" || r.URL.Query().Get("email") != ".." {
			t.Errorf("bad alias %s", r.URL)
		}
		w.Write([]byte(`{"success":true,"obj":{"client":{"enable":false}}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL+"/prefix", "token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if off, err := c.ClientDisabled(context.Background(), ".."); !off || err != nil {
		t.Fatalf("%t %v", off, err)
	}
}
