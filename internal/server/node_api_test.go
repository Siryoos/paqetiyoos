package server

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"paqet/internal/conf"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

const apiToken = "0123456789abcdef0123456789abcdef"

type apiClient struct {
	t   *testing.T
	url string
}

func (a apiClient) do(method, path, token, body string) (int, map[string]any, string) {
	a.t.Helper()
	req, err := http.NewRequest(method, a.url+path, strings.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		a.t.Fatalf("%s %s: not JSON: %q", method, path, b)
	}
	return resp.StatusCode, doc, string(b)
}

// call sends an authorised request and checks the status.
func (a apiClient) call(method, path, body string, want int) map[string]any {
	a.t.Helper()
	code, doc, raw := a.do(method, path, apiToken, body)
	if code != want {
		a.t.Fatalf("%s %s: status %d want %d: %s", method, path, code, want, raw)
	}
	return doc
}

func hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func specJSON(gen int, extra string) string {
	return fmt.Sprintf(`{"generation":%d,"token_sha256":["%s"]%s}`, gen, hash("tok"), extra)
}

func runtimeServer(t *testing.T, dir string) (*Server, apiClient) {
	t.Helper()
	s, err := New(&conf.Conf{
		Role:     "server",
		Accounts: conf.Accounts{Enabled: true, Require: true, StateDir: dir},
		Exits:    []conf.Exit{{Tag: "direct", Label: "Direct", Country: "DE", Kind: "direct"}},
		Egress:   conf.Egress{MaxStreams: 4096},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Version = "test"
	t.Cleanup(func() { s.accountsMgr().Close() })
	h := httptest.NewServer(s.nodeAPIHandler(apiToken))
	t.Cleanup(h.Close)
	return s, apiClient{t, h.URL}
}

func errCode(doc map[string]any) any { return doc["error"].(map[string]any)["code"] }

func TestNodeAPIRequiresToken(t *testing.T) {
	_, api := runtimeServer(t, t.TempDir())
	for _, path := range []string{"/", "/v1/info", "/v1/usage", "/v1/accounts", "/v1/accounts/a", "/nope"} {
		for _, token := range []string{"", "wrong", apiToken + "x"} {
			if code, _, body := api.do("GET", path, token, ""); code != 401 || !strings.Contains(body, `"unauthorized"`) {
				t.Errorf("%s with token %q: %d %s", path, token, code, body)
			}
		}
	}
	if code, _, _ := api.do("PUT", "/v1/accounts/a", "", specJSON(1, "")); code != 401 {
		t.Errorf("PUT without a token: %d", code)
	}
	if doc := api.call("GET", "/nope", "", 404); errCode(doc) != "not_found" {
		t.Errorf("unknown path: %v", doc)
	}
}

func hasKeys(t *testing.T, doc map[string]any, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if _, ok := doc[k]; !ok {
			t.Errorf("missing field %q in %v", k, doc)
		}
	}
	if len(doc) != len(keys) {
		t.Errorf("got %d fields, contract has %d: %v", len(doc), len(keys), doc)
	}
}

func TestNodeAPIContract(t *testing.T) {
	_, api := runtimeServer(t, t.TempDir())

	info := api.call("GET", "/v1/info", "", 200)
	hasKeys(t, info, "api_version", "instance_id", "epoch", "version", "started_at", "ready", "exits", "capacity", "load", "features")
	if f := fmt.Sprint(info["features"]); f != "[session_takeover session_trim lease]" {
		t.Errorf("features: %s", f)
	}
	hasKeys(t, info["capacity"].(map[string]any), "max_accounts", "max_streams")
	hasKeys(t, info["load"].(map[string]any), "accounts", "active_sessions", "open_streams")
	hasKeys(t, info["exits"].([]any)[0].(map[string]any), "tag", "label", "country", "kind")

	full := `,"disabled":false,"expires_at":"2099-01-01T00:00:00Z","quota_total_bytes":123,"max_sessions":2,"max_streams":128,"bandwidth_kbps":0,"allowed_exits":["direct"]`
	doc := api.call("PUT", "/v1/accounts/a", specJSON(7, full), 201)
	docKeys := []string{"id", "generation", "disabled", "expires_at", "quota_total_bytes", "max_sessions", "max_streams",
		"bandwidth_kbps", "allowed_exits", "deleted", "status", "active_sessions", "open_streams", "up", "down", "last_seen_at"}
	hasKeys(t, doc, docKeys...)
	if doc["status"] != "active" || doc["quota_total_bytes"] != 123.0 || doc["expires_at"] != "2099-01-01T00:00:00Z" {
		t.Errorf("document: %v", doc)
	}
	api.call("PUT", "/v1/accounts/a", specJSON(7, full), 200)

	doc = api.call("PUT", "/v1/accounts/a", specJSON(7, ""), 409)
	if errCode(doc) != "generation_conflict" {
		t.Errorf("conflict: %v", doc)
	}
	doc = api.call("PUT", "/v1/accounts/a", specJSON(6, ""), 409)
	if errCode(doc) != "stale_generation" || doc["error"].(map[string]any)["generation"] != 7.0 {
		t.Errorf("stale: %v", doc)
	}

	usage := api.call("GET", "/v1/usage", "", 200)
	hasKeys(t, usage, "instance_id", "epoch", "taken_at", "accounts")
	hasKeys(t, usage["accounts"].([]any)[0].(map[string]any), "id", "up", "down", "deleted")
	if usage["epoch"] != info["epoch"] || usage["instance_id"] != info["instance_id"] {
		t.Error("identity differs between info and usage")
	}

	hasKeys(t, api.call("GET", "/v1/accounts/a", "", 200), docKeys...)
	api.call("GET", "/v1/accounts/missing", "", 404)
	api.call("DELETE", "/v1/accounts/a", "", 400) // no generation
	api.call("DELETE", "/v1/accounts/a?generation=8", "", 200)
	api.call("DELETE", "/v1/accounts/missing?generation=1", "", 200)
	list := api.call("GET", "/v1/accounts", "", 200)["accounts"].([]any)
	if len(list) != 2 || list[0].(map[string]any)["deleted"] != true {
		t.Errorf("list: %v", list)
	}
}

func TestNodeAPIRejectsBadBodies(t *testing.T) {
	_, api := runtimeServer(t, t.TempDir())
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"empty":           {"", 400},
		"not an account":  {"null", 400},
		"unknown field":   {specJSON(1, `,"plan":"gold"`), 400},
		"trailing data":   {specJSON(1, "") + "{}", 400},
		"wrong type":      {specJSON(1, `,"max_streams":"many"`), 400},
		"negative quota":  {specJSON(1, `,"quota_total_bytes":-1`), 400},
		"over 64 KiB":     {specJSON(1, `,"disabled":`+strings.Repeat(" ", maxAPIBody)+"false"), 413},
		"plaintext token": {`{"generation":1,"token_sha256":["tok"]}`, 400},
	} {
		if code, _, raw := api.do("PUT", "/v1/accounts/a", apiToken, tc.body); code != tc.want {
			t.Errorf("%s: status %d want %d: %s", name, code, tc.want, raw)
		}
	}
	if code, _, _ := api.do("PUT", "/v1/accounts/bad%20id", apiToken, specJSON(1, "")); code != 400 {
		t.Errorf("bad id: %d", code)
	}
	for _, path := range []string{"/v1/accounts", "/v1/usage"} {
		if _, _, raw := api.do("GET", path, apiToken, ""); strings.Contains(raw, hash("tok")) {
			t.Errorf("%s returns a token hash", path)
		}
	}
}

func TestNodeAPIUnixSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.sock")
	s, _ := runtimeServer(t, filepath.Join(dir, "state"))
	s.cfg.NodeAPI = conf.NodeAPI{Listen: "unix:" + path}
	for range 2 { // the second start finds the socket of a crashed server
		if err := s.startNodeAPI(); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
			t.Fatalf("socket mode %v %v", fi.Mode(), err)
		}
		c := &http.Client{Transport: &http.Transport{Dial: func(string, string) (net.Conn, error) { return net.Dial("unix", path) }}}
		resp, err := c.Get("http://node/v1/info")
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%v %v", resp, err)
		}
		resp.Body.Close()
		c.CloseIdleConnections()
	}
	s.stopNodeAPI()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.startNodeAPI(); err == nil {
		t.Fatal("replaced a file that is not a socket")
	}
}

// The whole path a customer takes: provisioned over the API, connected through
// TLS over KCP, billed for payload, stopped by the quota, topped up, suspended.
func TestRuntimeAccountEndToEnd(t *testing.T) {
	dir := t.TempDir()
	s, api := runtimeServer(t, dir)

	ts := httptest.NewTLSServer(nil) // only a source of a throwaway key pair
	defer ts.Close()
	srvKCP, cliKCP := testKCP(), testKCP()
	srvKCP.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: ts.TLS.Certificates}
	pin := conf.TLS{ServerSPKISHA256: []string{conf.SPKIHash(ts.Certificate().RawSubjectPublicKeyInfo)}}
	var err error
	if cliKCP.TLS, err = pin.Config("client"); err != nil {
		t.Fatal(err)
	}
	addr, _ := serveOn(t, s, srvKCP)

	login := func(id string, want byte) tnet.Conn {
		t.Helper()
		c := dialKCP(t, addr, cliKCP)
		if got := readAck(t, request(t, c, protocol.Proto{Type: protocol.PAUTH, AccountID: id, Token: "tok"})); got != want {
			t.Fatalf("%s: auth status %d want %d", id, got, want)
		}
		return c
	}
	target := echoTCP(t)
	echo := func(c tnet.Conn, n int) error {
		st := request(t, c, protocol.Proto{Type: protocol.PTCPX, Tag: "direct", Addr: loopback(target.Port)})
		defer st.Close()
		if got := readAck(t, st); got != protocol.AckOK {
			return fmt.Errorf("status %d", got)
		}
		st.SetDeadline(time.Now().Add(5 * time.Second))
		go st.Write(make([]byte, n))
		_, err := io.ReadFull(st, make([]byte, n))
		return err
	}
	total := func(id string) (up, down float64) {
		for _, a := range api.call("GET", "/v1/usage", "", 200)["accounts"].([]any) {
			if a := a.(map[string]any); a["id"] == id {
				return a["up"].(float64), a["down"].(float64)
			}
		}
		t.Fatalf("no usage for %s", id)
		return
	}

	login("a", protocol.AckUnauthorized)
	api.call("PUT", "/v1/accounts/a", specJSON(1, `,"quota_total_bytes":300000`), 201)
	api.call("PUT", "/v1/accounts/b", specJSON(1, ""), 201)
	a, b := login("a", protocol.AckOK), login("b", protocol.AckOK)
	if err := echo(a, 100000); err != nil {
		t.Fatal(err)
	}
	if up, down := total("a"); up != 100000 || down != 100000 {
		t.Fatalf("usage up=%v down=%v, want 100000 each", up, down)
	}

	// Crossing the quota ends the transfer and the session.
	if err := echo(a, 1<<20); err == nil {
		t.Fatal("transfer completed beyond the quota")
	}
	up, down := total("a")
	if over := up + down - 300000; over < 0 || over > 64<<10 {
		t.Fatalf("quota overshoot of %v bytes", over)
	}
	login("a", protocol.AckQuota)
	if doc := api.call("GET", "/v1/accounts/a", "", 200); doc["status"] != "quota_exceeded" {
		t.Fatalf("status: %v", doc)
	}

	api.call("PUT", "/v1/accounts/a", specJSON(2, `,"quota_total_bytes":9000000`), 200)
	a = login("a", protocol.AckOK)
	if err := echo(a, 1000); err != nil {
		t.Fatalf("after the top-up: %v", err)
	}

	doc := api.call("PUT", "/v1/accounts/a", specJSON(3, `,"disabled":true`), 200)
	if doc["status"] != "disabled" || doc["active_sessions"] != 0.0 {
		t.Fatalf("suspended: %v", doc)
	}
	if err := a.Ping(true); err == nil {
		t.Fatal("suspended account is still connected")
	}
	login("a", protocol.AckDisabled)
	if err := echo(b, 1000); err != nil {
		t.Fatalf("another account was affected by the suspension: %v", err)
	}
	if doc := api.call("GET", "/v1/accounts/b", "", 200); doc["active_sessions"] != 1.0 || doc["last_seen_at"] == nil {
		t.Fatalf("live account: %v", doc)
	}
}
