//go:build ignore

// autofill-net: the Dreamshift network on one machine for the live AutoFill test (chrome-extension/test/autofill-live.mjs).
// The same network as mesh/internal/desktopcheck (a DERP relay, the pinned Headscale, the server's node tagged
// tag:taskdesk), but the server's node forwards to a REAL Dreamshift test instance on 127.0.0.1:<-target> instead of a
// stand-in page, as the server's own node (`tailscale serve`) forwards to the service. It prints one invite link for the
// single person of the instance ("owner", server/mesh.ts SOLO_USER) and runs until stdin closes.
//
// Not shipped, not part of any module: autofill-live.mjs copies it next to mesh/go.mod and mesh/go.sum in a temp
// folder and builds it with the pinned Go (scripts/mesh-go.sh).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	target := flag.Int("target", 0, "the test instance's port on 127.0.0.1")
	flag.Parse()
	if *target == 0 {
		log.Fatal("-target is required")
	}
	bin := os.Getenv("HEADSCALE_BIN")
	if bin == "" {
		bin = "headscale"
	}
	dir, err := os.MkdirTemp("", "autofill-net-")
	must(err)
	defer os.RemoveAll(dir)

	d := derpserver.New(key.NewNode(), func(string, ...any) {})
	relay := httptest.NewUnstartedServer(derpserver.Handler(d))
	relay.Config.ErrorLog = log.New(io.Discard, "", 0)
	relay.StartTLS()
	defer relay.Close()
	ru, _ := url.Parse(relay.URL)
	_, relayPort, _ := net.SplitHostPort(ru.Host)

	port := freePort()
	control := fmt.Sprintf("http://127.0.0.1:%d", port)
	cfg := fmt.Sprintf(`server_url: %[1]s
listen_addr: 127.0.0.1:%[2]d
metrics_listen_addr: 127.0.0.1:%[3]d
grpc_listen_addr: 127.0.0.1:%[4]d
noise:
  private_key_path: %[5]s/noise.key
prefixes:
  v4: 100.88.0.0/16  # private-scan: allow the network's own address range, not a host
  v6: fd7a:115c:a1e0:7a5d::/64
derp:
  server:
    enabled: false
  urls: []
  paths: [%[5]s/derp.yaml]
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: %[5]s/db.sqlite
policy:
  mode: file
  path: %[5]s/policy.hujson
dns:
  magic_dns: true
  base_domain: mesh.internal
  override_local_dns: false
  nameservers:
    global: []
unix_socket: %[5]s/hs.sock
unix_socket_permission: "0770"
`, control, port, freePort(), freePort(), dir)
	must(os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o600))
	must(os.WriteFile(filepath.Join(dir, "derp.yaml"), []byte(fmt.Sprintf("regions:\n  900:\n    regionid: 900\n    regioncode: t\n    regionname: T\n    nodes:\n      - name: 900a\n        regionid: 900\n        hostname: 127.0.0.1\n        ipv4: 127.0.0.1\n        stunport: -1\n        derpport: %s\n        insecurefortests: true\n", relayPort)), 0o600))
	must(os.WriteFile(filepath.Join(dir, "policy.hujson"), []byte(`{"tagOwners":{"tag:taskdesk":[]},"acls":[{"action":"accept","src":["autogroup:member"],"dst":["tag:taskdesk:*"]}]}`), 0o600))
	hs := exec.Command(bin, "-c", filepath.Join(dir, "config.yaml"), "serve")
	hs.Stdout, hs.Stderr = io.Discard, os.Stderr
	must(hs.Start())
	defer func() { hs.Process.Kill(); hs.Wait() }()
	cli := func(args ...string) []byte {
		out, err := exec.Command(bin, append([]string{"-c", filepath.Join(dir, "config.yaml"), "-o", "json", "--force"}, args...)...).Output()
		if err != nil {
			log.Fatalf("headscale %v: %v", args, err)
		}
		return out
	}
	for i := 0; ; i++ {
		if exec.Command(bin, "-c", filepath.Join(dir, "config.yaml"), "users", "list").Run() == nil {
			break
		}
		if i > 120 {
			log.Fatal("headscale did not start")
		}
		time.Sleep(250 * time.Millisecond)
	}
	user := func(name string) string {
		var u struct {
			ID json.Number `json:"id"`
		}
		must(json.Unmarshal(cli("users", "create", name), &u))
		return u.ID.String()
	}
	keyFor := func(id string, tags ...string) string {
		args := []string{"preauthkeys", "create", "--user", id, "--expiration", "30m"}
		if len(tags) > 0 {
			args = append(args, "--tags", strings.Join(tags, ","))
		}
		var k struct{ Key string }
		must(json.Unmarshal(cli(args...), &k))
		return k.Key
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	srv := &tsnet.Server{Dir: filepath.Join(dir, "server"), Hostname: "taskdesk", ControlURL: control, AuthKey: keyFor(user("taskdesk"), "tag:taskdesk"), Logf: func(string, ...any) {}}
	defer srv.Close()
	_, err = srv.Up(ctx)
	must(err)
	ln, err := srv.Listen("tcp", ":80")
	must(err)
	lc, err := srv.LocalClient()
	must(err)
	// The server's node: only devices of the network reach it, and it forwards to the test instance unchanged (Host
	// stays the server's name on the network, like serve), streaming and WebSocket upgrades included.
	up, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", *target))
	rp := httputil.NewSingleHostReverseProxy(up)
	rp.FlushInterval = -1
	rp.ErrorLog = log.New(io.Discard, "", 0)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := lc.WhoIs(r.Context(), r.RemoteAddr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "tailscale-") {
				r.Header.Del(k)
			}
		}
		if !strings.HasPrefix(r.URL.Path, "/api/stream") && !strings.HasPrefix(r.URL.Path, "/assets/") {
			log.Printf("request %s %s from %s", r.Method, r.URL.Path, who.UserProfile.LoginName)
		}
		rp.ServeHTTP(w, r)
	}))

	owner := user("owner@taskdesk.invalid")
	q := url.Values{"control": {control}, "target": {"taskdesk.mesh.internal:80"}, "key": {keyFor(owner)}}
	fmt.Println("taskdesk://join?" + q.Encode())
	io.Copy(io.Discard, bufio.NewReader(os.Stdin))
}
