// pqprobe is pqshift's independent post-quantum handshake probe.
//
// It is committed into the repo under test under .pqshift/probe/pqprobe and built in the
// "pqshift proof" workflow (and in the pqshift sandbox). It only uses the Go standard
// library, so it builds offline and is easy to audit.
//
// Every proving subcommand prints exactly one line
//
//	PQSHIFT_RESULT={"passed":bool,"checks":[{name,passed,detail,negotiatedGroup?}]}
//
// and exits non-zero when any check failed. Missing output means failure (fail closed).
//
// Subcommands:
//
//	dial ADDR [ADDR...]        independent client: first reachable endpoint must negotiate the hybrid group
//	tls-server --port P        start the repo's server (--start CMD), wait, then probe it with a client
//	                           matrix: hybrid-only, real-client preference, split ClientHello, classical
//	observe -- CMD [ARGS...]   run a repo-as-client harness against local hybrid and classical-only servers
//	go-harness [--entry E]     the Go repo-as-client harness (run under observe)
//	ssh --config PATH          prove an sshd_config / ssh_config negotiates a PQ hybrid (mlkem768x25519 or sntrup761x25519)
//	run --name N -- CMD...     run a command and report its exit status as a check
//	serve --listen A           TLS test peer (used by pqshift's own tests)
//	egress-proxy --listen A    CONNECT proxy with a host allowlist (sandbox only)
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const resultPrefix = "PQSHIFT_RESULT="

type check struct {
	Name            string `json:"name"`
	Passed          bool   `json:"passed"`
	Detail          string `json:"detail"`
	NegotiatedGroup string `json:"negotiatedGroup,omitempty"`
}

func emit(checks []check) {
	ok := len(checks) > 0
	for _, c := range checks {
		ok = ok && c.Passed
	}
	out, _ := json.Marshal(map[string]any{"passed": ok, "checks": checks})
	fmt.Println(resultPrefix + string(out))
	if !ok {
		os.Exit(1)
	}
	os.Exit(0)
}

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "pqprobe: "+format+"\n", a...) }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pqprobe <dial|tls-server|observe|go-harness|ssh|ssh-tools|run|serve|egress-proxy> ...")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "dial":
		cmdDial(args)
	case "tls-server":
		cmdTLSServer(args)
	case "observe":
		cmdObserve(args)
	case "go-harness":
		cmdGoHarness(args)
	case "ssh":
		cmdSSH(args)
	case "ssh-tools":
		cmdSSHTools()
	case "run":
		cmdRun(args)
	case "serve":
		cmdServe(args)
	case "egress-proxy":
		cmdEgressProxy(args)
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand", cmd)
		os.Exit(2)
	}
}

// ---------------------------------------------------------------------------------------------
// TLS groups

var groupNames = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768,
	"X25519":         tls.X25519,
	"P256":           tls.CurveP256,
	"P-256":          tls.CurveP256,
	"secp256r1":      tls.CurveP256,
	"P384":           tls.CurveP384,
	"P-384":          tls.CurveP384,
	"secp384r1":      tls.CurveP384,
	"P521":           tls.CurveP521,
}

// classicalGroups is what an old, classical-only client or server offers.
var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

func requiredGroup() (tls.CurveID, string, error) {
	name := os.Getenv("PQSHIFT_REQUIRED_GROUP")
	if name == "" {
		name = "X25519MLKEM768"
	}
	if name != "X25519MLKEM768" {
		return 0, name, fmt.Errorf("required TLS group %s is not supported by this probe (supported: X25519MLKEM768)", name)
	}
	return tls.X25519MLKEM768, name, nil
}

func parseGroups(s string) ([]tls.CurveID, error) {
	var out []tls.CurveID
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		g, ok := groupNames[p]
		if !ok {
			return nil, fmt.Errorf("unknown group %q", p)
		}
		out = append(out, g)
	}
	return out, nil
}

func checkFallback() bool { return os.Getenv("PQSHIFT_CHECK_FALLBACK") != "false" }

// ---------------------------------------------------------------------------------------------
// Client handshakes (optionally through an HTTPS_PROXY CONNECT tunnel, used inside the sandbox)

func proxyFor(addr string) string {
	p := os.Getenv("HTTPS_PROXY")
	if p == "" {
		p = os.Getenv("https_proxy")
	}
	if p == "" {
		return ""
	}
	host, _, _ := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || host == "localhost" {
		return ""
	}
	noProxy := os.Getenv("NO_PROXY") + "," + os.Getenv("no_proxy")
	for _, n := range strings.Split(noProxy, ",") {
		n = strings.TrimPrefix(strings.TrimSpace(n), "*")
		if n != "" && (host == strings.TrimPrefix(n, ".") || strings.HasSuffix(host, "."+strings.TrimPrefix(n, "."))) {
			return ""
		}
	}
	p = strings.TrimPrefix(strings.TrimPrefix(p, "http://"), "https://")
	return strings.TrimSuffix(p, "/")
}

func rawDial(addr string, timeout time.Duration) (net.Conn, error) {
	proxy := proxyFor(addr)
	if proxy == "" {
		return net.DialTimeout("tcp", addr, timeout)
	}
	conn, err := net.DialTimeout("tcp", proxy, timeout)
	if err != nil {
		return nil, fmt.Errorf("proxy %s: %w", proxy, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	// Read the response header byte by byte so no TLS bytes are swallowed by a buffer.
	var hdr []byte
	buf := make([]byte, 1)
	for !strings.HasSuffix(string(hdr), "\r\n\r\n") {
		if _, err := conn.Read(buf); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy CONNECT %s: %w", addr, err)
		}
		hdr = append(hdr, buf[0])
		if len(hdr) > 8192 {
			conn.Close()
			return nil, errors.New("proxy CONNECT: header too large")
		}
	}
	status := strings.SplitN(string(hdr), "\r\n", 2)[0]
	if !strings.Contains(status, " 200") {
		conn.Close()
		return nil, fmt.Errorf("proxy refused CONNECT %s: %s", addr, status)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

type dialOpts struct {
	groups     []tls.CurveID
	minVersion uint16
	insecure   bool
	serverName string
	timeout    time.Duration
	// segment > 0 sends the ClientHello in TCP segments of at most this many bytes.
	segment int
}

// splitConn writes its first flight (the ClientHello) in small, separately flushed TCP segments,
// the way it arrives after a path with a small MSS or a middlebox that re-segments. Servers and L4
// proxies that parse only the first segment fail here; the X25519MLKEM768 key share alone is 1,216
// bytes, so the hybrid ClientHello no longer fits in one typical 1,460-byte segment anyway.
type splitConn struct {
	net.Conn
	size int
	done bool
}

func (c *splitConn) Write(b []byte) (int, error) {
	if c.done || c.size <= 0 {
		return c.Conn.Write(b)
	}
	c.done = true
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	n := 0
	for n < len(b) {
		end := min(n+c.size, len(b))
		w, err := c.Conn.Write(b[n:end])
		n += w
		if err != nil {
			return n, err
		}
		time.Sleep(2 * time.Millisecond) // keep the kernel from coalescing segments
	}
	return n, nil
}

func handshake(addr string, o dialOpts) (tls.CurveID, uint16, error) {
	raw, err := rawDial(addr, o.timeout)
	if err != nil {
		return 0, 0, err
	}
	defer raw.Close()
	if o.segment > 0 {
		raw = &splitConn{Conn: raw, size: o.segment}
	}
	host := o.serverName
	if host == "" {
		host, _, _ = net.SplitHostPort(addr)
	}
	cfg := &tls.Config{
		ServerName:         host,
		CurvePreferences:   o.groups,
		MinVersion:         o.minVersion,
		InsecureSkipVerify: o.insecure, // only for local servers with throwaway certs; key exchange is what we prove
	}
	c := tls.Client(raw, cfg)
	_ = c.SetDeadline(time.Now().Add(o.timeout))
	if err := c.Handshake(); err != nil {
		return 0, 0, err
	}
	st := c.ConnectionState()
	return st.CurveID, st.Version, nil
}

func groupName(g tls.CurveID) string {
	if g == 0 {
		return "none"
	}
	return g.String()
}

// probeServer runs the hybrid-only check and (optionally) the classical-only fallback check.
func probeServer(label, addr string, insecure bool, serverName string, timeout time.Duration) []check {
	var checks []check
	req, reqName, err := requiredGroup()
	c := check{Name: "hybrid-pq:" + label}
	if err != nil {
		c.Detail = err.Error()
		return append(checks, c)
	}
	got, _, err := handshake(addr, dialOpts{groups: []tls.CurveID{req}, minVersion: tls.VersionTLS13, insecure: insecure, serverName: serverName, timeout: timeout})
	if err != nil {
		c.Detail = fmt.Sprintf("hybrid-only client (%s) could not complete a handshake: %v", reqName, err)
	} else {
		c.NegotiatedGroup = groupName(got)
		c.Passed = got == req
		c.Detail = "negotiated " + groupName(got) + " with a client that only offers " + reqName
	}
	checks = append(checks, c)

	if checkFallback() {
		got, ver, err := handshake(addr, dialOpts{groups: classicalGroups, minVersion: tls.VersionTLS12, insecure: insecure, serverName: serverName, timeout: timeout})
		f := check{Name: "classical-fallback:" + label, Passed: err == nil}
		if err != nil {
			f.Detail = "classical-only client could not connect: " + err.Error()
		} else {
			f.NegotiatedGroup = groupName(got)
			f.Detail = fmt.Sprintf("classical-only client still connects (%s, %s)", tls.VersionName(ver), groupName(got))
		}
		checks = append(checks, f)
	}
	return checks
}

// ---------------------------------------------------------------------------------------------
// Interop matrix: how real clients fare, beyond "a hybrid-only client can connect"

func matrixEnabled() bool { return os.Getenv("PQSHIFT_MATRIX") != "false" }

// realClientGroups is what Chrome, Firefox, Go >= 1.24 and OpenSSL 3.5 clients offer by default:
// the hybrid group first and classical groups after it, with key shares for X25519MLKEM768 and
// X25519 in the same ClientHello. Go's client sends exactly that for this list.
var realClientGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}

// splitSegment is small enough that even a classical ClientHello spans several segments.
const splitSegment = 64

// matrixChecks proves what a hybrid-only client can't: that a server which *supports* the hybrid
// group also *chooses* it when a real client offers classical groups too (no silent downgrade), and
// that it accepts a ClientHello split across TCP segments.
func matrixChecks(label, addr string, insecure bool, serverName string, timeout time.Duration) []check {
	req, reqName, err := requiredGroup()
	if err != nil {
		return nil // probeServer already failed with this error
	}
	var checks []check

	p := check{Name: "pq-preferred:" + label}
	got, _, err := handshake(addr, dialOpts{groups: realClientGroups, minVersion: tls.VersionTLS12, insecure: insecure, serverName: serverName, timeout: timeout})
	switch {
	case err != nil:
		p.Detail = "a client offering " + reqName + " and classical groups (like Chrome, Firefox, Go 1.24+ and OpenSSL 3.5) could not connect: " + err.Error()
	case got == req:
		p.Passed, p.NegotiatedGroup = true, groupName(got)
		p.Detail = "a client offering " + reqName + " and classical groups (like Chrome, Firefox, Go 1.24+ and OpenSSL 3.5) got " + reqName
	default:
		p.NegotiatedGroup = groupName(got)
		p.Detail = "silent downgrade: a client offering " + reqName + " and classical groups (like Chrome, Firefox, Go 1.24+ and OpenSSL 3.5) got " +
			groupName(got) + ". The server supports " + reqName + " but prefers a classical group, so real traffic stays classical. Put " + reqName + " first in the server's group list."
	}
	checks = append(checks, p)

	sp := check{Name: "split-clienthello:" + label}
	got, _, err = handshake(addr, dialOpts{groups: []tls.CurveID{req}, minVersion: tls.VersionTLS13, insecure: insecure, serverName: serverName, timeout: timeout, segment: splitSegment})
	switch {
	case err != nil:
		sp.Detail = fmt.Sprintf("the server failed a hybrid ClientHello sent in %d-byte TCP segments: %v. Servers and L4 proxies that read only the first segment break on the larger post-quantum ClientHello.", splitSegment, err)
	default:
		sp.NegotiatedGroup = groupName(got)
		sp.Passed = got == req
		sp.Detail = fmt.Sprintf("a hybrid ClientHello split into %d-byte TCP segments negotiated %s", splitSegment, groupName(got))
	}
	checks = append(checks, sp)
	return checks
}

// ---------------------------------------------------------------------------------------------
// dial: independent client against one of several PQ endpoints (fallback list)

func cmdDial(args []string) {
	fs := flag.NewFlagSet("dial", flag.ExitOnError)
	insecure := fs.Bool("insecure", false, "skip certificate verification (local servers only)")
	fallback := fs.Bool("fallback", false, "also require a classical-only client to connect")
	sni := fs.String("sni", "", "server name to send")
	timeout := fs.Duration("timeout", 10*time.Second, "per-endpoint timeout")
	_ = fs.Parse(args)
	addrs := fs.Args()
	if len(addrs) == 0 {
		emit([]check{{Name: "hybrid-pq-endpoint", Detail: "no endpoints given"}})
	}
	if !*fallback {
		os.Setenv("PQSHIFT_CHECK_FALLBACK", "false")
	}
	var tried []string
	for _, addr := range addrs {
		checks := probeServer(addr, addr, *insecure, *sni, *timeout)
		if checks[0].Passed {
			if len(tried) > 0 {
				checks[0].Detail += " (fell back after: " + strings.Join(tried, "; ") + ")"
			}
			for i := range checks {
				checks[i].Name = strings.Replace(checks[i].Name, "hybrid-pq:", "hybrid-pq-endpoint:", 1)
			}
			emit(checks)
		}
		logf("endpoint %s failed: %s", addr, checks[0].Detail)
		tried = append(tried, addr+": "+checks[0].Detail)
	}
	emit([]check{{Name: "hybrid-pq-endpoint:" + addrs[0], Detail: "no endpoint negotiated the hybrid group: " + strings.Join(tried, "; ")}})
}

// ---------------------------------------------------------------------------------------------
// tls-server: start the repo's server and probe it

func cmdTLSServer(args []string) {
	fs := flag.NewFlagSet("tls-server", flag.ExitOnError)
	port := fs.Int("port", 0, "port the server listens on")
	host := fs.String("host", "127.0.0.1", "host to connect to")
	start := fs.String("start", "", "shell command that starts the server (empty: already running)")
	readyTimeout := fs.Duration("ready-timeout", 120*time.Second, "how long to wait for the port")
	sni := fs.String("sni", "localhost", "server name to send")
	_ = fs.Parse(args)
	if *port == 0 {
		emit([]check{{Name: "tls-server", Detail: "--port is required"}})
	}
	addr := net.JoinHostPort(*host, fmt.Sprint(*port))
	label := fmt.Sprintf("tls-server:%d", *port)

	var proc *exec.Cmd
	exited := make(chan error, 1)
	if *start != "" {
		proc = exec.Command("sh", "-c", *start)
		proc.Stdout, proc.Stderr = os.Stderr, os.Stderr
		proc.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := proc.Start(); err != nil {
			emit([]check{{Name: "hybrid-pq:" + label, Detail: "could not start server: " + err.Error()}})
		}
		go func() { exited <- proc.Wait() }()
		defer func() { _ = syscall.Kill(-proc.Process.Pid, syscall.SIGKILL) }()
	}

	deadline := time.Now().Add(*readyTimeout)
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		select {
		case err := <-exited:
			finish(proc, []check{{Name: "hybrid-pq:" + label, Detail: fmt.Sprintf("server exited before listening on %s: %v", addr, err)}})
		default:
		}
		if time.Now().After(deadline) {
			finish(proc, []check{{Name: "hybrid-pq:" + label, Detail: fmt.Sprintf("server did not listen on %s within %s", addr, *readyTimeout)}})
		}
		time.Sleep(300 * time.Millisecond)
	}

	checks := probeServer(label, addr, true, *sni, 10*time.Second)
	if matrixEnabled() {
		checks = append(checks, matrixChecks(label, addr, true, *sni, 10*time.Second)...)
	}
	if oc, ok := opensslCrossCheck(addr, *sni); ok {
		checks = append(checks, oc)
	}
	finish(proc, checks)
}

func finish(proc *exec.Cmd, checks []check) {
	if proc != nil && proc.Process != nil {
		_ = syscall.Kill(-proc.Process.Pid, syscall.SIGKILL)
	}
	emit(checks)
}

var opensslVersionRe = regexp.MustCompile(`OpenSSL (\d+)\.(\d+)`)
var opensslGroupRe = regexp.MustCompile(`(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key): ?([A-Za-z0-9_-]+)`)

// opensslCrossCheck repeats the hybrid handshake with OpenSSL >= 3.5, a second, independent TLS
// implementation. It is skipped (not counted) when no suitable openssl is installed.
func opensslCrossCheck(addr, sni string) (check, bool) {
	out, err := exec.Command("openssl", "version").Output()
	if err != nil {
		return check{}, false
	}
	m := opensslVersionRe.FindStringSubmatch(string(out))
	if m == nil || !(m[1] > "3" || (m[1] == "3" && atoi(m[2]) >= 5)) {
		logf("openssl cross-check skipped: %s", strings.TrimSpace(string(out)))
		return check{}, false
	}
	_, reqName, err := requiredGroup()
	if err != nil {
		return check{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "openssl", "s_client", "-connect", addr, "-servername", sni, "-groups", reqName, "-tls1_3", "-brief")
	cmd.Stdin = strings.NewReader("")
	res, _ := cmd.CombinedOutput()
	c := check{Name: "openssl-cross-check:" + addr}
	if g := opensslGroupRe.FindStringSubmatch(string(res)); g != nil {
		c.NegotiatedGroup = g[1]
		c.Passed = g[1] == reqName
		c.Detail = strings.TrimSpace(strings.SplitN(string(out), "(", 2)[0]) + " s_client negotiated " + g[1]
	} else {
		c.Detail = "openssl s_client did not negotiate " + reqName + ": " + lastLines(string(res), 3)
	}
	return c, true
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// ---------------------------------------------------------------------------------------------
// Throwaway certificates for local servers

const probeServerName = "pqshift.probe"

func selfSigned() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: probeServerName},
		DNSNames:              []string{probeServerName, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pemCert, nil
}

// ---------------------------------------------------------------------------------------------
// observe: run a repo-as-client harness against two local servers and record what it negotiated

type observation struct {
	group tls.CurveID
	err   error
}

type observer struct {
	mu   sync.Mutex
	seen []observation
}

func (o *observer) add(ob observation) { o.mu.Lock(); o.seen = append(o.seen, ob); o.mu.Unlock() }
func (o *observer) list() []observation {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]observation(nil), o.seen...)
}

func listenTLS(addr string, groups []tls.CurveID, minVersion uint16, cert tls.Certificate) (net.Listener, *observer, error) {
	return listenTLSOrder(addr, groups, minVersion, cert, false)
}

// clientOrderConfig makes a Go server pick the first group in the client's supported_groups that the
// server supports, like OpenSSL 3.5 (nginx, HAProxy, Node, Python) and Java servers do. Go's own
// server ignores CurvePreferences order and always prefers a PQ key share, so without this a client
// that lists X25519 before X25519MLKEM768 would pass here and still talk classical to most servers.
func clientOrderConfig(base *tls.Config, groups []tls.CurveID) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		tls13 := false
		for _, v := range hi.SupportedVersions {
			tls13 = tls13 || v == tls.VersionTLS13
		}
		for _, g := range hi.SupportedCurves {
			if g == tls.X25519MLKEM768 && !tls13 {
				continue // hybrid groups are TLS 1.3 only; a TLS 1.2 client gets its first classical group
			}
			for _, s := range groups {
				if g == s {
					cfg := base.Clone()
					cfg.CurvePreferences = []tls.CurveID{g}
					return cfg, nil
				}
			}
		}
		return nil, nil // no common group: the base config fails the handshake as usual
	}
}

func listenTLSOrder(addr string, groups []tls.CurveID, minVersion uint16, cert tls.Certificate, honorClientOrder bool) (net.Listener, *observer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	obs := &observer{}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: groups, MinVersion: minVersion}
	if honorClientOrder {
		cfg.GetConfigForClient = clientOrderConfig(cfg.Clone(), groups)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := tls.Server(c, cfg)
				_ = tc.SetDeadline(time.Now().Add(15 * time.Second))
				if err := tc.Handshake(); err != nil {
					obs.add(observation{err: err})
					return
				}
				obs.add(observation{group: tc.ConnectionState().CurveID})
				// Give the client something to read so harnesses that read don't hang.
				_, _ = tc.Write([]byte("pqshift\n"))
			}(c)
		}
	}()
	return ln, obs, nil
}

func cmdObserve(args []string) {
	fs := flag.NewFlagSet("observe", flag.ExitOnError)
	name := fs.String("name", "repo-client", "label for the checks")
	timeout := fs.Duration("timeout", 5*time.Minute, "harness timeout")
	_ = fs.Parse(args)
	harness := fs.Args()
	if len(harness) == 0 {
		emit([]check{{Name: "hybrid-pq:" + *name, Detail: "no harness command given"}})
	}
	req, reqName, err := requiredGroup()
	if err != nil {
		emit([]check{{Name: "hybrid-pq:" + *name, Detail: err.Error()}})
	}
	cert, caPEM, err := selfSigned()
	if err != nil {
		emit([]check{{Name: "hybrid-pq:" + *name, Detail: err.Error()}})
	}
	dir, _ := os.MkdirTemp("", "pqshift-observe")
	defer os.RemoveAll(dir)
	caFile := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caFile, caPEM, 0o644)

	// The hybrid server supports both, like a migrated real-world server, and honours the client's
	// group order the way OpenSSL and Java servers do: the client's own preferences decide. The
	// classical server is an old peer the client must still reach.
	pqLn, pqObs, err := listenTLSOrder("127.0.0.1:0", []tls.CurveID{req, tls.X25519, tls.CurveP256, tls.CurveP384}, tls.VersionTLS12, cert, true)
	if err != nil {
		emit([]check{{Name: "hybrid-pq:" + *name, Detail: err.Error()}})
	}
	defer pqLn.Close()
	clLn, clObs, err := listenTLS("127.0.0.1:0", classicalGroups, tls.VersionTLS12, cert)
	if err != nil {
		emit([]check{{Name: "hybrid-pq:" + *name, Detail: err.Error()}})
	}
	defer clLn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, harness[0], harness[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.Env = append(os.Environ(),
		"PQSHIFT_PQ_ADDR="+pqLn.Addr().String(),
		"PQSHIFT_CLASSIC_ADDR="+clLn.Addr().String(),
		"PQSHIFT_CA_FILE="+caFile,
		"PQSHIFT_SERVER_NAME="+probeServerName,
	)
	if !checkFallback() {
		cmd.Env = append(cmd.Env, "PQSHIFT_CLASSIC_ADDR=")
	}
	runErr := cmd.Run()
	time.Sleep(200 * time.Millisecond) // let in-flight server handshakes record

	harnessNote := ""
	if runErr != nil {
		harnessNote = fmt.Sprintf(" (harness: %v)", runErr)
	}
	c := check{Name: "hybrid-pq:" + *name}
	obs := pqObs.list()
	switch {
	case len(obs) == 0:
		c.Detail = "the repo's TLS client never connected to the hybrid test server" + harnessNote
	case obs[0].err != nil:
		c.Detail = "handshake with the hybrid test server failed: " + obs[0].err.Error() + harnessNote
	default:
		c.NegotiatedGroup = groupName(obs[0].group)
		c.Passed = obs[0].group == req
		if c.Passed {
			c.Detail = "the repo's TLS client negotiated " + reqName + " with a server that also supports classical groups and follows the client's order"
		} else {
			c.Detail = "the repo's TLS client negotiated " + groupName(obs[0].group) + ", not " + reqName +
				", with a server that supports both and follows the client's order (as OpenSSL, nginx and Java servers do). List " + reqName + " first in the client's groups."
		}
	}
	checks := []check{c}
	if checkFallback() {
		f := check{Name: "classical-fallback:" + *name}
		cobs := clObs.list()
		switch {
		case len(cobs) == 0:
			f.Detail = "the repo's TLS client never connected to the classical-only test server" + harnessNote
		case cobs[0].err != nil:
			f.Detail = "the repo's TLS client could not connect to a classical-only server: " + cobs[0].err.Error()
		default:
			f.Passed = true
			f.NegotiatedGroup = groupName(cobs[0].group)
			f.Detail = "the repo's TLS client still connects to a classical-only server (" + groupName(cobs[0].group) + ")"
		}
		checks = append(checks, f)
	}
	emit(checks)
}

// ---------------------------------------------------------------------------------------------
// go-harness: build the repo's tls.Config and dial the observer's servers through it
//
// --entry uses the VerificationTarget format "<repo-relative path>#<symbol>":
//
//	tlsconf/tlsconf.go#Client        a function (no parameters)
//	tlsconf/tlsconf.go#Dialer.Config a method, called on a zero value of the type
//	tlsconf/tlsconf.go#DefaultTLS    a package-level variable
//	tlsconf/tlsconf.go               package-level code: the file's package-level tls.Config vars
//
// The symbol may yield *tls.Config, tls.Config, *http.Transport or *http.Client (optionally with an
// error). The legacy "./dir:Func" form is still accepted. Empty proves Go's defaults under go.mod.

var pkgRe = regexp.MustCompile(`(?m)^package\s+([A-Za-z_][A-Za-z0-9_]*)`)
var moduleRe = regexp.MustCompile(`(?m)^module\s+(\S+)`)
var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// Package-level vars that hold TLS config: `var X = &tls.Config{`, `var X *tls.Config`, and the same
// inside a `var ( ... )` block (lines indented by one tab or spaces, at depth 1).
var tlsVarRe = regexp.MustCompile(`(?m)^(?:var\s+|\s+)([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*&?\s*tls\.Config\b|\*?tls\.Config\b|=\s*&?\s*http\.(?:Client|Transport)\b|\*?http\.(?:Client|Transport)\b)`)

type goEntry struct {
	dir    string   // package directory (relative to the repo root)
	exprs  []string // Go expressions to evaluate, unqualified (e.g. "Client", "new(Dialer).Config", "DefaultTLS")
	label  string
	needed []string // identifiers the expressions refer to, for exported-ness checks
}

func parseGoEntry(entry string) (goEntry, error) {
	if entry == "" {
		return goEntry{label: "defaults"}, nil
	}
	if path, sym, ok := strings.Cut(entry, "#"); ok {
		dir := path
		if st, err := os.Stat(path); err == nil && !st.IsDir() || strings.HasSuffix(path, ".go") {
			dir = filepath.Dir(path)
		}
		if sym == "" {
			return goVarsEntry(path, dir, entry)
		}
		if !identRe.MatchString(sym) {
			return goEntry{}, fmt.Errorf("symbol %q is not Func or Type.Method", sym)
		}
		if t, m, isMethod := strings.Cut(sym, "."); isMethod {
			return goEntry{dir: dir, exprs: []string{fmt.Sprintf("new(%s).%s", t, m)}, label: entry, needed: []string{t, m}}, nil
		}
		return goEntry{dir: dir, exprs: []string{sym}, label: entry, needed: []string{sym}}, nil
	}
	if d, f, ok := strings.Cut(entry, ":"); ok && f != "" && identRe.MatchString(f) {
		return parseGoEntry(d + "#" + f) // legacy ./dir:Func
	}
	// A bare path: package-level code.
	dir := entry
	if strings.HasSuffix(entry, ".go") {
		dir = filepath.Dir(entry)
	}
	return goVarsEntry(entry, dir, entry)
}

// goVarsEntry finds package-level TLS config vars in a file (or every non-test file of a dir).
func goVarsEntry(path, dir, label string) (goEntry, error) {
	var files []string
	if strings.HasSuffix(path, ".go") {
		files = []string{path}
	} else {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	var names []string
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			return goEntry{}, err
		}
		depth := 0
		for _, line := range strings.Split(string(src), "\n") {
			if depth == 0 || (depth == 1 && strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "\t\t")) {
				if m := tlsVarRe.FindStringSubmatch(line); m != nil && (depth == 0) == strings.HasPrefix(line, "var") {
					names = append(names, m[1])
				}
			}
			depth += strings.Count(line, "{") + strings.Count(line, "(") - strings.Count(line, "}") - strings.Count(line, ")")
			if depth < 0 {
				depth = 0
			}
		}
	}
	if len(names) == 0 {
		return goEntry{}, fmt.Errorf("no package-level tls.Config, http.Transport or http.Client variable in %s; name a function with %s#Func", path, path)
	}
	return goEntry{dir: dir, exprs: names, label: label, needed: names}, nil
}

func cmdGoHarness(args []string) {
	fs := flag.NewFlagSet("go-harness", flag.ExitOnError)
	entry := fs.String("entry", "", `"<path>#<symbol>" (see source); empty uses Go's defaults`)
	_ = fs.Parse(args)

	e, err := parseGoEntry(*entry)
	if err != nil {
		fail("go-harness: entry %q: %v", *entry, err)
	}
	start := "."
	if e.dir != "" {
		if st, err := os.Stat(e.dir); err != nil || !st.IsDir() {
			fail("go-harness: entry %q: directory %s not found", *entry, e.dir)
		}
		start = e.dir
	}
	modRoot, err := findGoModUp(start)
	if err != nil {
		if modRoot, err = findGoMod("."); err != nil {
			fail("go-harness: %v", err)
		}
	}

	exported := len(e.exprs) > 0
	for _, n := range e.needed {
		if n == "" || n[0] < 'A' || n[0] > 'Z' {
			exported = false
		}
	}
	var testDir, pkg, importLine string
	exprs := e.exprs
	switch {
	case len(e.exprs) == 0:
		testDir, pkg = filepath.Join(modRoot, "pqshift_probe_harness"), "pqshiftharness"
	case exported && packageName(e.dir) != "main":
		// A separate package importing the entry: the repo's own tests and TestMain are not involved.
		mod, err := os.ReadFile(filepath.Join(modRoot, "go.mod"))
		if err != nil {
			fail("go-harness: %v", err)
		}
		m := moduleRe.FindSubmatch(mod)
		if m == nil {
			fail("go-harness: no module line in %s/go.mod", modRoot)
		}
		absDir, _ := filepath.Abs(e.dir)
		absRoot, _ := filepath.Abs(modRoot)
		rel, err := filepath.Rel(absRoot, absDir)
		if err != nil || strings.HasPrefix(rel, "..") {
			fail("go-harness: entry dir %s is outside module %s", e.dir, modRoot)
		}
		importPath := string(m[1])
		if rel != "." {
			importPath += "/" + filepath.ToSlash(rel)
		}
		testDir, pkg = filepath.Join(modRoot, "pqshift_probe_harness"), "pqshiftharness"
		importLine = fmt.Sprintf("\tpqentry %q\n", importPath)
		exprs = nil
		for _, x := range e.exprs {
			if strings.HasPrefix(x, "new(") {
				x = "new(pqentry." + strings.TrimPrefix(x, "new(")
			} else {
				x = "pqentry." + x
			}
			exprs = append(exprs, x)
		}
	default:
		// Unexported (or package main): an in-package test file sees everything.
		testDir, pkg = e.dir, packageName(e.dir)
	}

	if err := os.MkdirAll(testDir, 0o755); err != nil {
		fail("go-harness: %v", err)
	}
	createdDir := testDir != e.dir
	testFile := filepath.Join(testDir, "zz_pqshift_harness_test.go")
	if err := os.WriteFile(testFile, []byte(goHarnessSource(pkg, importLine, exprs)), 0o644); err != nil {
		fail("go-harness: %v", err)
	}
	cleanup := func() {
		os.Remove(testFile)
		if createdDir {
			os.RemoveAll(testDir)
		}
	}
	defer cleanup()

	absTest, _ := filepath.Abs(testDir)
	absRoot, _ := filepath.Abs(modRoot)
	rel, _ := filepath.Rel(absRoot, absTest)
	logf("go-harness: proving %s (module %s, package %s)", e.label, modRoot, filepath.ToSlash(rel))
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestPqshiftHarness$", "-v", "./"+filepath.ToSlash(rel))
	cmd.Dir = modRoot
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		cleanup()
		fail("go-harness: go test failed: %v", err)
	}
}

func fail(format string, a ...any) {
	logf(format, a...)
	os.Exit(1)
}

// findGoModUp walks from dir up to the current directory (the repo root) looking for go.mod.
func findGoModUp(dir string) (string, error) {
	root, _ := filepath.Abs(".")
	d, _ := filepath.Abs(dir)
	for {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			rel, _ := filepath.Rel(root, d)
			return rel, nil
		}
		if d == root || !strings.HasPrefix(d, root) {
			return "", errors.New("no go.mod above " + dir)
		}
		d = filepath.Dir(d)
	}
}

func findGoMod(start string) (string, error) {
	if _, err := os.Stat(filepath.Join(start, "go.mod")); err == nil {
		return start, nil
	}
	var found string
	_ = filepath.WalkDir(start, func(p string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return filepath.SkipDir
		}
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == "node_modules" || (strings.HasPrefix(d.Name(), ".") && p != start)) {
			return filepath.SkipDir
		}
		if !d.IsDir() && d.Name() == "go.mod" {
			found = filepath.Dir(p)
		}
		return nil
	})
	if found == "" {
		return "", errors.New("no go.mod found")
	}
	return found, nil
}

func packageName(dir string) string {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		if m := pkgRe.FindSubmatch(src); m != nil {
			return string(m[1])
		}
	}
	return filepath.Base(dir)
}

func goHarnessSource(pkg, importLine string, exprs []string) string {
	var vals strings.Builder
	for _, x := range exprs {
		fmt.Fprintf(&vals, "\t\t{%q, pqreflect.ValueOf(%s)},\n", x, x)
	}
	return fmt.Sprintf(`// Code generated by pqshift for a proof run. DO NOT COMMIT.

package %s

import (
	pqtls "crypto/tls"
	pqx509 "crypto/x509"
	pqnet "net"
	pqhttp "net/http"
	pqos "os"
	pqreflect "reflect"
	pqtesting "testing"
	pqtime "time"
%s)

// pqshiftTLS extracts a TLS client config from whatever the entry gave.
func pqshiftTLS(v any) (*pqtls.Config, bool) {
	switch c := v.(type) {
	case *pqtls.Config:
		return c, c != nil
	case pqtls.Config:
		return &c, true
	case *pqhttp.Transport:
		if c != nil && c.TLSClientConfig != nil {
			return c.TLSClientConfig, true
		}
	case *pqhttp.Client:
		if c != nil {
			if t, ok := c.Transport.(*pqhttp.Transport); ok && t.TLSClientConfig != nil {
				return t.TLSClientConfig, true
			}
		}
	}
	return nil, false
}

func TestPqshiftHarness(t *pqtesting.T) {
	entries := []struct {
		name string
		v    pqreflect.Value
	}{
%s	}
	var base *pqtls.Config
	for _, e := range entries {
		v := e.v
		if v.Kind() == pqreflect.Func {
			if v.Type().NumIn() != 0 {
				t.Fatalf("pqshift: entry %%s takes parameters; name a function with none", e.name)
			}
			for _, out := range v.Call(nil) {
				if err, ok := out.Interface().(error); ok && err != nil {
					t.Fatalf("pqshift: entry %%s returned error: %%v", e.name, err)
				}
				if c, ok := pqshiftTLS(out.Interface()); ok && base == nil {
					base = c
				}
			}
		} else if c, ok := pqshiftTLS(v.Interface()); ok && base == nil {
			base = c
		}
		if base != nil {
			t.Logf("pqshift: using the TLS config from %%s", e.name)
			break
		}
	}
	if len(entries) > 0 && base == nil {
		t.Fatalf("pqshift: the entry did not yield a *tls.Config, *http.Transport or *http.Client with a TLS config")
	}
	if base == nil {
		base = &pqtls.Config{}
	}
	pem, err := pqos.ReadFile(pqos.Getenv("PQSHIFT_CA_FILE"))
	if err != nil {
		t.Fatalf("pqshift: %%v", err)
	}
	for _, addr := range []string{pqos.Getenv("PQSHIFT_PQ_ADDR"), pqos.Getenv("PQSHIFT_CLASSIC_ADDR")} {
		if addr == "" {
			continue
		}
		cfg := base.Clone()
		// Only trust and name change: key exchange settings are exactly the repo's.
		pool := pqx509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		cfg.RootCAs = pool
		cfg.ServerName = pqos.Getenv("PQSHIFT_SERVER_NAME")
		cfg.InsecureSkipVerify = false
		cfg.VerifyPeerCertificate = nil
		cfg.VerifyConnection = nil
		conn, err := pqtls.DialWithDialer(&pqnet.Dialer{Timeout: 10 * pqtime.Second}, "tcp", addr, cfg)
		if err != nil {
			t.Logf("pqshift: dial %%s: %%v", addr, err)
			continue
		}
		_ = conn.SetDeadline(pqtime.Now().Add(5 * pqtime.Second))
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
		t.Logf("pqshift: connected to %%s", addr)
		conn.Close()
	}
}
`, pkg, importLine, vals.String())
}

// ---------------------------------------------------------------------------------------------
// ssh: prove an OpenSSH server or client config negotiates the hybrid KEX

var kexRe = regexp.MustCompile(`kex: algorithm: (\S+)`)

const sshPQKex = "mlkem768x25519-sha256"

// Post-quantum hybrid key exchanges the probe accepts. sntrup761x25519 is what a config gets when it must
// stay loadable on OpenSSH 8.5-9.8 (which don't know mlkem768x25519-sha256).
const sshPQOffer = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"

// sshMeetsRequired reports whether the negotiated kex satisfies PQSHIFT_REQUIRED_GROUP. The sntrup alias is
// the floor (a config that must load on OpenSSH 8.5-9.8): any hybrid the probe offers meets it. Anything
// else, including an unset or non-SSH value, requires mlkem768x25519-sha256, so the proof fails closed.
func sshMeetsRequired(got string) bool {
	if os.Getenv("PQSHIFT_REQUIRED_GROUP") == "sntrup761x25519-sha512@openssh.com" {
		for _, n := range strings.Split(sshPQOffer, ",") {
			if got == n {
				return true
			}
		}
		return false
	}
	return got == sshPQKex
}

func sshRequiredLabel() string {
	if os.Getenv("PQSHIFT_REQUIRED_GROUP") == "sntrup761x25519-sha512@openssh.com" {
		return "a post-quantum hybrid (" + sshPQOffer + ")"
	}
	return sshPQKex
}

const sshClassicalKex = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"

func findSSHD() string {
	for _, p := range []string{os.Getenv("PQSHIFT_SSHD"), "/usr/sbin/sshd", "/usr/sbin/sshd.pam", "/usr/local/sbin/sshd"} {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	return ""
}

// ssh-tools exits 0 when sshd, ssh and ssh-keygen are present and ssh supports the hybrid KEX.
func cmdSSHTools() {
	if findSSHD() == "" {
		fail("sshd not found")
	}
	out, err := exec.Command("ssh", "-Q", "kex").Output()
	if err != nil {
		fail("ssh -Q kex failed: %v", err)
	}
	known := strings.Fields(string(out))
	for _, n := range strings.Split(sshPQOffer, ",") {
		if !slices.Contains(known, n) {
			fail("ssh does not support %s (OpenSSH >= 9.9 required)", n)
		}
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		fail("ssh-keygen not found")
	}
	os.Exit(0)
}

func cmdSSH(args []string) {
	fs := flag.NewFlagSet("ssh", flag.ExitOnError)
	config := fs.String("config", "", "path to sshd_config or ssh_config")
	mode := fs.String("mode", "auto", "server | client | auto (sshd in the file name means server)")
	_ = fs.Parse(args)
	label := "ssh:" + *config
	if *config == "" {
		emit([]check{{Name: "hybrid-pq:ssh", Detail: "--config is required"}})
	}
	if _, err := os.Stat(*config); err != nil {
		emit([]check{{Name: "hybrid-pq:" + label, Detail: err.Error()}})
	}
	if *mode == "auto" {
		*mode = "client"
		if strings.Contains(strings.ToLower(filepath.Base(*config)), "sshd") {
			*mode = "server"
		}
	}
	sshd := findSSHD()
	if sshd == "" {
		emit([]check{{Name: "hybrid-pq:" + label, Detail: "sshd not found in the proof environment"}})
	}
	dir, _ := os.MkdirTemp("", "pqshift-ssh")
	defer os.RemoveAll(dir)
	_ = os.MkdirAll("/run/sshd", 0o755)
	_ = os.MkdirAll("/var/empty", 0o755)
	hostKey := filepath.Join(dir, "host_ed25519")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		emit([]check{{Name: "hybrid-pq:" + label, Detail: "ssh-keygen: " + strings.TrimSpace(string(out))}})
	}
	absConfig, _ := filepath.Abs(*config)

	var checks []check
	if *mode == "server" {
		// The repo's sshd_config, with only port, address, host key and pid file overridden.
		port := freePort()
		stop, err := startSSHD(sshd, absConfig, port, hostKey, nil)
		if err != nil {
			emit([]check{{Name: "hybrid-pq:" + label, Detail: err.Error()}})
		}
		defer stop()
		got, out := sshHandshake([]string{"-F", "/dev/null", "-o", "KexAlgorithms=" + sshPQOffer}, port, "pqshift")
		c := check{Name: "hybrid-pq:" + label, NegotiatedGroup: got, Passed: sshMeetsRequired(got)}
		if c.Passed {
			c.Detail = "sshd negotiated " + got + " with a client that only offers post-quantum hybrids"
		} else {
			c.Detail = "sshd did not negotiate " + sshRequiredLabel() + ": " + firstNonEmpty(got, out)
		}
		checks = append(checks, c)
		if checkFallback() {
			got, out := sshHandshake([]string{"-F", "/dev/null", "-o", "KexAlgorithms=" + sshClassicalKex}, port, "pqshift")
			f := check{Name: "classical-fallback:" + label, NegotiatedGroup: got, Passed: got != ""}
			if f.Passed {
				f.Detail = "classical-only client still connects (" + got + ")"
			} else {
				f.Detail = "classical-only client could not complete key exchange: " + out
			}
			checks = append(checks, f)
		}
		emit(checks)
	}

	// Client mode: the repo's ssh_config against a reference hybrid server and a classical-only one.
	alias := sshAlias(absConfig)
	pqPort := freePort()
	stopPQ, err := startSSHD(sshd, "", pqPort, hostKey, []string{"KexAlgorithms=" + sshPQOffer + "," + sshClassicalKex})
	if err != nil {
		emit([]check{{Name: "hybrid-pq:" + label, Detail: err.Error()}})
	}
	defer stopPQ()
	got, out := sshHandshake([]string{"-F", absConfig}, pqPort, alias)
	c := check{Name: "hybrid-pq:" + label, NegotiatedGroup: got, Passed: sshMeetsRequired(got)}
	if c.Passed {
		c.Detail = "ssh client config (Host " + alias + ") negotiated " + got
	} else {
		c.Detail = "ssh client config (Host " + alias + ") did not negotiate " + sshRequiredLabel() + ": " + firstNonEmpty(got, out)
	}
	checks = append(checks, c)
	if checkFallback() {
		clPort := freePort()
		stopCl, err := startSSHD(sshd, "", clPort, hostKey, []string{"KexAlgorithms=" + sshClassicalKex})
		if err != nil {
			emit(append(checks, check{Name: "classical-fallback:" + label, Detail: err.Error()}))
		}
		defer stopCl()
		got, out := sshHandshake([]string{"-F", absConfig}, clPort, alias)
		f := check{Name: "classical-fallback:" + label, NegotiatedGroup: got, Passed: got != ""}
		if f.Passed {
			f.Detail = "ssh client still connects to a classical-only server (" + got + ")"
		} else {
			f.Detail = "ssh client could not connect to a classical-only server: " + out
		}
		checks = append(checks, f)
	}
	emit(checks)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return "negotiated " + a
	}
	return b
}

func freePort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 22022
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

var hostRe = regexp.MustCompile(`(?mi)^\s*Host\s+(.+)$`)

func sshAlias(config string) string {
	src, _ := os.ReadFile(config)
	for _, m := range hostRe.FindAllSubmatch(src, -1) {
		for _, h := range strings.Fields(string(m[1])) {
			if !strings.ContainsAny(h, "*?!") {
				return h
			}
		}
	}
	return "pqshift-probe"
}

func startSSHD(sshd, config string, port int, hostKey string, extra []string) (func(), error) {
	if config == "" {
		ref := filepath.Join(filepath.Dir(hostKey), fmt.Sprintf("sshd_ref_%d", port))
		_ = os.WriteFile(ref, []byte("PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthorizedKeysFile none\nStrictModes no\n"), 0o600)
		config = ref
	}
	args := []string{"-D", "-e", "-f", config,
		"-o", fmt.Sprintf("Port=%d", port), "-o", "ListenAddress=127.0.0.1",
		"-o", "HostKey=" + hostKey, "-o", "PidFile=none"}
	for _, e := range extra {
		args = append(args, "-o", e)
	}
	// Validate first so config errors show up as a clear detail.
	if out, err := exec.Command(sshd, append([]string{"-t"}, args[2:]...)...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sshd rejected the config: %s", lastLines(string(out), 3))
	}
	cmd := exec.Command(sshd, args...)
	var logs strings.Builder
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop := func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			c.Close()
			return stop, nil
		}
		if time.Now().After(deadline) {
			stop()
			return nil, fmt.Errorf("sshd did not start: %s", lastLines(logs.String(), 3))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sshHandshake runs the OpenSSH client far enough to finish key exchange (auth is expected to fail)
// and returns the negotiated KEX, or "" with the tail of the debug output.
func sshHandshake(opts []string, port int, host string) (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := append([]string{"-vv"}, opts...)
	args = append(args,
		"-o", "HostName=127.0.0.1", "-o", fmt.Sprintf("Port=%d", port),
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "User=pqshift", "-o", "ConnectTimeout=10", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
		host, "true")
	out, _ := exec.CommandContext(ctx, "ssh", args...).CombinedOutput()
	s := string(out)
	m := kexRe.FindStringSubmatch(s)
	if m == nil || !strings.Contains(s, "SSH2_MSG_NEWKEYS received") {
		return "", lastLines(s, 3)
	}
	return m[1], ""
}

// ---------------------------------------------------------------------------------------------
// run: wrap any command (KEM round-trip tests, build-and-test) as a check

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	name := fs.String("name", "command", "check name")
	_ = fs.Parse(args)
	argv := fs.Args()
	if len(argv) == 0 {
		emit([]check{{Name: *name, Detail: "no command given"}})
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.Stdin = os.Stdin
	start := time.Now()
	err := cmd.Run()
	c := check{Name: *name, Passed: err == nil}
	if err != nil {
		c.Detail = fmt.Sprintf("failed after %s: %v", time.Since(start).Round(time.Second), err)
	} else {
		c.Detail = fmt.Sprintf("passed in %s", time.Since(start).Round(time.Second))
	}
	emit([]check{c})
}

// ---------------------------------------------------------------------------------------------
// serve: a TLS peer for tests (hybrid or classical-only, depending on --groups)

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8443", "address")
	groups := fs.String("groups", "X25519MLKEM768,X25519", "comma-separated TLS groups")
	_ = fs.Parse(args)
	g, err := parseGroups(*groups)
	if err != nil {
		fail("%v", err)
	}
	cert, _, err := selfSigned()
	if err != nil {
		fail("%v", err)
	}
	ln, _, err := listenTLS(*listen, g, tls.VersionTLS12, cert)
	if err != nil {
		fail("%v", err)
	}
	logf("serving TLS on %s with groups %s", ln.Addr(), *groups)
	select {}
}

// ---------------------------------------------------------------------------------------------
// egress-proxy: the sandbox's only way out. CONNECT to allowlisted host:port pairs, nothing else.

func cmdEgressProxy(args []string) {
	fs := flag.NewFlagSet("egress-proxy", flag.ExitOnError)
	listen := fs.String("listen", ":3128", "address")
	allow := fs.String("allow", "", "comma-separated host:port patterns (*.example.com:443, host:*)")
	_ = fs.Parse(args)
	var rules []string
	for _, r := range strings.Split(*allow, ",") {
		if r = strings.TrimSpace(strings.ToLower(r)); r != "" {
			rules = append(rules, r)
		}
	}
	srv := &http.Server{
		Addr:              *listen,
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				forwardHTTP(w, r, rules)
				return
			}
			if !allowed(rules, r.Host) {
				logf("deny CONNECT %s", r.Host)
				http.Error(w, "pqshift sandbox: destination not allowed", http.StatusForbidden)
				return
			}
			up, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
			if err != nil {
				logf("upstream %s: %v", r.Host, err)
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				up.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			client, rw, err := hj.Hijack()
			if err != nil {
				up.Close()
				return
			}
			logf("allow CONNECT %s", r.Host)
			if n := rw.Reader.Buffered(); n > 0 {
				b, _ := rw.Reader.Peek(n)
				_, _ = up.Write(b)
			}
			go func() { _, _ = io.Copy(up, client); up.Close() }()
			_, _ = io.Copy(client, bufio.NewReader(up))
			client.Close()
		}),
	}
	logf("egress proxy on %s allowing %v", *listen, rules)
	if err := srv.ListenAndServe(); err != nil {
		fail("%v", err)
	}
}

// forwardHTTP proxies plain-HTTP requests (apt mirrors) to allowlisted hosts on port 80.
func forwardHTTP(w http.ResponseWriter, r *http.Request, rules []string) {
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "pqshift sandbox: expected an absolute http:// URL", http.StatusBadRequest)
		return
	}
	hostport := r.URL.Host
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(hostport, "80")
	}
	if !allowed(rules, hostport) {
		logf("deny %s %s", r.Method, hostport)
		http.Error(w, "pqshift sandbox: destination not allowed", http.StatusForbidden)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authorization")
	resp, err := (&http.Transport{Proxy: nil}).RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	logf("allow %s %s", r.Method, hostport)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func allowed(rules []string, hostport string) bool {
	host, port, err := net.SplitHostPort(strings.ToLower(hostport))
	if err != nil {
		return false
	}
	for _, r := range rules {
		rh, rp, err := net.SplitHostPort(r)
		if err != nil {
			continue
		}
		if rp != "*" && rp != port {
			continue
		}
		if rh == host || (strings.HasPrefix(rh, "*.") && strings.HasSuffix(host, rh[1:])) {
			return true
		}
	}
	return false
}
