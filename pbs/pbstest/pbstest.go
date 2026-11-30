// Package pbstest provides an in-process mock PBS server for testing code
// built on package pbs: a TLS listener that answers the regular API's
// ticket login and snapshot listing, performs the backup- and
// reader-protocol 101 upgrades, then serves the session endpoints over
// HTTP/2 — verifying chunk framing (magic, CRC, compression, digest) as the
// real server would, and recording everything for assertions.
package pbstest

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/http2"
)

// Password is the only password the mock's ticket login accepts; token
// auth is accepted with any credentials.
const Password = "hunter2"

// Ticket is the ticket a successful login returns. A login posting a
// ticket ("PBS:…") as the password is a renewal and succeeds, too.
const Ticket = "PBS:user@pam:TICKETDATA=="

// TFATicket is the partial ticket returned when Server.TFA is set; it
// offers totp and recovery. TOTPCode answers it as "totp:"+TOTPCode.
const (
	TFATicket = "PBS:!tfa!%7B%22totp%22%3Atrue%2C%22recovery%22%3A%5B0%2C1%5D%2C%22webauthn%22%3Anull%7D:65000000::sig"
	TOTPCode  = "123456"
)

// OpenID login: the auth URL carries OIDCState, and OpenIDLogin succeeds
// with OIDCState and OIDCCode.
const (
	OIDCState = "STATE"
	OIDCCode  = "CODE"
)

// Index is a dynamic index as recorded by the mock.
type Index struct {
	Name       string
	Digests    []string
	Offsets    []uint64
	Closed     bool
	Csum       string
	Size       uint64
	ChunkCount uint64
}

// Snapshot is a snapshot committed by a finished backup session.
type Snapshot struct {
	NS, Type, ID string
	Time         int64
	Files        map[string][]byte // file name -> stored bytes (blob or didx)
	Sizes        map[string]uint64 // file name -> manifest size
}

type session struct {
	ns, typ, id string
	time        int64
	wids        []uint64
	blobs       map[string][]byte // encoded, as stored
	snap        *Snapshot         // reader sessions only
	allowed     map[string]bool   // reader: chunks of downloaded indexes
}

// Server is a mock PBS server. The exported fields record what clients did
// and inject failures; once the server is serving, access them only while
// holding the embedded mutex.
type Server struct {
	URL         string // base URL for pbs.Config.BaseURL
	Fingerprint string // certificate fingerprint for pbs.Config.Fingerprint

	t    testing.TB
	ln   net.Listener
	zdec *zstd.Decoder

	// cryptKey/idKey let the mock verify encrypted uploads the way the
	// client-side spec says a reader would; set via SetCryptKey.
	cryptKey *[32]byte
	idKey    [32]byte

	sync.Mutex
	LoginCount   int
	LoginForms   []url.Values    // every ticket and openid login form
	APIReqs      []*http.Request // regular-API GETs (listings)
	TFA          bool            // password logins need a second factor
	Datastores   []string        // for ListDatastores; default {"store1"}
	UpgradeReqs  []*http.Request
	Indexes      map[uint64]*Index // keyed by writer id
	Chunks       map[string][]byte // digest hex -> plaintext
	ChunkDelay   func(digestHex string) time.Duration
	Blobs        map[string][]byte // file name -> decoded payload
	BlobsEncoded map[string][]byte // file name -> encoded blob as stored
	Previous     map[string][]byte // archive name -> raw didx
	Finished     bool
	FailUpgrade  int            // respond with this status instead of 101
	RejectAuth   bool           // answer every request with 401
	FailPath     map[string]int // h2 path -> status for the next call

	// PreviousMissingStatus/Msg override the response for a /previous
	// request on an archive with no registered previous index (default:
	// pmoxs3-style plain 404). The real server answers 400 with a message
	// depending on whether the snapshot or just the archive is missing.
	PreviousMissingStatus int
	PreviousMissingMsg    string

	ChunksEncoded  map[string][]byte // digest hex -> framed chunk as stored
	Snapshots      []*Snapshot       // committed at /finish
	ChunkDownloads int               // chunks served to reader sessions
	// DownloadDelay, when set, delays each chunk download of a reader
	// session, simulating network and storage latency.
	DownloadDelay func(digestHex string) time.Duration

	sessions []net.Conn
	nextWID  uint64
	known    map[string]bool // uploaded or registered via /previous
}

// NewServer starts a mock server on a loopback port; it is shut down when
// the test ends.
func NewServer(t testing.TB) *Server {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mock-pbs"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}

	m := &Server{
		t:            t,
		ln:           ln,
		Fingerprint:  hex.EncodeToString(sum[:]),
		URL:          "https://" + ln.Addr().String(),
		zdec:         dec,
		nextWID:      1,
		Indexes:      make(map[uint64]*Index),
		Chunks:       make(map[string][]byte),
		known:        make(map[string]bool),
		Blobs:        make(map[string][]byte),
		BlobsEncoded: make(map[string][]byte),
		Previous:     make(map[string][]byte),
		FailPath:     make(map[string]int),

		ChunksEncoded: make(map[string][]byte),
	}
	go m.serve()
	t.Cleanup(func() { ln.Close(); dec.Close() })
	return m
}

func (m *Server) serve() {
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handleConn(conn)
	}
}

func (m *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		m.Lock()
		reject := m.RejectAuth
		m.Unlock()
		if reject {
			// Echo the credentials like a careless server, to prove the
			// client keeps them out of errors.
			body := "authentication failure: " + req.Header.Get("Authorization") + req.Header.Get("Cookie")
			fmt.Fprintf(conn, "HTTP/1.1 401 Unauthorized\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
				len(body), body)
			return
		}
		switch {
		case req.URL.Path == "/api2/json/access/ticket":
			m.handleTicket(conn, req)
			return // Connection: close
		case strings.HasPrefix(req.URL.Path, "/api2/json/access/"):
			m.handleAccess(conn, req)
			return
		case strings.HasSuffix(req.URL.Path, "/api2/json/backup"):
			m.handleUpgrade(conn, req)
			return
		case strings.HasSuffix(req.URL.Path, "/api2/json/reader"):
			m.handleReaderUpgrade(conn, req)
			return
		case req.Method == http.MethodGet &&
			strings.HasPrefix(req.URL.Path, "/api2/json/admin/datastore/") &&
			strings.HasSuffix(req.URL.Path, "/snapshots"):
			m.recordAPI(req)
			m.handleListSnapshots(conn, req)
			return
		case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/api2/json/admin/datastore"):
			m.recordAPI(req)
			m.handleListing(conn, req)
			return
		default:
			fmt.Fprintf(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	}
}

func (m *Server) recordAPI(req *http.Request) {
	m.Lock()
	m.APIReqs = append(m.APIReqs, req)
	m.Unlock()
}

func writeJSON(conn net.Conn, data any) {
	body, _ := json.Marshal(map[string]any{"data": data})
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
}

func writeStatus(conn net.Conn, code int) {
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, http.StatusText(code))
}

func (m *Server) handleTicket(conn net.Conn, req *http.Request) {
	if err := req.ParseForm(); err != nil {
		return
	}
	m.Lock()
	m.LoginCount++
	m.LoginForms = append(m.LoginForms, req.PostForm)
	tfa := m.TFA
	m.Unlock()

	full := map[string]string{"ticket": Ticket, "CSRFPreventionToken": "CSRFTOKEN", "username": req.PostFormValue("username")}
	pw := req.PostFormValue("password")
	switch {
	case req.PostFormValue("tfa-challenge") != "":
		if req.PostFormValue("tfa-challenge") != TFATicket || pw != "totp:"+TOTPCode {
			writeStatus(conn, http.StatusUnauthorized)
			return
		}
		writeJSON(conn, full)
	case pw == Password && tfa:
		writeJSON(conn, map[string]string{"ticket": TFATicket, "username": req.PostFormValue("username")})
	case pw == Password, strings.HasPrefix(pw, "PBS:") && !strings.HasPrefix(pw, "PBS:!tfa!"):
		writeJSON(conn, full)
	default:
		writeStatus(conn, http.StatusUnauthorized)
	}
}

// handleAccess serves the realm list and the OpenID login endpoints.
func (m *Server) handleAccess(conn net.Conn, req *http.Request) {
	switch req.Method + " " + req.URL.Path {
	case "GET /api2/json/access/domains":
		writeJSON(conn, []map[string]string{
			{"realm": "pam", "type": "pam", "comment": "Linux PAM"},
			{"realm": "pbs", "type": "pbs"},
			{"realm": "sso", "type": "openid", "comment": "Company SSO"},
		})
	case "POST /api2/json/access/openid/auth-url":
		req.ParseForm()
		writeJSON(conn, "https://idp.example/auth?"+url.Values{
			"state":        {OIDCState},
			"realm":        {req.PostFormValue("realm")},
			"redirect_uri": {req.PostFormValue("redirect-url")},
		}.Encode())
	case "POST /api2/json/access/openid/login":
		req.ParseForm()
		m.Lock()
		m.LoginForms = append(m.LoginForms, req.PostForm)
		m.Unlock()
		if req.PostFormValue("state") != OIDCState || req.PostFormValue("code") != OIDCCode {
			writeStatus(conn, http.StatusUnauthorized)
			return
		}
		writeJSON(conn, map[string]string{"ticket": Ticket, "CSRFPreventionToken": "CSRFTOKEN", "username": "alice@sso"})
	default:
		writeStatus(conn, http.StatusNotFound)
	}
}

// handleListing serves the datastore, namespace and group listings, derived
// from the committed snapshots.
func (m *Server) handleListing(conn net.Conn, req *http.Request) {
	q := req.URL.Query()
	m.Lock()
	defer m.Unlock()
	switch {
	case req.URL.Path == "/api2/json/admin/datastore":
		stores := m.Datastores
		if stores == nil {
			stores = []string{"store1"}
		}
		data := []map[string]string{}
		for _, s := range stores {
			data = append(data, map[string]string{"store": s, "comment": "mock " + s})
		}
		writeJSON(conn, data)
	case strings.HasSuffix(req.URL.Path, "/namespace"):
		// Like the server: the parent itself, then its descendants up to
		// max-depth (only 0 and 1 are supported here).
		parent := q.Get("parent")
		seen := map[string]bool{parent: true}
		data := []map[string]string{{"ns": parent}}
		for _, s := range m.Snapshots {
			rest, ok := strings.CutPrefix(s.NS, parent)
			if !ok || s.NS == parent || (parent != "" && !strings.HasPrefix(rest, "/")) || q.Get("max-depth") == "0" {
				continue
			}
			child, _, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
			if parent != "" {
				child = parent + "/" + child
			}
			if !seen[child] {
				seen[child] = true
				data = append(data, map[string]string{"ns": child})
			}
		}
		writeJSON(conn, data)
	case strings.HasSuffix(req.URL.Path, "/groups"):
		type group struct {
			Type  string   `json:"backup-type"`
			ID    string   `json:"backup-id"`
			Last  int64    `json:"last-backup"`
			Count int      `json:"backup-count"`
			Owner string   `json:"owner"`
			Files []string `json:"files"`
		}
		byKey := map[string]*group{}
		var data []*group
		for _, s := range m.Snapshots {
			if s.NS != q.Get("ns") {
				continue
			}
			g := byKey[s.Type+"/"+s.ID]
			if g == nil {
				g = &group{Type: s.Type, ID: s.ID, Owner: "user@pam!token"}
				byKey[s.Type+"/"+s.ID] = g
				data = append(data, g)
			}
			g.Count++
			if s.Time > g.Last {
				g.Last, g.Files = s.Time, nil
				for name := range s.Sizes {
					g.Files = append(g.Files, name)
				}
				sort.Strings(g.Files)
			}
		}
		writeJSON(conn, data)
	default:
		writeStatus(conn, http.StatusNotFound)
	}
}

func (m *Server) handleUpgrade(conn net.Conn, req *http.Request) {
	m.Lock()
	m.UpgradeReqs = append(m.UpgradeReqs, req)
	fail := m.FailUpgrade
	m.Unlock()

	if fail != 0 {
		fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: 7\r\nConnection: close\r\n\r\nrefused",
			fail, http.StatusText(fail))
		return
	}
	if req.Header.Get("Upgrade") != "proxmox-backup-protocol-v1" {
		fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: proxmox-backup-protocol-v1\r\nConnection: Upgrade\r\n\r\n")

	m.Lock()
	m.sessions = append(m.sessions, conn)
	m.Unlock()

	sess := newSession(req.URL.Query())
	sess.blobs = make(map[string][]byte)
	(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.handleH2(sess, w, r) }),
	})
}

func newSession(q url.Values) *session {
	t, _ := strconv.ParseInt(q.Get("backup-time"), 10, 64)
	return &session{ns: q.Get("ns"), typ: q.Get("backup-type"), id: q.Get("backup-id"), time: t}
}

// Callers hold the lock.
func (m *Server) findSnapshot(ns, typ, id string, time int64) *Snapshot {
	for _, s := range m.Snapshots {
		if s.NS == ns && s.Type == typ && s.ID == id && s.Time == time {
			return s
		}
	}
	return nil
}

// Callers hold the lock.
func (m *Server) lastSnapshot(ns, typ, id string, before int64) *Snapshot {
	var last *Snapshot
	for _, s := range m.Snapshots {
		if s.NS == ns && s.Type == typ && s.ID == id && s.Time < before && (last == nil || s.Time > last.Time) {
			last = s
		}
	}
	return last
}

// Callers hold the lock.
func (m *Server) commit(sess *session) error {
	snap := &Snapshot{
		NS: sess.ns, Type: sess.typ, ID: sess.id, Time: sess.time,
		Files: make(map[string][]byte),
		Sizes: make(map[string]uint64),
	}
	for name, b := range sess.blobs {
		snap.Files[name] = b
		snap.Sizes[name] = uint64(len(b))
	}
	for _, wid := range sess.wids {
		idx := m.Indexes[wid]
		if !idx.Closed {
			return fmt.Errorf("index %s not closed", idx.Name)
		}
		out := make([]byte, 4096, 4096+40*len(idx.Digests))
		copy(out, []byte{28, 145, 78, 165, 25, 186, 179, 205})
		for i, d := range idx.Digests {
			end := idx.Size
			if i+1 < len(idx.Offsets) {
				end = idx.Offsets[i+1]
			}
			raw, _ := hex.DecodeString(d)
			out = binary.LittleEndian.AppendUint64(out, end)
			out = append(out, raw...)
		}
		snap.Files[idx.Name] = out
		snap.Sizes[idx.Name] = idx.Size
	}
	if m.findSnapshot(snap.NS, snap.Type, snap.ID, snap.Time) != nil {
		return fmt.Errorf("snapshot exists")
	}
	m.Snapshots = append(m.Snapshots, snap)
	return nil
}

func (m *Server) handleReaderUpgrade(conn net.Conn, req *http.Request) {
	m.Lock()
	m.UpgradeReqs = append(m.UpgradeReqs, req)
	sess := newSession(req.URL.Query())
	sess.snap = m.findSnapshot(sess.ns, sess.typ, sess.id, sess.time)
	sess.allowed = make(map[string]bool)
	m.Unlock()

	if req.Header.Get("Upgrade") != "proxmox-backup-reader-protocol-v1" {
		fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if sess.snap == nil {
		fmt.Fprintf(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 18\r\nConnection: close\r\n\r\nno such snapshot\r\n")
		return
	}
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: proxmox-backup-reader-protocol-v1\r\nConnection: Upgrade\r\n\r\n")

	m.Lock()
	m.sessions = append(m.sessions, conn)
	m.Unlock()

	(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.handleReaderH2(sess, w, r) }),
	})
}

func (m *Server) handleReaderH2(sess *session, w http.ResponseWriter, r *http.Request) {
	if r.Method+" "+r.URL.Path == "GET /chunk" {
		m.serveChunk(sess, w, r.URL.Query().Get("digest"))
		return
	}
	m.Lock()
	defer m.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "GET /download":
		name := r.URL.Query().Get("file-name")
		data, ok := sess.snap.Files[name]
		if !ok {
			httpError(w, 404, "no file %s", name)
			return
		}
		// The real server serves only chunks of downloaded indexes.
		switch {
		case strings.HasSuffix(name, ".didx"):
			for i := 4096; i+40 <= len(data); i += 40 {
				sess.allowed[hex.EncodeToString(data[i+8:i+40])] = true
			}
		case strings.HasSuffix(name, ".fidx"):
			for i := 4096; i+32 <= len(data); i += 32 {
				sess.allowed[hex.EncodeToString(data[i:i+32])] = true
			}
		}
		w.Write(data)

	default:
		httpError(w, 404, "mock: no reader endpoint %s %s", r.Method, r.URL.Path)
	}
}

// serveChunk answers outside the lock, so concurrent downloads (and their
// delays) overlap as they would on a real server.
func (m *Server) serveChunk(sess *session, w http.ResponseWriter, d string) {
	m.Lock()
	allowed := sess.allowed[d]
	data, ok := m.ChunksEncoded[d]
	delay := m.DownloadDelay
	if allowed && ok {
		m.ChunkDownloads++
	}
	m.Unlock()
	switch {
	case !allowed:
		httpError(w, 400, "chunk %s not in a downloaded index", d)
	case !ok:
		httpError(w, 404, "no chunk %s", d)
	default:
		if delay != nil {
			time.Sleep(delay(d))
		}
		w.Write(data)
	}
}

func (m *Server) handleListSnapshots(conn net.Conn, req *http.Request) {
	q := req.URL.Query()
	type file struct {
		Filename  string `json:"filename"`
		Size      uint64 `json:"size"`
		CryptMode string `json:"crypt-mode"`
	}
	type entry struct {
		Type      string `json:"backup-type"`
		ID        string `json:"backup-id"`
		Time      int64  `json:"backup-time"`
		Size      uint64 `json:"size"`
		Protected bool   `json:"protected"`
		Files     []file `json:"files"`
	}
	data := []entry{}
	m.Lock()
	for _, s := range m.Snapshots {
		if s.NS != q.Get("ns") ||
			(q.Get("backup-type") != "" && s.Type != q.Get("backup-type")) ||
			(q.Get("backup-id") != "" && s.ID != q.Get("backup-id")) {
			continue
		}
		e := entry{Type: s.Type, ID: s.ID, Time: s.Time}
		for name, size := range s.Sizes {
			e.Files = append(e.Files, file{Filename: name, Size: size, CryptMode: "none"})
			e.Size += size
		}
		sort.Slice(e.Files, func(i, j int) bool { return e.Files[i].Filename < e.Files[j].Filename })
		data = append(data, e)
	}
	m.Unlock()

	body, _ := json.Marshal(map[string]any{"data": data})
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
}

// DropSessions closes every upgraded session connection.
func (m *Server) DropSessions() {
	m.Lock()
	defer m.Unlock()
	for _, c := range m.sessions {
		c.Close()
	}
	m.sessions = nil
}

func httpError(w http.ResponseWriter, code int, format string, args ...any) {
	w.WriteHeader(code)
	fmt.Fprintf(w, format, args...)
}

func (m *Server) handleH2(sess *session, w http.ResponseWriter, r *http.Request) {
	m.Lock()
	if code, ok := m.FailPath[r.URL.Path]; ok {
		delete(m.FailPath, r.URL.Path)
		m.Unlock()
		httpError(w, code, "mock failure for %s", r.URL.Path)
		return
	}
	m.Unlock()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		httpError(w, 500, "body: %v", err)
		return
	}

	switch r.Method + " " + r.URL.Path {
	case "POST /dynamic_index":
		// The proxmox-S3-server we use for testing has a slightly different API than the real server
		// We have to send the archive name both ways for it to accept the request.
		// TODO: Open a pull request for this to be fixed
		name := r.URL.Query().Get("archive-name")
		if name == "" {
			httpError(w, 400, "create without archive-name query parameter")
			return
		}
		var fromBody struct {
			Name string `json:"archive-name"`
		}
		if err := json.Unmarshal(body, &fromBody); err != nil || fromBody.Name != name {
			httpError(w, 400, "create body %q does not carry matching archive-name", body)
			return
		}
		in := struct{ Name string }{name}
		m.Lock()
		wid := m.nextWID
		m.nextWID++
		m.Indexes[wid] = &Index{Name: in.Name}
		sess.wids = append(sess.wids, wid)
		m.Unlock()
		fmt.Fprintf(w, `{"data":%d}`, wid)

	case "PUT /dynamic_index":
		var in struct {
			WID     uint64   `json:"wid"`
			Digests []string `json:"digest-list"`
			Offsets []uint64 `json:"offset-list"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			httpError(w, 400, "bad append body")
			return
		}
		if len(in.Digests) != len(in.Offsets) || len(in.Digests) == 0 || len(in.Digests) > 128 {
			httpError(w, 400, "bad append lengths: %d/%d", len(in.Digests), len(in.Offsets))
			return
		}
		m.Lock()
		defer m.Unlock()
		idx, ok := m.Indexes[in.WID]
		if !ok || idx.Closed {
			httpError(w, 400, "unknown or closed wid %d", in.WID)
			return
		}
		for _, d := range in.Digests {
			if !m.known[d] {
				httpError(w, 400, "append references unknown chunk %s", d)
				return
			}
		}
		idx.Digests = append(idx.Digests, in.Digests...)
		idx.Offsets = append(idx.Offsets, in.Offsets...)

	case "POST /dynamic_close":
		q := r.URL.Query()
		var in struct {
			WID        uint64
			Csum       string
			Size       uint64
			ChunkCount uint64
		}
		var perr error
		if in.WID, perr = strconv.ParseUint(q.Get("wid"), 10, 64); perr != nil {
			httpError(w, 400, "close without wid query parameter")
			return
		}
		in.Csum = q.Get("csum")
		if in.Size, perr = strconv.ParseUint(q.Get("size"), 10, 64); perr != nil {
			httpError(w, 400, "close without size query parameter")
			return
		}
		if in.ChunkCount, perr = strconv.ParseUint(q.Get("chunk-count"), 10, 64); perr != nil {
			httpError(w, 400, "close without chunk-count query parameter")
			return
		}
		var fromBody struct {
			WID        uint64 `json:"wid"`
			Csum       string `json:"csum"`
			Size       uint64 `json:"size"`
			ChunkCount uint64 `json:"chunk-count"`
		}
		if err := json.Unmarshal(body, &fromBody); err != nil ||
			fromBody.WID != in.WID || fromBody.Csum != in.Csum ||
			fromBody.Size != in.Size || fromBody.ChunkCount != in.ChunkCount {
			httpError(w, 400, "close body %q does not match query parameters", body)
			return
		}
		m.Lock()
		defer m.Unlock()
		idx, ok := m.Indexes[in.WID]
		if !ok || idx.Closed {
			httpError(w, 400, "unknown or closed wid %d", in.WID)
			return
		}
		if uint64(len(idx.Digests)) != in.ChunkCount {
			httpError(w, 400, "chunk-count %d, appended %d", in.ChunkCount, len(idx.Digests))
			return
		}
		idx.Closed, idx.Csum, idx.Size, idx.ChunkCount = true, in.Csum, in.Size, in.ChunkCount

	case "POST /dynamic_chunk":
		q := r.URL.Query()
		m.Lock()
		delay := m.ChunkDelay
		m.Unlock()
		if delay != nil {
			time.Sleep(delay(q.Get("digest")))
		}
		plain, encrypted, err := m.decodeBlob(body)
		if err != nil {
			httpError(w, 400, "chunk: %v", err)
			return
		}
		if enc, _ := strconv.Atoi(q.Get("encoded-size")); enc != len(body) {
			httpError(w, 400, "encoded-size %d, body %d", enc, len(body))
			return
		}
		if size, _ := strconv.Atoi(q.Get("size")); size != len(plain) {
			httpError(w, 400, "size %d, plaintext %d", size, len(plain))
			return
		}
		// The real server trusts encrypted digests; the mock recomputes the
		// keyed digest SHA256(plain || id_key) to catch a client that frames
		// encrypted but digests plain (or vice versa).
		h := sha256.New()
		h.Write(plain)
		if encrypted {
			h.Write(m.idKey[:])
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != q.Get("digest") {
			httpError(w, 400, "digest %s, content hashes to %s", q.Get("digest"), got)
			return
		}
		m.Lock()
		m.Chunks[q.Get("digest")] = plain
		m.ChunksEncoded[q.Get("digest")] = append([]byte(nil), body...)
		m.known[q.Get("digest")] = true
		m.Unlock()

	case "POST /blob":
		q := r.URL.Query()
		payload, _, err := m.decodeBlob(body)
		if err != nil {
			httpError(w, 400, "blob: %v", err)
			return
		}
		if enc, _ := strconv.Atoi(q.Get("encoded-size")); enc != len(body) {
			httpError(w, 400, "encoded-size %d, body %d", enc, len(body))
			return
		}
		m.Lock()
		m.Blobs[q.Get("file-name")] = payload
		m.BlobsEncoded[q.Get("file-name")] = append([]byte(nil), body...)
		sess.blobs[q.Get("file-name")] = append([]byte(nil), body...)
		m.Unlock()

	case "GET /previous":
		m.Lock()
		name := r.URL.Query().Get("archive-name")
		data, ok := m.Previous[name]
		if !ok {
			// As on the real server.
			if last := m.lastSnapshot(sess.ns, sess.typ, sess.id, sess.time); last != nil {
				data, ok = last.Files[name]
			}
		}
		if ok {
			// Like the real server, downloading the previous index makes
			// its chunks known to the session.
			for i := 4096; i+40 <= len(data); i += 40 {
				m.known[hex.EncodeToString(data[i+8:i+40])] = true
			}
		}
		missingStatus, missingMsg := m.PreviousMissingStatus, m.PreviousMissingMsg
		m.Unlock()
		if !ok {
			if missingStatus != 0 {
				httpError(w, missingStatus, "%s", missingMsg)
			} else {
				httpError(w, 404, "no previous backup")
			}
			return
		}
		w.Write(data)

	case "POST /finish":
		m.Lock()
		defer m.Unlock()
		if err := m.commit(sess); err != nil {
			httpError(w, 400, "finish: %v", err)
			return
		}
		m.Finished = true

	default:
		httpError(w, 404, "mock: no endpoint %s %s", r.Method, r.URL.Path)
	}
}

// decodeBlob validates blob framing exactly as the server would: magic,
// CRC32 over the payload, zstd for the compressed magics. Encrypted blobs
// (44-byte header, CRC over the ciphertext only) are decrypted with the
// mock's key — an independent reimplementation of the client's framing, so
// the two can't share a bug. The second result reports whether the frame was
// encrypted.
func (m *Server) decodeBlob(framed []byte) ([]byte, bool, error) {
	if len(framed) < 12 {
		return nil, false, fmt.Errorf("framed blob too short: %d", len(framed))
	}
	encrypted := bytes.Equal(framed[:8], []byte{123, 103, 133, 190, 34, 45, 76, 240})
	encryptedCompr := bytes.Equal(framed[:8], []byte{230, 89, 27, 191, 11, 191, 216, 11})
	if encrypted || encryptedCompr {
		if m.cryptKey == nil {
			return nil, true, fmt.Errorf("encrypted blob but the mock has no key")
		}
		if len(framed) < 44 {
			return nil, true, fmt.Errorf("encrypted frame too short: %d", len(framed))
		}
		iv, tag, ct := framed[12:28], framed[28:44], framed[44:]
		if crc := binary.LittleEndian.Uint32(framed[8:12]); crc != crc32.ChecksumIEEE(ct) {
			return nil, true, fmt.Errorf("crc mismatch")
		}
		block, err := aes.NewCipher(m.cryptKey[:])
		if err != nil {
			return nil, true, err
		}
		aead, err := cipher.NewGCMWithNonceSize(block, 16)
		if err != nil {
			return nil, true, err
		}
		sealed := append(append(make([]byte, 0, len(ct)+16), ct...), tag...)
		payload, err := aead.Open(nil, iv, sealed, nil)
		if err != nil {
			return nil, true, fmt.Errorf("gcm open: %v", err)
		}
		if encryptedCompr {
			payload, err = m.zdec.DecodeAll(payload, nil)
		}
		return payload, true, err
	}

	payload := framed[12:]
	if crc := binary.LittleEndian.Uint32(framed[8:12]); crc != crc32.ChecksumIEEE(payload) {
		return nil, false, fmt.Errorf("crc mismatch")
	}
	switch {
	case bytes.Equal(framed[:8], []byte{66, 171, 56, 7, 190, 131, 112, 161}):
		return payload, false, nil
	case bytes.Equal(framed[:8], []byte{49, 185, 88, 66, 111, 182, 163, 127}):
		payload, err := m.zdec.DecodeAll(payload, nil)
		return payload, false, err
	}
	return nil, false, fmt.Errorf("unknown blob magic %x", framed[:8])
}

// SetCryptKey arms the mock's encrypted-upload verification, deriving the
// digest-namespace key independently of the client implementation.
func (m *Server) SetCryptKey(key [32]byte) {
	m.cryptKey = &key
	idKey, err := pbkdf2.Key(sha256.New, string(key[:]), []byte("_id_key"), 10, 32)
	if err != nil {
		m.t.Fatalf("mock id key: %v", err)
	}
	copy(m.idKey[:], idKey)
}

// MakeDidx builds a synthetic dynamic index file for previous-backup tests.
func MakeDidx(entries ...[32]byte) []byte {
	out := make([]byte, 4096, 4096+40*len(entries))
	copy(out, []byte{28, 145, 78, 165, 25, 186, 179, 205})
	offset := uint64(0)
	for _, d := range entries {
		offset += 1 << 20
		out = binary.LittleEndian.AppendUint64(out, offset)
		out = append(out, d[:]...)
	}
	return out
}
