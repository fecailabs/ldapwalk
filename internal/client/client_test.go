package client

import (
	"encoding/hex"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/bind"
	"github.com/fecailabs/ldapwalk/internal/message"
	"github.com/fecailabs/ldapwalk/internal/search"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return data
}

const (
	bindOKFixture       = "300c02010161070a010004000400"
	bindDeniedFixture   = "300c02010161070a013104000400"
	entryAdminFixture   = "3041020102643c0419636e3d61646d696e2c64633d636f72702c64633d6c6f63616c301f300e04037569643107040561646d696e300d0402636e3107040541646d696e"
	rootDSEEntryFixture = "304c0201026447040030433024040e6e616d696e67436f6e74657874733112041064633d636f72702c64633d6c6f63616c301b0414737570706f727465644c44415056657273696f6e3103040133"
	searchDoneOKFixture = "300c02010265070a010004000400"
	searchDone32Fixture = "300c02010265070a012004000400"
	unsolicitedFixture  = "300c02010078070a010004000400"
)

type fakeServer struct {
	listener net.Listener
	bind     [][]byte
	search   func(n int) [][]byte
}

func startFakeServer(t *testing.T, s fakeServer) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go serveFake(listener, s)
	return listener.Addr().String()
}

func serveFake(listener net.Listener, s fakeServer) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	reader := ber.NewReader(conn)
	searches := 0
	for {
		tag, content, err := reader.Read()
		if err != nil {
			return
		}
		msg, err := message.DecodeParts(tag, content)
		if err != nil {
			return
		}
		switch msg.Tag {
		case message.OpBindRequest:
			for _, payload := range s.bind {
				conn.Write(payload)
			}
		case message.OpSearchRequest:
			for _, payload := range s.search(searches) {
				conn.Write(payload)
			}
			searches++
		case message.OpUnbindRequest:
			return
		}
	}
}

func dialFake(t *testing.T, addr string) *Conn {
	t.Helper()
	host, port := hostPort(addr)
	conn, err := Dial(Options{Host: host, Port: port, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func hostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestWalkAgainstFakeServer(t *testing.T) {
	addr := startFakeServer(t, fakeServer{
		bind: [][]byte{mustHex(t, bindOKFixture)},
		search: func(int) [][]byte {
			return [][]byte{mustHex(t, entryAdminFixture), mustHex(t, searchDoneOKFixture)}
		},
	})
	conn := dialFake(t, addr)
	response, err := conn.Bind("", "", time.Second)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if response.ResultCode != bind.Success {
		t.Fatalf("bind code = %d, want 0", response.ResultCode)
	}
	request := search.Request{
		Base:   "dc=corp,dc=local",
		Scope:  search.ScopeSub,
		Filter: search.Equality("uid", "admin"),
	}
	entries, done, err := conn.Search(request, time.Second)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if done.ResultCode != 0 {
		t.Errorf("done code = %d, want 0", done.ResultCode)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if entries[0].DN != "cn=admin,dc=corp,dc=local" {
		t.Errorf("DN = %q", entries[0].DN)
	}
	if values := entries[0].Get("uid"); len(values) != 1 || values[0] != "admin" {
		t.Errorf("uid = %v", values)
	}
	if values := entries[0].Get("cn"); len(values) != 1 || values[0] != "Admin" {
		t.Errorf("cn = %v", values)
	}
	if err := conn.Unbind(time.Second); err != nil {
		t.Errorf("unbind: %v", err)
	}
}

func TestRootDSEAgainstFakeServer(t *testing.T) {
	addr := startFakeServer(t, fakeServer{
		bind: [][]byte{mustHex(t, bindOKFixture)},
		search: func(int) [][]byte {
			return [][]byte{mustHex(t, rootDSEEntryFixture), mustHex(t, searchDoneOKFixture)}
		},
	})
	conn := dialFake(t, addr)
	if _, err := conn.Bind("", "", time.Second); err != nil {
		t.Fatalf("bind: %v", err)
	}
	request := search.Request{Base: "", Scope: search.ScopeBase, Filter: search.Present("objectClass")}
	entries, done, err := conn.Search(request, time.Second)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if done.ResultCode != 0 || len(entries) != 1 {
		t.Fatalf("done %d entries %d", done.ResultCode, len(entries))
	}
	if values := entries[0].Get("namingContexts"); len(values) != 1 || values[0] != "dc=corp,dc=local" {
		t.Errorf("namingContexts = %v", values)
	}
	if values := entries[0].Get("supportedLDAPVersion"); len(values) != 1 || values[0] != "3" {
		t.Errorf("supportedLDAPVersion = %v", values)
	}
}

func TestBindInvalidCredentials(t *testing.T) {
	addr := startFakeServer(t, fakeServer{
		bind: [][]byte{mustHex(t, bindDeniedFixture)},
		search: func(int) [][]byte {
			return nil
		},
	})
	conn := dialFake(t, addr)
	response, err := conn.Bind("cn=admin,dc=corp,dc=local", "wrong", time.Second)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if response.ResultCode != bind.InvalidCredentials {
		t.Errorf("code = %d, want 49", response.ResultCode)
	}
	if !response.Failed() || response.Error() != "bind: invalidCredentials" {
		t.Errorf("response = %+v", response)
	}
}

func TestSearchDoneErrorCode(t *testing.T) {
	addr := startFakeServer(t, fakeServer{
		bind: [][]byte{mustHex(t, bindOKFixture)},
		search: func(int) [][]byte {
			return [][]byte{mustHex(t, searchDone32Fixture)}
		},
	})
	conn := dialFake(t, addr)
	if _, err := conn.Bind("", "", time.Second); err != nil {
		t.Fatalf("bind: %v", err)
	}
	request := search.Request{Base: "dc=gone,dc=local", Scope: search.ScopeSub, Filter: search.Present("objectClass")}
	entries, done, err := conn.Search(request, time.Second)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("entries = %d, want 0", len(entries))
	}
	if done.ResultCode != 32 {
		t.Errorf("done code = %d, want 32", done.ResultCode)
	}
}

func TestSearchSkipsUnsolicitedMessages(t *testing.T) {
	addr := startFakeServer(t, fakeServer{
		bind: [][]byte{mustHex(t, bindOKFixture)},
		search: func(int) [][]byte {
			return [][]byte{
				mustHex(t, unsolicitedFixture),
				mustHex(t, entryAdminFixture),
				mustHex(t, searchDoneOKFixture),
			}
		},
	})
	conn := dialFake(t, addr)
	if _, err := conn.Bind("", "", time.Second); err != nil {
		t.Fatalf("bind: %v", err)
	}
	request := search.Request{Base: "dc=corp,dc=local", Scope: search.ScopeSub, Filter: search.Present("uid")}
	entries, done, err := conn.Search(request, time.Second)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if done.ResultCode != 0 || len(entries) != 1 {
		t.Fatalf("done %d entries %d, want clean single entry", done.ResultCode, len(entries))
	}
}

func TestBindTimeoutAgainstSilentServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	conn, err := Dial(Options{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Timeout: time.Second})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_, err = conn.Bind("", "", 100*time.Millisecond)
	if err == nil {
		t.Fatal("bind against silent server should time out")
	}
}

func TestDialRefused(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	_, err = Dial(Options{Host: "127.0.0.1", Port: port, Timeout: time.Second})
	if err == nil {
		t.Fatal("dial to closed port should fail")
	}
}
