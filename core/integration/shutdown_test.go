// SPDX-License-Identifier: MIT
package coretest

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Shutdown must interrupt an operation parked on upstream I/O instead of
// waiting for the full upstream/client deadline.
func TestShutdownWhileQueryPending(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(body) != nil {
			return
		}
		a := new(dns.Msg).SetReply(q)
		out, _ := a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	defer srv.Close()
	defer close(release)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, nil, 0600); err != nil {
		t.Fatal(err)
	}
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := port.Addr().String()
	port.Close()
	config := filepath.Join(dir, "dns.conf")
	conf := "listen " + addr + "\nhosts " + hosts + "\nca_file " + ca + "\nupstream " + srv.URL + "/dns-query\n"
	if err := os.WriteFile(config, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	_, stop := launchNative(t, nativeBinary(t), config)
	q := new(dns.Msg).SetQuestion("slow.test.", dns.TypeA)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = (&dns.Client{Timeout: 6 * time.Second}).Exchange(q, addr)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream was not reached")
	}
	start := time.Now()
	stop()
	elapsed := time.Since(start)
	<-done
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("shutdown waited for upstream deadline: %v", elapsed)
	}
}
