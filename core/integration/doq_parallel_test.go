// SPDX-License-Identifier: MIT
package coretest

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func TestDoQParallelStreams(t *testing.T) { exerciseDoQ(t, false) }
func TestDoQColdBudget(t *testing.T)      { exerciseDoQ(t, true) }

func exerciseDoQ(t *testing.T, delayed bool) {
	nativeBinary(t)
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"doq"}}
	var reserves string
	if delayed {
		conf.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { time.Sleep(150 * time.Millisecond); return nil, nil }
		for i := 0; i < 9; i++ {
			reserves += fmt.Sprintf("fallback tls://127.0.0.1:%d\n", 47050+i)
		}
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", conf, &quic.Config{MaxIdleTimeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var accepted, requests atomic.Int32
	gate := make(chan struct{})
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						var n uint16
						if binary.Read(stream, binary.BigEndian, &n) != nil {
							return
						}
						wire := make([]byte, n)
						if _, err := io.ReadFull(stream, wire); err != nil {
							return
						}
						q := new(dns.Msg)
						if q.Unpack(wire) != nil || len(q.Question) != 1 || q.Id != 0 {
							return
						}
						t.Logf("stream %d on %s: %s", stream.StreamID(), conn.RemoteAddr(), q.Question[0].Name)
						if requests.Add(1) == 4 {
							close(gate)
						}
						select {
						case <-gate:
						case <-ctx.Done():
							return
						}
						if q.Question[0].Name == "stall.test." {
							return
						}
						if delayed {
							time.Sleep(200 * time.Millisecond)
						}
						r := new(dns.Msg).SetReply(q)
						wire, err = r.Pack()
						if err != nil {
							return
						}
						if binary.Write(stream, binary.BigEndian, uint16(len(wire))) != nil {
							return
						}
						stream.Write(wire)
						stream.Close()
					}()
				}
			}()
		}
	}()
	addr, _ := testResolver(t, "192.0.2.1 local.test\n", "ca_file "+ca+"\nupstream quic://"+listener.Addr().String()+"\n"+reserves)
	ask := func(name string, want int) error {
		client := dns.Client{Timeout: 4 * time.Second}
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		a, _, err := client.Exchange(q, addr)
		if err != nil || a.Id != q.Id || a.Rcode != want || len(a.Question) != 1 || a.Question[0].Name != name {
			return fmt.Errorf("%s: %v %v", name, a, err)
		}
		return nil
	}
	for round := 0; round < 2; round++ {
		done := make(chan error, 8)
		for i := 0; i < 8; i++ {
			name := fmt.Sprintf("burst-%d-%d.test.", round, i)
			go func() { done <- ask(name, dns.RcodeSuccess) }()
		}
		for i := 0; i < 8; i++ {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if accepted.Load() != 1 || requests.Load() != int32((round+1)*8) {
			t.Fatalf("round %d connections=%d streams=%d", round, accepted.Load(), requests.Load())
		}
		if delayed {
			return
		}
	}
	stalled := make(chan error, 1)
	go func() { stalled <- ask("stall.test.", dns.RcodeServerFailure) }()
	until := time.Now().Add(time.Second)
	for requests.Load() < 17 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if err := ask("sibling.test.", 0); err != nil {
		t.Fatal(err)
	}
	if err := <-stalled; err != nil {
		t.Fatal(err)
	}
	if accepted.Load() != 1 || requests.Load() != 18 {
		t.Fatalf("connections=%d streams=%d", accepted.Load(), requests.Load())
	}
	t.Log("16 burst queries + stalled stream + sibling on one DoQ connection")
	time.Sleep(4400 * time.Millisecond)
	if err := ask("after-idle.test.", 0); err != nil {
		t.Fatal(err)
	}
	if accepted.Load() != 2 {
		t.Fatalf("negotiated idle timeout: connections=%d", accepted.Load())
	}
}

// Drop one full-size application datagram after handshake. The client must
// send the same STREAM range again, not issue a second DNS request.
type dropDoQ struct {
	net.PacketConn
	drop atomic.Bool
}

func (p *dropDoQ) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, a, e := p.PacketConn.ReadFrom(buf)
		if e == nil && n > 100 && p.drop.CompareAndSwap(true, false) {
			continue
		}
		return n, a, e
	}
}
func TestDoQDiagnostics(t *testing.T) {
	exerciseLateReply(t, dns.TypeAAAA, "1")
}

func TestDoQProofDiagnostics(t *testing.T) {
	for _, typ := range []uint16{dns.TypeDS, dns.TypeDNSKEY} {
		t.Run(dns.TypeToString[typ], func(t *testing.T) { exerciseLateReply(t, typ, "1") })
	}
}

func TestDoQHTTPSWithoutDiagnostics(t *testing.T) {
	exerciseLateReply(t, dns.TypeHTTPS, "0")
}

func exerciseLateReply(t *testing.T, lateType uint16, diagnostics string) {
	nativeBinary(t)
	t.Setenv("SDM_QUIC_DIAGNOSTICS", diagnostics)
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	drop := &dropDoQ{PacketConn: pc}
	server, err := quic.Listen(drop, &tls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var hits atomic.Int32
	go func() {
		for {
			c, e := server.Accept(ctx)
			if e != nil {
				return
			}
			go func() {
				for {
					st, e := c.AcceptStream(ctx)
					if e != nil {
						return
					}
					go func() {
						var size uint16
						if binary.Read(st, binary.BigEndian, &size) != nil {
							return
						}
						b := make([]byte, size)
						if _, e := io.ReadFull(st, b); e != nil {
							return
						}
						q := new(dns.Msg)
						if q.Unpack(b) != nil {
							return
						}
						switch q.Question[0].Name {
						case "slow.test.":
							time.Sleep(290 * time.Millisecond)
						case "late.test.":
							time.Sleep(670 * time.Millisecond)
						case "loss.test.":
							hits.Add(1)
						}
						b, _ = new(dns.Msg).SetReply(q).Pack()
						binary.Write(st, binary.BigEndian, uint16(len(b)))
						st.Write(b)
						st.Close()
					}()
				}
			}()
		}
	}()
	conf := "ca_file " + ca + "\nupstream quic://" + server.Addr().String() + "\n"
	for i := 0; i < 9; i++ {
		conf += fmt.Sprintf("fallback tls://127.0.0.1:%d\n", 48050+i)
	}
	addr, control := testResolver(t, "192.0.2.1 local.test\n", conf)
	ask := func(name string, typ uint16, want int) {
		q := new(dns.Msg).SetQuestion(name, typ)
		if name == "loss.test." {
			q.SetEdns0(1232, false)
			q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 192)})
			drop.drop.Store(true)
		}
		client := dns.Client{Timeout: 4 * time.Second}
		r, _, err := client.Exchange(q, addr)
		if err != nil || r.Rcode != want {
			t.Fatalf("%s: %v %v", name, r, err)
		}
	}
	ask("warm.test.", dns.TypeA, 0)
	ask("warm6.test.", lateType, 0)
	ask("slow.test.", lateType, 0)
	ask("loss.test.", dns.TypeA, 0)
	if drop.drop.Load() || hits.Load() != 1 {
		t.Fatalf("drop pending=%v hits=%d", drop.drop.Load(), hits.Load())
	}
	ask("late.test.", lateType, dns.RcodeServerFailure)
	time.Sleep(750 * time.Millisecond)
	ask("after.test.", dns.TypeA, 0)
	ask("after6.test.", lateType, 0)
	data := readNetwork(t, control)
	estimated := false
	var reserve any
	if diagnostics == "1" {
		t.Logf("observed=%v late=%v lag=%v retransmits=%v", data["quic_observed"], data["quic_late"], data["quic_last_lag_ms"], data["quic_retransmits"])
		primary := data["upstreams"].([]any)[0].(map[string]any)
		if primary["last_failure"] == nil || primary["last_failure"] == "0001-01-01T00:00:00Z" || primary["timeouts"].(float64) < 1 || primary["state"] != "up" {
			t.Fatalf("missing timeout after successful reuse: %v", primary)
		}
		rows, ok := data["quic_late_history"].([]any)
		if !ok || len(rows) != 1 {
			t.Fatalf("late history %v", rows)
		}
		row := rows[0].(map[string]any)
		bins := row["bins"].([]any)
		reserve = row["reserve_ms"]
		estimated = row["estimated"] == float64(1)
		lag := data["quic_last_lag_ms"].(float64)
		index := 0
		for _, limit := range []float64{50, 100, 200, 500, 1000} {
			if lag > limit {
				index++
			}
		}
		if estimated {
			if os.Getenv("SDM_TEST_QEMU_USER_MODE") != "1" || row["reserve_ms"] != float64(0) {
				t.Fatalf("unexpected estimate: %v", row)
			}
		} else if row["estimated"] != float64(0) || row["reserve_ms"].(float64) < 660 || row["reserve_ms"].(float64) > 750 {
			t.Fatalf("invalid measured reserve: %v", row)
		}
		if row["server"] != "quic://"+server.Addr().String() || row["type"] != float64(lateType) || len(bins) != 6 || bins[index] != float64(1) {
			t.Fatalf("bad late sample %v", row)
		}
		if data["quic_late"] != float64(1) || data["quic_observed"] != float64(1) || data["quic_retransmits"] == nil || data["quic_retransmits"].(float64) < 1 {
			t.Fail()
		}
	} else if data["quic_observed"] != nil {
		t.Fatal("diagnostics unexpectedly enabled")
	}
	r, e := control.Get("http://localhost/snapshot?limit=30")
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	var snap struct {
		Rows []struct {
			Domain   string
			Attempts []map[string]any
		}
	}
	if e = json.NewDecoder(r.Body).Decode(&snap); e != nil {
		t.Fatal(e)
	}
	found := 0
	for _, x := range snap.Rows {
		if x.Domain != "after.test" && x.Domain != "after6.test" && x.Domain != "late.test" && x.Domain != "slow.test" && x.Domain != "loss.test" {
			continue
		}
		if len(x.Attempts) == 0 {
			continue
		}
		a := x.Attempts[0]
		t.Logf("%s: %v", x.Domain, a)
		budget, ok := a["quic_budget_ms"].(float64)
		if !ok || budget < 350 || a["reused"] != true || a["quic_lost"] == nil || a["quic_rtt_ms"] == nil {
			t.Fail()
		}
		if x.Domain == "after.test" && a["quic_late_budget_ms"] != nil {
			t.Errorf("late reply affected A %v", a)
		}
		if estimated && a["quic_late_budget_ms"] != nil {
			t.Errorf("estimated delay changed budget %v", a)
		}
		if x.Domain == "after6.test" && !estimated && (diagnostics == "1" || os.Getenv("SDM_TEST_QEMU_USER_MODE") != "1") &&
			(a["quic_late_budget_ms"] == nil || (reserve != nil && a["quic_late_budget_ms"] != reserve) || budget < 660 || budget > 750) {
			t.Errorf("late budget %v", a)
		}
		if x.Domain == "loss.test" && a["quic_retransmits"] == float64(0) {
			t.Fail()
		}
		// DS and DNSKEY learn from measured late replies only. A successful
		// slow reply does not populate the A/AAAA/HTTPS reply window for them.
		if x.Domain == "late.test" && (a["failure"] != "timeout" ||
			(lateType != dns.TypeDS && lateType != dns.TypeDNSKEY && budget < 362)) {
			t.Fail()
		}
		found++
	}
	if found != 5 {
		t.Fatalf("only %d diagnostic rows", found)
	}
}
