package main

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestSplitLaneDNSOfflineAndApproval(t *testing.T) {
	loop, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	const domain = "rdp.corporate.example"
	state := resolverState{Interface: "lo0", Index: loop.Index, Source: "127.0.0.1", Domains: []string{domain}}
	var worker splitResolver
	worker.update(state)
	q := new(dns.Msg).SetQuestion("RDP.Corporate.Example.", dns.TypeA)
	if got := worker.answer(q); got.Rcode != dns.RcodeServerFailure {
		t.Fatal("unapproved address escaped")
	}
	state.Approved = map[string][]string{domain: {"192.0.2.1", "2001:db8::1"}}
	worker.update(state)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q.Question[0].Qtype = qtype
		reply := worker.answer(q)
		if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 || reply.Answer[0].Header().Rrtype != qtype {
			t.Fatalf("bad approved response: %v", reply)
		}
	}
	state.Index = 0
	worker.update(state)
	if got := worker.answer(q); got.Rcode != dns.RcodeServerFailure || len(got.Answer) > 0 {
		t.Fatal("offline resolver answered from cache")
	}
	zone := new(dns.Msg).SetQuestion("another.corporate.example.", dns.TypeA)
	if got := worker.answer(zone); got.Rcode != dns.RcodeServerFailure {
		t.Fatal("offline zone was not blocked")
	}
	state.Index = loop.Index
	state.Source = "192.0.2.9"
	worker.update(state)
	if got := worker.answer(q); got.Rcode != dns.RcodeServerFailure {
		t.Fatal("interface address changed")
	}
}

func TestSplitLaneDNSAliases(t *testing.T) {
	names := answerNames("work.example", []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: "alias.example."}, Target: "end.example."},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "Work.Example."}, Target: "alias.example."},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "foreign.example."}, Target: "unrelated.example."},
	})
	if !names["end.example."] || names["unrelated.example."] || names["foreign.example."] {
		t.Fatal(names)
	}
}
