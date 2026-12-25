package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/control"
	"github.com/spf13/cobra"
)

func init() {
	mainCommand.AddCommand(&cobra.Command{Use: "split-dns", Hidden: true, Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(_ *cobra.Command, _ []string) error { return serveSplitDNS() }})
}

// The helper sends a new snapshot when a connection changes. Only the helper
// can approve an address after it installed the host route and PF guard.
type resolverState struct {
	Port      uint16
	Interface string
	Index     int
	Source    string
	Servers   []string
	Domains   []string
	Approved  map[string][]string
}

type splitResolver struct {
	mu         sync.RWMutex
	state      resolverState
	pending    map[string][]string
	cancel     context.CancelFunc
	generation uint64
}

func (s *splitResolver) update(next resolverState) map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.state
	s.state = next
	if s.pending == nil || prev.Index != next.Index || prev.Source != next.Source || prev.Interface != next.Interface ||
		!slices.Equal(prev.Servers, next.Servers) || !slices.Equal(prev.Domains, next.Domains) {
		if s.cancel != nil {
			s.cancel()
		}
		s.generation++
		s.state.Approved = nil
		s.pending = map[string][]string{}
		ctx, cancel := context.WithCancel(context.Background())
		s.cancel = cancel
		if next.Index > 0 && len(next.Servers) > 0 {
			for _, domain := range next.Domains {
				go s.refresh(ctx, next, domain, s.generation)
			}
		}
	}
	result := map[string][]string{}
	for k, v := range s.pending {
		result[k] = v
	}
	return result
}

// Do not turn unrelated records supplied by an upstream into host routes.
func answerNames(domain string, answer []dns.RR) map[string]bool {
	names := map[string]bool{strings.ToLower(dns.Fqdn(domain)): true}
	for i := 0; i < 16; i++ {
		count := len(names)
		for _, record := range answer {
			if alias, ok := record.(*dns.CNAME); ok && names[strings.ToLower(alias.Hdr.Name)] {
				names[strings.ToLower(alias.Target)] = true
			}
		}
		if len(names) == count {
			break
		}
	}
	return names
}

func (s *splitResolver) refresh(ctx context.Context, state resolverState, domain string, generation uint64) {
	for {
		var addresses []string
		ttl := uint32(60)
		success := true
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			query := new(dns.Msg).SetQuestion(dns.Fqdn(domain), qtype)
			reply := state.exchange(ctx, query)
			if reply == nil || reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
				success = false
				continue
			}
			names := answerNames(domain, reply.Answer)
			for _, answer := range reply.Answer {
				if !names[strings.ToLower(answer.Header().Name)] {
					continue
				}
				if answer.Header().Ttl < ttl {
					ttl = answer.Header().Ttl
				}
				if answer.Header().Rrtype != qtype {
					continue
				}
				var ip net.IP
				switch rr := answer.(type) {
				case *dns.A:
					ip = rr.A
				case *dns.AAAA:
					ip = rr.AAAA
				default:
					continue
				}
				if ip.IsGlobalUnicast() && !slices.Contains(addresses, ip.String()) && len(addresses) < 32 {
					addresses = append(addresses, ip.String())
				}
			}
		}
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		if s.generation == generation {
			if success || len(addresses) > 0 {
				s.pending[domain] = addresses
			} else {
				delete(s.pending, domain)
			}
		}
		s.mu.Unlock()
		if len(addresses) == 0 || !success {
			ttl = 5
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(max(ttl, 2)) * time.Second):
		}
	}
}

func (state resolverState) connected() bool {
	if state.Index <= 0 || state.Interface == "" {
		return false
	}
	iface, err := net.InterfaceByIndex(state.Index)
	if err != nil || iface.Name != state.Interface || iface.Flags&net.FlagUp == 0 {
		return false
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addresses {
		ip, _, err := net.ParseCIDR(a.String())
		if err == nil && ip.String() == state.Source {
			return true
		}
	}
	return false
}

func (state resolverState) exchange(ctx context.Context, q *dns.Msg) *dns.Msg {
	for _, server := range state.Servers {
		ip, err := netip.ParseAddr(server)
		if err != nil || !ip.IsGlobalUnicast() {
			continue
		}
		for _, proto := range []string{"udp", "tcp"} {
			if !state.connected() || ctx.Err() != nil {
				return nil
			}
			d := net.Dialer{Control: control.BindToInterface(nil, state.Interface, state.Index)}
			client := dns.Client{Net: proto, Timeout: 1500 * time.Millisecond, Dialer: &d}
			answer, _, err := client.ExchangeContext(ctx, q, net.JoinHostPort(ip.String(), "53"))
			if err != nil || !answer.Response || len(answer.Question) != 1 ||
				!strings.EqualFold(answer.Question[0].Name, q.Question[0].Name) ||
				answer.Question[0].Qtype != q.Question[0].Qtype {
				break
			}
			if answer.Truncated {
				continue
			}
			if answer.Rcode == dns.RcodeServerFailure || answer.Rcode == dns.RcodeRefused {
				break
			}
			return answer
		}
	}
	return nil
}

func (s *splitResolver) answer(q *dns.Msg) *dns.Msg {
	s.mu.RLock()
	state := s.state
	s.mu.RUnlock()
	failed := new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery || q.Question[0].Qclass != dns.ClassINET || !state.connected() {
		return failed
	}
	question := q.Question[0]
	name := strings.ToLower(strings.TrimSuffix(question.Name, "."))
	if slices.Contains(state.Domains, name) {
		addresses, ok := state.Approved[name]
		if !ok || len(addresses) == 0 {
			return failed
		}
		reply := new(dns.Msg).SetReply(q)
		reply.RecursionAvailable = true
		for _, raw := range addresses {
			h := dns.RR_Header{Name: question.Name, Class: dns.ClassINET, Rrtype: question.Qtype, Ttl: 2}
			ip := net.ParseIP(raw)
			if ip == nil {
				continue
			}
			if question.Qtype == dns.TypeA && ip.To4() != nil {
				reply.Answer = append(reply.Answer, &dns.A{Hdr: h, A: ip.To4()})
			}
			if question.Qtype == dns.TypeAAAA && ip.To4() == nil {
				reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: h, AAAA: ip})
			}
		}
		return reply
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if reply := state.exchange(ctx, q); reply != nil {
		return reply
	}
	return failed
}

func (s *splitResolver) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	reply := s.answer(q)
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := dns.MinMsgSize
		if opt := q.IsEdns0(); opt != nil {
			size = min(1232, int(opt.UDPSize()))
		}
		reply.Truncate(size)
	}
	_ = w.WriteMsg(reply)
}

func serveSplitDNS() error {
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	workers := map[uint16]*splitResolver{}
	failed := make(chan error, 1)
	for {
		var states []resolverState
		if err := dec.Decode(&states); err != nil {
			return nil
		}
		select {
		case err := <-failed:
			return err
		default:
		}
		records := map[string][]string{}
		for _, state := range states {
			worker := workers[state.Port]
			if worker == nil {
				if state.Port < 39900 || state.Port >= 39932 {
					return fmt.Errorf("invalid resolver port")
				}
				worker = &splitResolver{}
				workers[state.Port] = worker
				address := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(state.Port)))
				tcp, err := net.Listen("tcp4", address)
				if err != nil {
					return err
				}
				udp, err := net.ListenPacket("udp4", address)
				if err != nil {
					return err
				}
				for _, srv := range []*dns.Server{{Listener: tcp, Handler: worker}, {PacketConn: udp, Handler: worker, UDPSize: 4096}} {
					go func() { failed <- srv.ActivateAndServe() }()
				}
			}
			for k, v := range worker.update(state) {
				records[k] = append([]string{}, v...)
			}
		}
		if err := enc.Encode(records); err != nil {
			return err
		}
	}
}
