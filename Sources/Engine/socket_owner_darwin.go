package process

/*
#include <arpa/inet.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    pid_t pid;
    int fd;
    uid_t uid;
    uint64_t generation;
    uint16_t local_port, remote_port;
    uint8_t flags;
    struct in6_addr local, remote;
} sl_socket;

static int sl_read_socket(pid_t pid, int fd, int tcp, uint16_t port, sl_socket *result) {
    struct socket_fdinfo info;
    if (proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != sizeof(info)) return 0;
    const struct socket_info *s = &info.psi;
    if (tcp ? s->soi_kind != SOCKINFO_TCP :
            (s->soi_kind != SOCKINFO_IN || s->soi_protocol != IPPROTO_UDP)) return 0;
    const struct in_sockinfo *ip = tcp ? &s->soi_proto.pri_tcp.tcpsi_ini : &s->soi_proto.pri_in;
    if (ntohs(ip->insi_lport) != port) return 0;

    // soi_stat.vst_uid is not the process UID on Darwin.
    struct proc_bsdshortinfo bsd;
    if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &bsd, sizeof(bsd)) != sizeof(bsd)) return -1;
    *result = (sl_socket){
        .pid = pid, .fd = fd, .uid = bsd.pbsi_uid, .generation = ip->insi_gencnt,
        .local_port = port, .remote_port = ntohs(ip->insi_fport), .flags = ip->insi_vflag,
        .local = ip->insi_laddr.ina_6, .remote = ip->insi_faddr.ina_6
    };
    return 1;
}

// Do not accept a truncated list. New descriptors can appear between sizing and reading.
static int sl_list(int pid, void **buffer, int *capacity) {
    for (;;) {
        int n = pid ? proc_pidinfo(pid, PROC_PIDLISTFDS, 0, *buffer, *capacity)
                    : proc_listpids(geteuid() ? PROC_UID_ONLY : PROC_ALL_PIDS, geteuid(), *buffer, *capacity);
        if (n <= 0) return pid ? 0 : -1;
        if (n < *capacity) return n;
        if (*capacity >= (1 << 24)) return -1;
        int next = *capacity ? *capacity * 2 : 16384;
        void *larger = realloc(*buffer, next);
        if (!larger) return -1;
        *buffer = larger;
        *capacity = next;
    }
}

// One cgo call per scan. Only return candidates on the requested source port.
static int sl_candidates(int tcp, uint16_t port, sl_socket *out, int limit) {
    void *pids = NULL, *fds = NULL;
    int pid_size = 0, fd_size = 0, count = 0;
    int np = sl_list(0, &pids, &pid_size);
    if (np < 0) goto fail;
    for (int i = 0; i < np / (int)sizeof(pid_t); i++) {
        pid_t pid = ((pid_t *)pids)[i];
        if (pid <= 0) continue;
        int nf = sl_list(pid, &fds, &fd_size);
        if (nf < 0) goto fail;
        for (int j = 0; j < nf / (int)sizeof(struct proc_fdinfo); j++) {
            struct proc_fdinfo fd = ((struct proc_fdinfo *)fds)[j];
            if (fd.proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            sl_socket candidate;
            int ok = sl_read_socket(pid, fd.proc_fd, tcp, port, &candidate);
            if (ok < 0 || (ok && count == limit)) goto fail;
            if (ok) out[count++] = candidate;
        }
    }
    goto done;
fail:
    count = -1;
done:
    free(fds);
    free(pids);
    return count;
}
*/
import "C"

import (
	"net/netip"
	"os"
	"unsafe"

	N "github.com/sagernet/sing/common/network"
)

// macOS can return a successful pcblist_n containing only this process's
// sockets. A foreign PID is evidence of visibility; a nonzero row count isn't.
func hasForeignOwner(entries []darwinConnectionEntry) bool {
	self := uint32(os.Getpid())
	for _, entry := range entries {
		if entry.pid != 0 && entry.pid != self {
			return true
		}
	}
	return false
}

func procSocketEntry(s *C.sl_socket, v4 bool) (darwinConnectionEntry, bool) {
	local := *(*[16]byte)(unsafe.Pointer(&s.local))
	peer := *(*[16]byte)(unsafe.Pointer(&s.remote))
	entry := darwinConnectionEntry{
		pid: uint32(s.pid), uid: int32(s.uid),
		localPort: uint16(s.local_port), remotePort: uint16(s.remote_port),
	}
	if v4 && s.flags&C.INI_IPV4 != 0 {
		entry.localAddr = netip.AddrFrom4([4]byte(local[12:]))
		entry.remoteAddr = netip.AddrFrom4([4]byte(peer[12:]))
	} else if !v4 && s.flags&C.INI_IPV6 != 0 {
		entry.localAddr = netip.AddrFrom16(local)
		entry.remoteAddr = netip.AddrFrom16(peer)
	} else {
		return entry, false
	}
	return entry, true
}

func findProcSocket(network string, source, destination netip.AddrPort) (darwinConnectionEntry, error) {
	var tcp C.int
	if network == N.NetworkTCP {
		tcp = 1
	}
	if !source.IsValid() || source.Port() == 0 {
		return darwinConnectionEntry{}, ErrNotFound
	}
	// An unusually large number of owners is not safe to disambiguate.
	var sockets [64]C.sl_socket
	n := int(C.sl_candidates(tcp, C.uint16_t(source.Port()), &sockets[0], C.int(len(sockets))))
	if n <= 0 {
		return darwinConnectionEntry{}, ErrNotFound
	}
	v4 := source.Addr().Is4()
	entries := make([]darwinConnectionEntry, 0, n)
	for i := range n {
		if e, ok := procSocketEntry(&sockets[i], v4); ok {
			entries = append(entries, e)
		}
	}
	match, _, err := matchDarwinConnectionEntry(entries, network, source, destination)
	if err != nil {
		return darwinConnectionEntry{}, err
	}
	// Re-read the winning FD. The process, port or FD can be reused during a scan.
	for i := range n {
		s := &sockets[i]
		if e, ok := procSocketEntry(s, v4); !ok || e != match {
			continue
		}
		var current C.sl_socket
		if C.sl_read_socket(s.pid, s.fd, tcp, s.local_port, &current) != 1 || current.generation != s.generation {
			continue
		}
		if e, ok := procSocketEntry(&current, v4); ok && e == match {
			return match, nil
		}
	}
	return darwinConnectionEntry{}, ErrNotFound
}

// CheckDarwinParentOwner exercises the same lookup as the router, with a known
// client in another process. A self-only socket table must not pass this test.
func CheckDarwinParentOwner(network string, source, destination netip.AddrPort) error {
	entry, err := sharedDarwinConnectionFinder.lookup(network, source, destination)
	if err != nil {
		return err
	}
	if entry.pid <= 1 || int(entry.pid) != os.Getppid() || int(entry.uid) != os.Geteuid() {
		return ErrNotFound
	}
	path, err := getExecPathFromPID(entry.pid)
	if err != nil || resolveWebKitOwner(entry.pid, path) == "" {
		return ErrNotFound
	}
	return nil
}
