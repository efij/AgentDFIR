package endpoint

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Linux auditd (/var/log/audit/audit.log). One kernel event spans several
// records sharing msg=audit(<epoch>.<ms>:<serial>): SYSCALL (pid/ppid/exe/
// uid/success), EXECVE (argv, hex-encoded when it has spaces/specials),
// CWD, PATH (nametype=CREATE/DELETE/NORMAL), SOCKADDR (saddr hex).
//
// An open/openat that is not a write gives a read record (FileOp "read")
// only when its SYSCALL carries a watch key (key=), so only audited files
// yield reads; without PATH records (an exclude rule drops them) the
// record has the key and no path. TTY and USER_TTY records (kernel TTY
// auditing, pam_tty_audit) give kind "tty" with the keystrokes in Raw
// "data", hex-decoded, never in a printed field: they hold control bytes.

var (
	auditHdrRe = regexp.MustCompile(`^type=(\S+) msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$`)
	kvRe       = regexp.MustCompile(`(\w+)=("(?:[^"\\]|\\.)*"|\S+)`)
)

type auditEvent struct {
	ts       time.Time
	serial   string
	syscall  map[string]string
	execve   map[string]string
	cwd      string
	paths    []map[string]string
	saddr    string
	ttys     []auditTTY
	contid   string // container id: CONTAINER_ID/CONTAINER_OP contid=, or a cgroup= field
	contAuth bool   // contid came from contid= and overrides a cgroup= value
	line     int
}

type auditTTY struct {
	typ    string
	fields map[string]string
}

func loadAuditd(path string) (*LoadResult, error) {
	res := &LoadResult{}
	events := map[string]*auditEvent{}
	var order []string
	err := scanLines(path, res, func(line string, n int) {
		m := auditHdrRe.FindStringSubmatch(line)
		if m == nil {
			if strings.TrimSpace(line) != "" {
				res.problem(fmt.Sprintf("line %d: not an audit record", n))
			}
			return
		}
		typ, sec, ms, serial, body := m[1], m[2], m[3], m[4], m[5]
		key := sec + ":" + serial
		ev, ok := events[key]
		if !ok {
			s, _ := strconv.ParseInt(sec, 10, 64)
			f, _ := strconv.ParseInt(ms, 10, 64)
			// The fraction is milliseconds (three digits) in every auditd build.
			ev = &auditEvent{ts: time.Unix(s, f*int64(time.Millisecond)).UTC(), serial: serial, line: n}
			events[key] = ev
			order = append(order, key)
		}
		fields := parseKV(body)
		auditDropSignal(res, typ, fields, ev.ts, fmt.Sprintf("audit.log:%d (serial %s)", n, serial))
		if id, auth := auditContainerID(typ, fields); id != "" && !ev.contAuth && (auth || ev.contid == "") {
			ev.contid, ev.contAuth = id, auth
		}
		switch typ {
		case "SYSCALL":
			ev.syscall = fields
		case "EXECVE":
			ev.execve = fields
		case "CWD":
			ev.cwd = unq(fields["cwd"])
		case "PATH":
			ev.paths = append(ev.paths, fields)
		case "SOCKADDR":
			ev.saddr = fields["saddr"]
		case "TTY", "USER_TTY":
			ev.ttys = append(ev.ttys, auditTTY{typ, fields})
		}
	})
	if err != nil {
		return nil, err
	}
	// The audit serial numbers every kernel audit event; it is tracked for
	// each event in the file, used or not. It restarts at boot, and numbers
	// that repeat are not read as gaps (the file is sorted by serial).
	domain := "auditd/" + baseName(path)
	for _, key := range order {
		ev := events[key]
		if sn, err := strconv.ParseUint(ev.serial, 10, 64); err == nil && sn > 0 {
			res.seqObserve(domain, sn, ev.ts, true)
		}
	}
	for _, key := range order {
		ev := events[key]
		ref := fmt.Sprintf("audit.log:%d (serial %s)", ev.line, ev.serial)
		n0 := len(res.Records)
		pid, _ := strconv.Atoi(ev.syscall["pid"])
		ppid, _ := strconv.Atoi(ev.syscall["ppid"])
		exe := unq(ev.syscall["exe"])
		user := ev.syscall["auid"]
		if u := ev.syscall["uid"]; u != "" {
			user = u
		}
		switch {
		case ev.execve != nil:
			argc, _ := strconv.Atoi(ev.execve["argc"])
			var argv []string
			for i := 0; i < argc || (argc == 0 && i < 64); i++ {
				v, ok := ev.execve["a"+strconv.Itoa(i)]
				if !ok {
					if argc == 0 {
						break
					}
					continue
				}
				argv = append(argv, decodeAuditArg(v))
			}
			res.Records = append(res.Records, Record{Time: ev.ts, Kind: "process", PID: pid, PPID: ppid, Exe: exe,
				Cmdline: strings.Join(argv, " "), User: user, Cwd: ev.cwd, ContainerID: ev.contid, Source: "auditd", Ref: ref})
		case ev.saddr != "":
			ip, port := decodeSaddr(ev.saddr)
			if ip != "" {
				res.Records = append(res.Records, Record{Time: ev.ts, Kind: "network", PID: pid, PPID: ppid, Exe: exe,
					Cmdline: unq(ev.syscall["comm"]), DestIP: ip, DestPort: port, User: user, ContainerID: ev.contid, Source: "auditd", Ref: ref})
			}
		case len(ev.paths) > 0:
			for _, p := range ev.paths {
				op := ""
				switch strings.ToUpper(p["nametype"]) {
				case "CREATE":
					op = "create"
				case "DELETE":
					op = "delete"
				case "NORMAL":
					if ev.syscall["syscall"] != "" && isWriteSyscall(ev.syscall) {
						op = "modify"
					} else if auditReadKey(ev.syscall) != "" {
						op = "read"
					}
				}
				if op == "" {
					continue
				}
				name := unq(p["name"])
				if !strings.HasPrefix(name, "/") && ev.cwd != "" {
					name = strings.TrimSuffix(ev.cwd, "/") + "/" + name
				}
				res.Records = append(res.Records, Record{Time: ev.ts, Kind: "file", PID: pid, PPID: ppid, Exe: exe,
					Cmdline: unq(ev.syscall["comm"]), FilePath: name, FileOp: op, User: user, ContainerID: ev.contid, Source: "auditd", Ref: ref})
			}
		case auditReadKey(ev.syscall) != "":
			res.Records = append(res.Records, Record{Time: ev.ts, Kind: "file", PID: pid, PPID: ppid, Exe: exe,
				Cmdline: unq(ev.syscall["comm"]), FileOp: "read", User: user, ContainerID: ev.contid, Source: "auditd", Ref: ref})
		}
		for i := n0; i < len(res.Records); i++ {
			auditRaw(&res.Records[i], ev)
		}
		// Each TTY record gets only its own line, so many lines under one
		// serial stay linear.
		for _, tt := range ev.ttys {
			r := Record{Time: ev.ts, Kind: "tty", User: firstOf(tt.fields["uid"], tt.fields["auid"]), Source: "auditd", Ref: ref}
			r.PID, _ = strconv.Atoi(tt.fields["pid"])
			alias(&r, "data", decodeAuditArg(tt.fields["data"]))
			auditPut(&r, tt.typ, tt.fields, false)
			res.Records = append(res.Records, r)
		}
		if sn, err := strconv.ParseUint(ev.serial, 10, 64); err == nil && sn > 0 {
			for i := n0; i < len(res.Records); i++ {
				res.Records[i].Seq, res.Records[i].SeqDomain = sn, domain
				res.seqKind(domain, res.Records[i].Kind)
			}
		}
	}
	sort.SliceStable(res.Records, func(i, j int) bool { return res.Records[i].Time.Before(res.Records[j].Time) })
	return res, nil
}

// auditRaw fills Raw from the event's records as <TYPE>.<field>
// (SYSCALL.exe, EXECVE.a1, CWD.cwd, PATH.name once per PATH record,
// SOCKADDR.saddr), quotes removed and EXECVE arguments hex-decoded. The
// Sigma names come only from fields that hold that value: Image (exe),
// CommandLine (the EXECVE arguments joined), CurrentDirectory (cwd),
// TargetFilename (the PATH name, made absolute with cwd). auditd records
// no parent image, so ParentImage is never set.
func auditRaw(r *Record, ev *auditEvent) {
	alias(r, "Image", r.Exe)
	switch r.Kind {
	case "process":
		alias(r, "CommandLine", r.Cmdline)
		alias(r, "CurrentDirectory", ev.cwd)
	case "file":
		alias(r, "TargetFilename", r.FilePath)
		if r.FileOp == "read" {
			alias(r, "key", auditReadKey(ev.syscall))
		}
	}
	auditPut(r, "SYSCALL", ev.syscall, false)
	auditPut(r, "EXECVE", ev.execve, true)
	alias(r, "CWD.cwd", ev.cwd)
	for _, p := range ev.paths {
		auditPut(r, "PATH", p, false)
	}
	alias(r, "SOCKADDR.saddr", ev.saddr)
}

// auditPut stores one audit record's fields in Raw as <TYPE>.<field>,
// sorted, quotes removed, and EXECVE arguments hex-decoded when dec.
func auditPut(r *Record, typ string, m map[string]string, dec bool) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := unq(m[k])
		if dec && len(k) > 1 && k[0] == 'a' && k[1] >= '0' && k[1] <= '9' {
			v = decodeAuditArg(m[k])
		}
		r.SetRaw(typ+"."+k, v)
	}
}

// auditDropSignal notes records in which auditd or the kernel says
// events were lost: DAEMON_ERR / DAEMON_ABORT, and a nonzero lost= or
// audit_lost= counter (CONFIG_CHANGE, DAEMON_* and status records).
func auditDropSignal(res *LoadResult, typ string, fields map[string]string, t time.Time, ref string) {
	lost := 0
	for _, k := range []string{"lost", "audit_lost"} {
		if v, err := strconv.Atoi(unq(fields[k])); err == nil && v > lost {
			lost = v
		}
	}
	switch {
	case typ == "DAEMON_ERR" || typ == "DAEMON_ABORT":
		res.dropSignal(DropSignal{Signal: "daemon", Start: t, Detail: "auditd " + typ + ": events after this point may not have been written", Ref: ref})
	case lost > 0:
		res.dropSignal(DropSignal{Signal: "lost-events", End: t, Count: lost, Detail: fmt.Sprintf("audit lost counter is %d: the kernel dropped events before this record", lost), Ref: ref})
	}
}

// auditContainerID reads a container id from kernel-written audit fields
// only: contid= of the audit container-id records (CONTAINER_ID,
// CONTAINER_OP; kernels carrying that patch set), which is authoritative,
// or a dedicated cgroup= field holding a /proc/<pid>/cgroup style path.
// exe, comm, argv and path names are user-controlled (a binary can be
// named docker-<id>.scope) and are never scanned. Stock kernels log
// neither field, and then the record has no container.
func auditContainerID(typ string, fields map[string]string) (id string, authoritative bool) {
	if typ == "CONTAINER_ID" || typ == "CONTAINER_OP" {
		if c := unq(fields["contid"]); c != "" && c != "-1" && c != "18446744073709551615" {
			return c, true
		}
	}
	if cg, ok := fields["cgroup"]; ok {
		return ContainerIDFromCgroup(unq(cg)), false
	}
	return "", false
}

// isWriteSyscall: open/openat with write flags (a1/a2 contain O_WRONLY|O_RDWR|O_CREAT|O_TRUNC).
func isWriteSyscall(sc map[string]string) bool {
	v, ok := openFlags(sc)
	return ok && (v&0x3 != 0 || v&0x40 != 0 || v&0x200 != 0) // O_WRONLY/O_RDWR, O_CREAT, O_TRUNC
}

// openFlags reads the flags argument of an open/openat/openat2 SYSCALL
// (x86_64 numbers or names); ok is false for any other syscall.
func openFlags(sc map[string]string) (uint64, bool) {
	flagsHex := ""
	switch sc["syscall"] {
	case "2", "open":
		flagsHex = sc["a1"]
	case "257", "openat", "437", "openat2":
		flagsHex = sc["a2"]
	default:
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(flagsHex, "0x"), 16, 64)
	return v, err == nil
}

// auditReadKey is the watch key of a granted open that is not a write, or
// "". A denied open (success=no) read nothing; Windows logs 4663 only for
// granted access too.
func auditReadKey(sc map[string]string) string {
	if _, ok := openFlags(sc); !ok || isWriteSyscall(sc) || sc["success"] == "no" {
		return ""
	}
	if k := decodeAuditArg(sc["key"]); k != "(null)" {
		return k
	}
	return ""
}

func parseKV(body string) map[string]string {
	out := map[string]string{}
	for _, m := range kvRe.FindAllStringSubmatch(body, -1) {
		out[m[1]] = m[2]
	}
	return out
}

func unq(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(s[1:len(s)-1], `\"`, `"`)
	}
	return s
}

// decodeAuditArg: quoted args are literal; unquoted args are hex-encoded
// (auditd does this when the value contains spaces or control characters).
func decodeAuditArg(v string) string {
	if strings.HasPrefix(v, `"`) {
		return unq(v)
	}
	if b, err := hex.DecodeString(v); err == nil && len(v)%2 == 0 && len(v) > 0 {
		return string(b)
	}
	return v
}

// decodeSaddr parses the SOCKADDR hex blob: family (LE uint16), then for
// AF_INET port (BE) + 4-byte address; AF_INET6 port (BE), flowinfo, 16-byte
// address.
func decodeSaddr(h string) (string, int) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) < 2 {
		return "", 0
	}
	fam := int(b[0]) | int(b[1])<<8
	switch fam {
	case 2: // AF_INET
		if len(b) < 8 {
			return "", 0
		}
		port := int(b[2])<<8 | int(b[3])
		return fmt.Sprintf("%d.%d.%d.%d", b[4], b[5], b[6], b[7]), port
	case 10: // AF_INET6
		if len(b) < 24 {
			return "", 0
		}
		port := int(b[2])<<8 | int(b[3])
		var parts []string
		for i := 8; i < 24; i += 2 {
			parts = append(parts, fmt.Sprintf("%x", int(b[i])<<8|int(b[i+1])))
		}
		return strings.Join(parts, ":"), port
	}
	return "", 0
}
