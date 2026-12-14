// Package endpoint loads independent operating-system telemetry — the
// second witness for what an agent did on a machine. Adapters turn
// auditd logs, Sysmon XML exports and generic process/network/file event
// exports (Velociraptor, osquery, evtx_dump JSON, macOS eslogger) and
// native Windows .evtx files into one Record model that the correlation
// engine consumes.
//
// Inputs are hostile evidence: bounded reads, no execution, tolerant
// parsing that records problems instead of aborting.
package endpoint

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint/evtx"
)

// Record is one endpoint observation.
type Record struct {
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"` // process | network | file | cloud | dns | auth | process-image | script | service | log-clear | process-exit | registry | scheduled-task | wmi (evtx) | syscall | container | tty (linux) | osquery | process-fork | persistence | tcc | av | ipc | signal | log (macOS)
	PID       int       `json:"pid,omitempty"`
	PPID      int       `json:"ppid,omitempty"`
	Exe       string    `json:"exe,omitempty"`
	Cmdline   string    `json:"cmdline,omitempty"`
	ParentExe string    `json:"parent_exe,omitempty"`
	User      string    `json:"user,omitempty"`
	DestIP    string    `json:"dest_ip,omitempty"`
	DestPort  int       `json:"dest_port,omitempty"`
	DestHost  string    `json:"dest_host,omitempty"`
	FilePath  string    `json:"file_path,omitempty"`
	FileOp    string    `json:"file_op,omitempty"` // create | delete | modify | open | read (an audited read: Security 4663, auditd with a watch key)
	URL       string    `json:"url,omitempty"`     // proxy/HTTP records: the requested URL (kind network)
	Answers   string    `json:"answers,omitempty"` // DNS records: space-separated answers, when the log has them
	// Cloud control-plane records (kind cloud): who did what to which
	// resource, from where, and whether the cloud allowed it.
	Provider  string `json:"provider,omitempty"`  // aws | azure | gcp
	Operation string `json:"operation,omitempty"` // s3:DeleteBucket, microsoft.storage/storageaccounts/delete, storage.buckets.delete
	Resource  string `json:"resource,omitempty"`  // resource ids and names the record names
	SourceIP  string `json:"source_ip,omitempty"`
	Failed    string `json:"failed,omitempty"` // error code when the cloud refused the call
	// Windows event log context records (kinds registry, scheduled-task,
	// wmi, auth from the Security log); see evtxkinds.go.
	ValueName   string `json:"value_name,omitempty"`   // registry value name
	Details     string `json:"details,omitempty"`      // registry data, task action, WMI query or consumer text (bounded)
	SubjectUser string `json:"subject_user,omitempty"` // account that acted (User is the target account)
	LogonType   string `json:"logon_type,omitempty"`
	// Container and namespace attribution (Linux), when the source
	// records it: Tetragon, Falco, container-runtime events, and auditd
	// where the kernel emitted a container id or a cgroup path. Namespace
	// values are the namespace inode numbers (/proc/<pid>/ns/* targets).
	ContainerID    string `json:"container_id,omitempty"`
	ContainerName  string `json:"container_name,omitempty"`
	ContainerImage string `json:"container_image,omitempty"`
	Pod            string `json:"pod,omitempty"`
	K8sNamespace   string `json:"k8s_namespace,omitempty"`
	PIDNS          uint64 `json:"pid_ns,omitempty"`
	MntNS          uint64 `json:"mnt_ns,omitempty"`
	NetNS          uint64 `json:"net_ns,omitempty"`
	// Process identity that survives pid reuse (Tetragon exec_id /
	// parent_exec_id), the working directory and effective capabilities.
	ExecID       string `json:"exec_id,omitempty"`
	ParentExecID string `json:"parent_exec_id,omitempty"`
	Cwd          string `json:"cwd,omitempty"`
	Caps         string `json:"caps,omitempty"` // space-separated CAP_* names
	TTY          string `json:"tty,omitempty"`
	// Privilege change (kind auth: sudo, su, pkexec, PAM): the identity
	// before and after. User stays the acting user.
	PrivFrom string `json:"priv_from,omitempty"`
	PrivTo   string `json:"priv_to,omitempty"`
	// Detection carries a third-party detector's verdict attached to the
	// record (a Falco rule name and priority), labelled with its origin.
	// It is context from another tool, never an AgentDFIR finding.
	Detection string `json:"detection,omitempty"`
	Source    string `json:"source"` // adapter name
	Ref       string `json:"ref"`    // file:line or event id

	// Process identity beyond pid/ppid, for sources that record it (macOS
	// Endpoint Security via eslogger fills all of them; other adapters may
	// fill some). UID/EUID are strings so that root (0) is not dropped.
	OrigPPID       int    `json:"orig_ppid,omitempty"` // parent at process start, before any reparenting
	RespPID        int    `json:"resp_pid,omitempty"`  // macOS responsible process
	AuditToken     string `json:"audit_token,omitempty"`
	SigningID      string `json:"signing_id,omitempty"`
	TeamID         string `json:"team_id,omitempty"`
	CDHash         string `json:"cdhash,omitempty"`
	PlatformBinary bool   `json:"platform_binary,omitempty"`
	UID            string `json:"uid,omitempty"`
	EUID           string `json:"euid,omitempty"`
	ProcSession    int    `json:"proc_session,omitempty"` // POSIX session id of the process
	// Collection health: a source-assigned sequence number. Seq is
	// contiguous within SeqDomain (eslogger seq_num per event type, an EVTX
	// channel's EventRecordID, an audit serial); GlobalSeq is a stream-wide
	// counter (eslogger global_seq_num). A jump means the source dropped
	// events. Zero means the source has no sequence numbers.
	Seq       uint64 `json:"seq,omitempty"`
	SeqDomain string `json:"seq_domain,omitempty"`
	GlobalSeq uint64 `json:"global_seq,omitempty"`
	// Message is the raw text of a log record kept for the timeline
	// (kind log, macOS unified log), bounded.
	Message string `json:"message,omitempty"`
	// Host is the machine the source says recorded the event (EVTX
	// Computer, Tetragon node_name, Falco hostname, journald _HOSTNAME).
	// Empty when the source does not name it.
	Host string `json:"host,omitempty"`
	// Origin is the file the record was loaded from. In memory only:
	// coverage and collection health are computed per source file.
	Origin string `json:"-"`
	// Raw holds the original source field names and their values, nested
	// names joined with "." and arrays as multiple values. In memory only:
	// it can carry raw arguments that must stay in the sealed zone, so it
	// is never serialized. Fill it through SetRaw, which enforces the caps.
	Raw map[string][]string `json:"-"`
	// RawTruncated counts values SetRaw dropped at the caps.
	RawTruncated int `json:"-"`
	// Lineage identifies the underlying source line a record derives from
	// (LineageOf): an alert's full_log, the log line itself, a receipt.
	// Records with equal Lineage are one observation, never two witnesses.
	// In memory only (a hash of a short line can be guessed).
	Lineage string `json:"-"`
	// AlertSHA256 is the SHA-256 of an external alert's own JSON text (the
	// line without its terminator and surrounding whitespace, or the array
	// element), set by the alert adapters. In memory only.
	AlertSHA256 string `json:"-"`
	rawBytes    int
}

// Caps on Record.Raw per record.
const (
	MaxRawKeys  = 256
	MaxRawBytes = 64 << 10 // key plus value bytes, summed over every value
)

// SetRaw appends vals under key. A value that would pass MaxRawKeys or
// MaxRawBytes is dropped and counted in RawTruncated instead.
func (r *Record) SetRaw(key string, vals ...string) {
	for _, v := range vals {
		_, known := r.Raw[key]
		if (!known && len(r.Raw) >= MaxRawKeys) || r.rawBytes+len(key)+len(v) > MaxRawBytes {
			r.RawTruncated++
			continue
		}
		if r.Raw == nil {
			r.Raw = make(map[string][]string)
		}
		r.Raw[key] = append(r.Raw[key], v)
		r.rawBytes += len(key) + len(v)
	}
}

// Format names an adapter.
type Format string

const (
	FormatAuto   Format = "auto"
	FormatAuditd Format = "auditd"
	FormatSysmon Format = "sysmon-xml"
	FormatJSONL  Format = "jsonl"
	FormatCSV    Format = "csv"
	FormatCloud  Format = "cloud-audit" // AWS CloudTrail, Azure Activity Log, GCP Cloud Audit Logs
	FormatEVTX   Format = "evtx"        // native Windows event log files
	MaxLogBytes         = 2 << 30       // 2 GiB streaming bound
	maxLineBytes        = 4 << 20
)

// LoadResult is what one file produced.
type LoadResult struct {
	Format   Format
	Records  []Record
	Skipped  int      // lines/events that did not parse
	Problems []string // first few parse problems, for the operator
	// Notices are forensically notable events the adapter recognized
	// but that are not process/network/file telemetry (an event log
	// cleared, a service installed). Shown to the operator; no rule.
	Notices []string

	// ContextDropped counts, per cap bucket (the kind, or "auth/logon" and
	// "auth/kerberos"; evtxkinds.go), Windows context records past the
	// per-file bound: coverage of that kind is incomplete.
	ContextDropped map[string]int

	ctxKept      map[string]int // Windows context records kept per kind (evtxkinds.go)
	ctxNoted     map[string]bool
	noticeCounts map[string]int
	// Unsupported counts input records of a type the adapter recognized
	// as well-formed but does not map (an eslogger event type it has no
	// mapping for), keyed by that type. Counted and reported, never
	// silently dropped.
	Unsupported map[string]int

	// Health is the collection-health report for the file (health.go).
	Health *SourceHealth

	seqs         *seqTracker
	drops        []DropSignal
	dropsOmitted int
	// hashDocs makes forEachJSONDoc set docSHA (the alert adapters need
	// the digest of each alert's exact text).
	hashDocs bool
	docSHA   string
}

// Load reads one endpoint log with the given (or sniffed) format.
func Load(path string, f Format) (*LoadResult, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > MaxLogBytes {
		return nil, fmt.Errorf("%s exceeds %d-byte bound", path, MaxLogBytes)
	}
	if f == "" || f == FormatAuto {
		f, err = Sniff(path)
		if err != nil {
			return nil, err
		}
	}
	var res *LoadResult
	switch f {
	case FormatAuditd:
		res, err = loadAuditd(path)
	case FormatSysmon:
		res, err = loadSysmonXML(path)
	case FormatJSONL:
		res, err = loadJSONL(path)
	case FormatCSV:
		res, err = loadCSV(path)
	case FormatCloud:
		res, err = loadCloud(path)
	case FormatEVTX:
		res, err = loadEVTX(path)
	default:
		var ok bool
		if res, ok, err = loadTelemetry(path, f); !ok {
			if res, ok, err = loadMacOS(path, f); !ok {
				if res, ok, err = loadExternal(path, f); !ok {
					return nil, fmt.Errorf("unknown endpoint format %q", f)
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	res.Format = f
	sort.SliceStable(res.Records, func(i, j int) bool { return res.Records[i].Time.Before(res.Records[j].Time) })
	for i := range res.Records {
		res.Records[i].Origin = path
	}
	res.Health = res.health(path)
	if sum, err := FileSHA256(path); err == nil {
		res.Health.SHA256 = sum
	}
	return res, nil
}

// Sniff guesses the format from the first non-empty bytes.
func Sniff(path string) (Format, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 64<<10)
	n, _ := io.ReadFull(f, head)
	if sniffPcap(head[:n]) {
		return FormatPcap, nil
	}
	if bytes.HasPrefix(head[:n], []byte(evtx.FileMagic)) {
		return FormatEVTX, nil
	}
	head = bytes.TrimLeft(head[:n], "\xef\xbb\xbf \t\r\n")
	if xf := sniffExternal(head); xf != "" {
		return xf, nil
	}
	if tf := sniffTelemetry(head); tf != "" {
		return tf, nil
	}
	if mf := sniffMacOS(head); mf != "" {
		return mf, nil
	}
	switch {
	case bytes.HasPrefix(head, []byte("type=")) || bytes.Contains(head[:min(len(head), 4096)], []byte("\ntype=")):
		return FormatAuditd, nil
	case bytes.HasPrefix(head, []byte("<")) && (bytes.Contains(head, []byte("<Event")) || bytes.Contains(head, []byte("<Events"))):
		return FormatSysmon, nil
	case (bytes.HasPrefix(head, []byte("{")) || bytes.HasPrefix(head, []byte("["))) && looksLikeCloudAudit(head):
		return FormatCloud, nil
	case bytes.HasPrefix(head, []byte("{")) || bytes.HasPrefix(head, []byte("[")):
		if looksLikeProxyJSON(head) { // last, so no format claimed above changes
			return FormatProxyJSON, nil
		}
		return FormatJSONL, nil
	}
	first := head
	if i := bytes.IndexByte(head, '\n'); i >= 0 {
		first = head[:i]
	}
	if sniffYARAText(head) {
		return FormatYARA, nil
	}
	if bytes.Count(first, []byte(",")) >= 2 {
		return FormatCSV, nil
	}
	return "", errors.New("cannot determine endpoint log format; pass --format auditd|sysmon-xml|evtx|jsonl|csv|cloud-audit|" + telemetryFormatList + "|" + macOSFormatList + "|" + externalFormatList)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// scanLines is a bounded line iterator shared by the text adapters. A
// line longer than maxLineBytes is skipped and counted in res, never
// held in memory whole and never fatal to the rest of the file.
func scanLines(path string, res *LoadResult, fn func(line string, n int)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	n := 0
	for {
		line, over, err := readLine(br, maxLineBytes)
		if err != nil && len(line) == 0 && !over {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n++
		if over {
			res.problem(fmt.Sprintf("%s:%d: line exceeds %d bytes, not read", baseName(path), n, maxLineBytes))
		} else {
			fn(strings.TrimSuffix(string(line), "\r"), n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// readLine returns the next line without its newline. A line longer than
// limit is consumed and discarded: over is true and line is nil. Pieces
// are copied once and joined once, so a line costs about its own size.
func readLine(br *bufio.Reader, limit int) (line []byte, over bool, err error) {
	var parts [][]byte
	total := 0
	for {
		chunk, e := br.ReadSlice('\n')
		if !over {
			if total+len(chunk) > limit+1 {
				over, parts = true, nil
			} else {
				parts = append(parts, append([]byte(nil), chunk...))
				total += len(chunk)
			}
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		if len(parts) == 1 {
			line = parts[0]
		} else {
			line = bytes.Join(parts, nil)
		}
		if e != nil {
			return line, over, e
		}
		return bytes.TrimSuffix(line, []byte("\n")), over, nil
	}
}

func (r *LoadResult) problem(msg string) {
	r.Skipped++
	if len(r.Problems) < 5 {
		r.Problems = append(r.Problems, msg)
	}
}

// note records an operator-facing problem without counting a skipped
// event (the caller accounts for skips itself).
func (r *LoadResult) note(msg string) {
	if len(r.Problems) < 10 {
		r.Problems = append(r.Problems, msg)
	}
}

// notice records a notable recognized event; see LoadResult.Notices.
// Notice categories, each with its own bound so one flood (task or WMI
// churn) cannot crowd out another (a cleared log, a service install).
const (
	noticeLogClear = "log-clear"
	noticeService  = "service"
	noticeTask     = "scheduled-task"
	noticeWMI      = "wmi"
)

var noticeLimits = map[string]int{noticeLogClear: 1000, noticeService: 1000, noticeTask: 50, noticeWMI: 50}

// noticeOf records a notice under its category's own bound; the first
// notice past the bound says how the rest are handled.
func (r *LoadResult) noticeOf(cat, msg string) {
	if r.noticeCounts == nil {
		r.noticeCounts = map[string]int{}
	}
	r.noticeCounts[cat]++
	switch n := r.noticeCounts[cat]; {
	case n <= noticeLimits[cat]:
		r.Notices = append(r.Notices, msg)
	case n == noticeLimits[cat]+1:
		r.Notices = append(r.Notices, fmt.Sprintf("more %s notices not shown (the records are kept)", cat))
	}
}

func (r *LoadResult) notice(msg string) {
	if len(r.Notices) < 50 {
		r.Notices = append(r.Notices, msg)
	}
}

// baseName is a path-separator-agnostic basename (endpoint logs come
// from other operating systems).
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// parseTime accepts the timestamp shapes endpoint tools emit.
func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano, time.RFC3339,
		"2006-01-02 15:04:05.000", "2006-01-02 15:04:05.000000", "2006-01-02 15:04:05",
		"2006-01-02T15:04:05.000000Z07:00", "2006-01-02T15:04:05",
		"2006-01-02 15:04:05.000000-0700",    // macOS log show
		"2006-01-02T15:04:05.999999999-0700", // Wazuh alerts.json (offset without a colon)
		"01/02/2006 15:04:05", "2006/01/02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	// epoch seconds(.fraction) or milliseconds / nanoseconds
	var sec, frac float64
	if _, err := fmt.Sscanf(s, "%f", &sec); err == nil && sec > 1e9 {
		switch {
		case sec > 1e17: // ns
			return time.Unix(0, int64(sec)).UTC(), true
		case sec > 1e14: // µs
			return time.UnixMicro(int64(sec)).UTC(), true
		case sec > 1e11: // ms
			return time.UnixMilli(int64(sec)).UTC(), true
		}
		frac = sec - float64(int64(sec))
		return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true
	}
	return time.Time{}, false
}
