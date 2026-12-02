package recorder

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/journal"
)

// Live detection on tailed sources (monitor --record --tail f --detect).
// A RecordTap sees the bytes a Tailer copies, cuts them into complete
// lines, and at the end of every poll parses the new lines with the
// endpoint importer (the same adapters --endpoint uses) and hands the
// records on. A checkpoint after every poll lets a restarted monitor
// resume at the line where it stopped instead of skipping or re-reading.

// maxLiveLine bounds one tailed line, as the importer does.
const maxLiveLine = 4 << 20

// DetectStatus is the live-detection accounting of one tailed source.
type DetectStatus struct {
	Records      int64  `json:"records"`       // parsed and evaluated
	Findings     int64  `json:"findings"`      // findings raised from them
	ParseSkipped int64  `json:"parse_skipped"` // lines the importer could not read
	Overlong     int64  `json:"overlong"`      // lines over the 4 MiB bound, not evaluated
	NotEvaluated int64  `json:"not_evaluated"` // lines of a format live detection cannot read
	Loss         string `json:"loss"`          // "none known", or UNKNOWN with the reason
	Resume       string `json:"resume,omitempty"`
}

// SetDetect replaces the source's live-detection accounting.
func (s *Source) SetDetect(d DetectStatus) { s.mu.Lock(); s.detect = &d; s.mu.Unlock() }

// Checkpoint is where live detection stopped reading one input.
type Checkpoint struct {
	Input          string `json:"input"`
	FileID         string `json:"file_id,omitempty"` // device:inode; empty where the platform gives none
	Size           int64  `json:"size"`
	Offset         int64  `json:"offset"` // start of the first line not yet evaluated
	LastLineSHA256 string `json:"last_line_sha256,omitempty"`
	LastLineLen    int    `json:"last_line_len,omitempty"`
	UpdatedUTC     string `json:"updated_utc"`
}

// CheckpointPath is the checkpoint file of a source in a state directory.
func CheckpointPath(dir, source string) string {
	return filepath.Join(dir, "checkpoint-"+source+".json")
}

// LoadCheckpoint reads a checkpoint; a missing, oversized or malformed
// file is an error and the caller starts as if there were none.
func LoadCheckpoint(p string) (*Checkpoint, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 64<<10 {
		return nil, os.ErrInvalid
	}
	var c Checkpoint
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.Offset < 0 || c.LastLineLen < 0 || int64(c.LastLineLen) > c.Offset || c.LastLineLen > maxLiveLine {
		return nil, os.ErrInvalid
	}
	return &c, nil
}

// save writes the checkpoint atomically (fresh temp file + rename).
func (c Checkpoint) save(p string) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), "checkpoint-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(append(b, '\n'))
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// RecordTap turns tailed bytes into endpoint records.
type RecordTap struct {
	Input      string
	Src        *Source
	Checkpoint string // checkpoint file; "" = none
	BatchFile  string // scratch file the importer parses each poll's lines from
	// OnRecords gets each poll's records and their receive time, and
	// returns how many findings they raised.
	OnRecords func(recs []endpoint.Record, recv time.Time) int
	now       func() time.Time

	carry    []byte
	carryOff int64
	over     bool
	lines    [][]byte // complete lines not yet evaluated
	offs     []int64  // input offset of each of them
	heldAt   int64    // offset of the auditd lines held back once (-1: none)
	noHold   bool
	lastFI   os.FileInfo
	lastOff  int64
	lastSum  string
	lastLen  int
	saved    Checkpoint
	st       DetectStatus
	noted    bool
}

// NewRecordTap makes a tap whose checkpoint and scratch file live in dir.
func NewRecordTap(dir string, src *Source, input string, on func([]endpoint.Record, time.Time) int) *RecordTap {
	t := &RecordTap{Input: input, Src: src, Checkpoint: CheckpointPath(dir, src.Name()),
		BatchFile: filepath.Join(dir, ".detect-"+src.Name()+".tmp"), OnRecords: on, now: time.Now, heldAt: -1}
	t.st.Loss = "none known"
	src.SetDetect(t.st)
	return t
}

// Data implements Tap.
func (t *RecordTap) Data(p []byte, off int64) {
	for len(p) > 0 {
		if len(t.carry) == 0 && !t.over {
			t.carryOff = off
		}
		i := bytes.IndexByte(p, '\n')
		seg := p
		if i >= 0 {
			seg = p[:i]
		}
		if !t.over && len(t.carry)+len(seg) > maxLiveLine {
			t.over, t.carry = true, t.carry[:0]
		}
		if !t.over {
			t.carry = append(t.carry, seg...)
		}
		if i < 0 {
			return
		}
		t.endLine()
		off += int64(i + 1)
		p = p[i+1:]
	}
}

// endLine finishes the line in carry.
func (t *RecordTap) endLine() {
	if t.over {
		t.st.Overlong++
		t.over = false
		t.carry = t.carry[:0]
		return
	}
	line := bytes.TrimSuffix(t.carry, []byte("\r"))
	sum := sha256.Sum256(t.carry)
	t.lastSum, t.lastLen = hex.EncodeToString(sum[:]), len(t.carry)+1
	if len(bytes.TrimSpace(line)) > 0 {
		t.lines = append(t.lines, append([]byte(nil), line...))
		t.offs = append(t.offs, t.carryOff)
	}
	t.carry = t.carry[:0]
}

// Restart implements Tap: the partial last line of the old input is
// evaluated as a line (the capture ends it the same way).
func (t *RecordTap) Restart(why string, lost bool) {
	if len(t.carry) > 0 || t.over {
		t.endLine()
	}
	t.lastSum, t.lastLen, t.noHold = "", 0, true
	if lost {
		t.st.Loss = "UNKNOWN: " + why + "; lines written between the last poll and the truncation were not read"
	}
}

// Polled implements Tap: parse and hand on this poll's lines, then move
// the checkpoint to the start of the first line not yet evaluated.
func (t *RecordTap) Polled(fi os.FileInfo, off int64) {
	t.lastFI, t.lastOff = fi, off
	if n := len(t.lines) - t.holdAudit(); n > 0 {
		t.flushBatch(n)
	}
	t.noHold = false
	t.Src.SetDetect(t.st)
	if t.Checkpoint == "" || fi == nil {
		return
	}
	at := off - int64(len(t.carry))
	if t.over || len(t.carry) > 0 {
		at = t.carryOff
	}
	c := Checkpoint{Input: t.Input, FileID: journal.FileID(fi), Size: fi.Size(), Offset: at, LastLineSHA256: t.lastSum, LastLineLen: t.lastLen}
	if len(t.offs) > 0 {
		// held auditd lines are read again after a restart: the checkpoint
		// sits before them, so it hashes the line before that offset, not
		// the last line read
		c.Offset, c.LastLineSHA256, c.LastLineLen = t.offs[0], "", 0
		if line, ok := lineBefore(t.Input, c.Offset); ok {
			sum := sha256.Sum256(line)
			c.LastLineSHA256, c.LastLineLen = hex.EncodeToString(sum[:]), len(line)+1
		}
		at = c.Offset
	}
	if c.LastLineLen > int(at) { // the hashed line belongs to a previous file
		c.LastLineSHA256, c.LastLineLen = "", 0
	}
	if c.LastLineLen == 0 && at > 0 { // started mid-file: hash the line before the offset once
		if line, ok := lineBefore(t.Input, at); ok {
			sum := sha256.Sum256(line)
			t.lastSum, t.lastLen = hex.EncodeToString(sum[:]), len(line)+1
			c.LastLineSHA256, c.LastLineLen = t.lastSum, t.lastLen
		}
	}
	if c.Offset == t.saved.Offset && c.FileID == t.saved.FileID && c.Size == t.saved.Size {
		return
	}
	c.UpdatedUTC = t.now().UTC().Format(time.RFC3339)
	if err := c.save(t.Checkpoint); err != nil {
		t.Src.Problem("checkpoint: " + err.Error())
		return
	}
	t.saved = c
}

// holdAudit keeps the trailing lines of one auditd event (same serial)
// for the next poll, once: auditd writes an event's records one by one,
// and a poll between them would evaluate the event in parts.
func (t *RecordTap) holdAudit() int {
	if t.noHold || len(t.lines) == 0 || endpoint.Format(t.Src.Format()) != endpoint.FormatAuditd {
		return 0
	}
	last, ok := parseSeq(SeqAuditSerial, t.lines[len(t.lines)-1])
	if !ok {
		return 0
	}
	k := 0
	for k < len(t.lines) {
		v, ok := parseSeq(SeqAuditSerial, t.lines[len(t.lines)-1-k])
		if !ok || v != last {
			break
		}
		k++
	}
	if t.offs[len(t.offs)-k] == t.heldAt {
		return 0 // held for a poll already: the event is as complete as it gets
	}
	t.heldAt = t.offs[len(t.offs)-k]
	return k
}

// flushBatch evaluates the first n pending lines.
func (t *RecordTap) flushBatch(n int) {
	var batch bytes.Buffer
	for _, l := range t.lines[:n] {
		batch.Write(l)
		batch.WriteByte('\n')
	}
	offs := t.offs[:n]
	defer func() { t.lines = append(t.lines[:0], t.lines[n:]...); t.offs = append(t.offs[:0], t.offs[n:]...) }()
	format := endpoint.Format(t.Src.Format())
	switch format {
	case "", endpoint.FormatEVTX, "UNSUPPORTED", "unknown (empty so far)":
		t.st.NotEvaluated += int64(n)
		if !t.noted {
			t.noted = true
			t.Src.Problem("live detection cannot read format " + strconv.Quote(string(format)) + "; lines are recorded, not evaluated")
		}
		return
	}
	if err := os.WriteFile(t.BatchFile, batch.Bytes(), 0o600); err != nil {
		t.st.NotEvaluated += int64(n)
		t.Src.Problem("live detection scratch file: " + err.Error())
		return
	}
	lr, err := endpoint.Load(t.BatchFile, format)
	_ = os.Remove(t.BatchFile)
	if err != nil {
		t.st.ParseSkipped += int64(n)
		t.Src.Problem("live detection: " + err.Error())
		return
	}
	t.st.ParseSkipped += int64(lr.Skipped)
	base := filepath.Base(t.BatchFile)
	in := filepath.Base(t.Input)
	for i := range lr.Records {
		r := &lr.Records[i]
		r.Origin = t.Input
		r.Ref = mapRef(r.Ref, base, in, offs)
		r.SeqDomain = strings.ReplaceAll(r.SeqDomain, base, in)
	}
	t.st.Records += int64(len(lr.Records))
	if t.OnRecords != nil && len(lr.Records) > 0 {
		t.st.Findings += int64(t.OnRecords(lr.Records, t.now()))
	}
}

// mapRef turns "<batch>:<n>…" into "<input>@<byte offset of line n>…".
func mapRef(ref, base, in string, offs []int64) string {
	if rest, ok := strings.CutPrefix(ref, base+":"); ok {
		d := 0
		for d < len(rest) && rest[d] >= '0' && rest[d] <= '9' {
			d++
		}
		if n, err := strconv.Atoi(rest[:d]); err == nil && n >= 1 && n <= len(offs) {
			return in + "@" + strconv.FormatInt(offs[n-1], 10) + rest[d:]
		}
	}
	return strings.ReplaceAll(ref, base, in+" (live batch)")
}

// lineBefore reads the line that ends (with its newline) at off, when it
// is at most 64 KiB long.
func lineBefore(path string, off int64) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	n := min(off, 64<<10)
	b := make([]byte, n)
	if _, err := f.ReadAt(b, off-n); err != nil || len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, false
	}
	b = b[:len(b)-1]
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 && n < off {
		return nil, false // longer than the window
	}
	return b[i+1:], true
}

// Close evaluates the lines still held back, moves the checkpoint past
// them, and removes the scratch file.
func (t *RecordTap) Close() {
	if len(t.lines) > 0 {
		t.noHold = true
		t.Polled(t.lastFI, t.lastOff)
	}
	_ = os.Remove(t.BatchFile)
}

// ResumeFunc returns the Tailer.Resume that continues from the tap's
// checkpoint: the same file (device:inode), not shorter than the offset,
// and the line before the offset unchanged. Anything else reads the
// input from its start and says why; a checkpoint that cannot be read is
// ignored.
func (t *RecordTap) ResumeFunc() func(f *os.File, fi os.FileInfo) (int64, bool) {
	return func(f *os.File, fi os.FileInfo) (int64, bool) {
		c, err := LoadCheckpoint(t.Checkpoint)
		if err != nil {
			if !os.IsNotExist(err) {
				t.st.Resume = "checkpoint unreadable (" + err.Error() + "); started as without one"
			}
			return 0, false
		}
		if c.Input != t.Input {
			t.st.Resume = "checkpoint names another input; started as without one"
			return 0, false
		}
		fromStart := func(why string) (int64, bool) {
			t.st.Resume = why + "; read from the start"
			t.st.Loss = "UNKNOWN: " + why + " while the monitor was stopped; the old file's unread lines are not accounted"
			return 0, true
		}
		if id := journal.FileID(fi); c.FileID != "" && id != "" && id != c.FileID {
			return fromStart("input replaced (device:inode changed)")
		}
		if fi.Size() < c.Offset {
			return fromStart("input shorter than the checkpoint (truncated)")
		}
		if c.LastLineLen > 0 {
			b := make([]byte, c.LastLineLen)
			if _, err := f.ReadAt(b, c.Offset-int64(c.LastLineLen)); err != nil {
				return fromStart("line before the checkpoint unreadable")
			}
			sum := sha256.Sum256(bytes.TrimSuffix(b, []byte("\n")))
			if hex.EncodeToString(sum[:]) != c.LastLineSHA256 {
				return fromStart("line before the checkpoint changed")
			}
		}
		t.lastSum, t.lastLen, t.saved = c.LastLineSHA256, c.LastLineLen, *c
		t.st.Resume = "resumed at byte " + strconv.FormatInt(c.Offset, 10) + " from checkpoint " + c.UpdatedUTC
		return c.Offset, true
	}
}
