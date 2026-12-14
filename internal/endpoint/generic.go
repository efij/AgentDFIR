package endpoint

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/endpoint/evtx"
)

// Generic process/network/file event exports: JSON lines (Velociraptor,
// osquery, evtx_dump, macOS eslogger) or CSV (Velociraptor/EDR exports).
// osquery result logs keep their own shape (addOsquery).
// Nested JSON is flattened to dot paths and matched against field aliases,
// so a vendor's naming rarely needs a hand-written adapter.

var aliases = map[string][]string{
	"time":       {"time", "ts", "timestamp", "Timestamp", "UtcTime", "EventTime", "event_time", "unixTime", "@timestamp", "System.TimeCreated.SystemTime", "Event.System.TimeCreated.#attributes.SystemTime", "datetime", "created_utc", "StartTime", "start_time"},
	"pid":        {"event.exec.target.audit_token.pid", "pid", "Pid", "ProcessId", "ProcessID", "process_id", "process.pid", "process.audit_token.pid", "Event.EventData.ProcessId"},
	"ppid":       {"event.exec.target.ppid", "ppid", "Ppid", "ParentProcessId", "parent_pid", "parent", "process.ppid", "process.parent_audit_token.pid", "Event.EventData.ParentProcessId"},
	"exe":        {"event.exec.target.executable.path", "exe", "Exe", "Image", "path", "Path", "executable", "process.executable.path", "Event.EventData.Image", "ImagePath", "image"},
	"cmdline":    {"cmdline", "Cmdline", "CommandLine", "command_line", "commandline", "argv", "args", "event.exec.args", "Event.EventData.CommandLine", "Command", "cmd"},
	"parent_exe": {"ParentImage", "parent_path", "parent_exe", "ParentPath", "process.parent.executable.path", "Event.EventData.ParentImage", "parent_image"},
	"user":       {"user", "User", "Username", "username", "uid", "process.audit_token.euid", "Event.EventData.User"},
	"dest_ip":    {"DestinationIp", "dest_ip", "remote_address", "daddr", "dst_ip", "destination.ip", "Event.EventData.DestinationIp", "raddr"},
	"dest_port":  {"DestinationPort", "dest_port", "remote_port", "dport", "dst_port", "destination.port", "Event.EventData.DestinationPort", "rport"},
	"dest_host":  {"DestinationHostname", "dest_host", "hostname", "destination.domain", "Event.EventData.DestinationHostname", "domain"},
	"file_path":  {"TargetFilename", "target_path", "file_path", "filename", "FileName", "file.path", "event.create.destination.existing_file.path", "event.create.destination.new_path.filename", "event.unlink.target.path", "event.open.file.path", "Event.EventData.TargetFilename"},
	"event_id":   {"EventID", "event_id", "System.EventID", "Event.System.EventID", "EventId"},
	"url":        {"url", "URL", "request_url", "requestUrl", "url.full", "url.original", "http.url", "cs-uri", "request.url", "uri"},
	"event_type": {"event_type", "type", "action", "kind", "Type", "Action", "Operation", "operation"},
}

func loadJSONL(path string) (*LoadResult, error) {
	res := &LoadResult{}
	// A JSON array export is also accepted (evtx_dump -o json, log show --style json).
	head := make([]byte, 1)
	if f, err := os.Open(path); err == nil {
		_, _ = io.ReadFull(f, head)
		f.Close()
	}
	if head[0] == '[' {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var arr []map[string]any
		if err := json.Unmarshal(data, &arr); err != nil {
			return nil, fmt.Errorf("json array: %w", err)
		}
		for i, doc := range arr {
			res.add(flatten(doc), doc, fmt.Sprintf("%s[%d]", baseName(path), i))
		}
		return res, nil
	}
	err := scanLines(path, res, func(line string, n int) {
		line = strings.TrimSpace(line)
		if line == "" {
			return
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			res.problem(fmt.Sprintf("line %d: %v", n, err))
			return
		}
		res.add(flatten(doc), doc, fmt.Sprintf("%s:%d", baseName(path), n))
	})
	return res, err
}

func loadCSV(path string) (*LoadResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	res := &LoadResult{}
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("csv header: %w", err)
	}
	for i := range header {
		header[i] = strings.TrimSpace(strings.TrimPrefix(header[i], "\xef\xbb\xbf"))
	}
	n := 1
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		n++
		if err != nil {
			res.problem(fmt.Sprintf("row %d: %v", n, err))
			continue
		}
		flat := map[string]string{}
		for i, v := range row {
			if i < len(header) {
				flat[header[i]] = v
			}
		}
		res.add(flat, nil, fmt.Sprintf("%s:%d", baseName(path), n))
	}
	return res, nil
}

// add builds a Record from a flat field map, if it has a time and a kind.
// doc is the decoded JSON document the map came from (nil for CSV); it
// fills Raw with arrays as multiple values.
func (res *LoadResult) add(flat map[string]string, doc map[string]any, ref string) {
	get := func(key string) string {
		for _, a := range aliases[key] {
			if v, ok := flat[a]; ok && v != "" {
				return v
			}
		}
		return ""
	}
	if doc != nil && res.addOsquery(doc, ref) {
		return
	}
	// evtx_dump (and Velociraptor's parsed-evtx) output of a Windows
	// context event goes through the shared event-log mapping; everything
	// else keeps the alias mapping below.
	if ev := flatWinEvent(flat); ev != nil {
		n := len(res.Records)
		if res.addWinContext(ev, ref) {
			res.winRaw(n, ev.System, ev.Data)
			return
		}
	}
	ts, ok := parseTime(get("time"))
	if !ok {
		res.problem(ref + ": no recognizable timestamp")
		return
	}
	rec := Record{Time: ts, Source: "export", Ref: ref, Exe: get("exe"), Cmdline: get("cmdline"), ParentExe: get("parent_exe"), User: get("user")}
	rec.PID, _ = strconv.Atoi(get("pid"))
	rec.PPID, _ = strconv.Atoi(get("ppid"))
	// macOS Endpoint Security exec events: `process` is the parent that
	// called exec, `event.exec.target` is the new image.
	if flat["event.exec.target.executable.path"] != "" {
		rec.ParentExe = flat["process.executable.path"]
		if rec.PPID == 0 {
			rec.PPID, _ = strconv.Atoi(flat["process.audit_token.pid"])
		}
	}
	// eslogger args arrive as a JSON array string after flattening.
	if strings.HasPrefix(rec.Cmdline, "[") {
		var parts []string
		if json.Unmarshal([]byte(rec.Cmdline), &parts) == nil {
			rec.Cmdline = strings.Join(parts, " ")
		}
	}
	evID, evType := get("event_id"), strings.ToLower(get("event_type"))
	switch {
	case get("dest_ip") != "" || get("dest_host") != "" || evID == "3" || strings.Contains(evType, "network") || strings.Contains(evType, "connect") || strings.Contains(evType, "socket"):
		rec.Kind = "network"
		rec.DestIP = get("dest_ip")
		rec.DestPort, _ = strconv.Atoi(get("dest_port"))
		rec.DestHost = get("dest_host")
		rec.URL = get("url")
		if rec.DestIP == "" && rec.DestHost == "" {
			res.problem(ref + ": network event without destination")
			return
		}
	case get("file_path") != "" || evID == "11" || evID == "23" || strings.Contains(evType, "file") || strings.Contains(evType, "unlink"):
		rec.Kind = "file"
		rec.FilePath = get("file_path")
		switch {
		case evID == "23" || strings.Contains(evType, "delete") || strings.Contains(evType, "unlink"):
			rec.FileOp = "delete"
		case evID == "11" || strings.Contains(evType, "create"):
			rec.FileOp = "create"
		default:
			rec.FileOp = "modify"
		}
		if rec.FilePath == "" {
			res.problem(ref + ": file event without path")
			return
		}
	case rec.Cmdline == "" && urlHost(get("url")) != "":
		// Web proxy / secure web gateway exports: a request with a URL and
		// no command line. A proxy sees only proxied traffic, so these records
		// corroborate but never give coverage (IsSighting).
		rec.Kind, rec.Source, rec.URL = "network", "proxy-export", get("url")
		rec.DestHost, rec.DestPort, _ = hostOfURL(rec.URL)
		if rec.User == "" {
			rec.User = flat["user_name"]
		}
	case rec.Cmdline != "" || rec.Exe != "":
		rec.Kind = "process"
		if rec.Cmdline == "" {
			rec.Cmdline = rec.Exe
		}
	default:
		res.problem(ref + ": not a process/network/file event")
		return
	}
	// evtx_dump / Velociraptor Windows events: the EventData fields under
	// their own names (Image, CommandLine …), as in the XML export.
	keys := make([]string, 0, 16)
	for k := range flat {
		if strings.HasPrefix(k, "Event.EventData.") || strings.HasPrefix(k, "EventData.") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if name := k[strings.LastIndexByte(k, '.')+1:]; !strings.HasPrefix(name, "#") {
			alias(&rec, name, flat[k])
		}
	}
	if doc != nil {
		rawJSON(&rec, "", doc)
	} else {
		rawMap(&rec, flat)
	}
	res.Records = append(res.Records, rec)
}

// addOsquery reads one osquery result log line (osqueryd.results.log): a
// differential row ("columns", action added or removed) or a snapshot
// ("snapshot", one element per row). Each row is a record whose Raw holds
// the row's columns and "osquery.query" the scheduled query's name. It
// reports false for any other document.
func (res *LoadResult) addOsquery(doc map[string]any, ref string) bool {
	name := anyStr(doc["name"])
	if name == "" || doc["hostIdentifier"] == nil {
		return false
	}
	var rows []any
	switch cols, snap := doc["columns"], doc["snapshot"]; {
	case cols != nil:
		rows = []any{cols}
	case snap != nil:
		rows, _ = snap.([]any)
	default:
		return false
	}
	t, ok := parseTime(anyStr(doc["unixTime"]))
	if !ok {
		res.problem(ref + ": no recognizable timestamp")
		return true
	}
	for i, row := range rows {
		cols, ok := row.(map[string]any)
		if !ok {
			res.problem(fmt.Sprintf("%s: osquery row %d is not an object", ref, i+1))
			continue
		}
		r := Record{Time: t, Kind: "osquery", Source: "osquery", Host: anyStr(doc["hostIdentifier"]),
			Operation: anyStr(doc["action"]), Resource: name, Ref: ref}
		if doc["snapshot"] != nil {
			r.Ref = fmt.Sprintf("%s row %d", ref, i+1)
		}
		rawJSON(&r, "", cols)
		r.SetRaw("osquery.query", name)
		res.Records = append(res.Records, r)
	}
	return true
}

// flatWinEvent rebuilds a Windows event from a flattened evtx_dump
// document ({"Event":{"System":…,"EventData":…}}, or the same without
// the "Event" wrapper), or returns nil when the document is not one.
func flatWinEvent(flat map[string]string) *evtx.Event {
	for _, root := range []string{"Event.", ""} {
		prov := flat[root+"System.Provider.#attributes.Name"]
		if prov == "" {
			continue
		}
		s := evtx.System{Provider: prov,
			EventID:       firstOf(flat[root+"System.EventID"], flat[root+"System.EventID.#text"]),
			TimeCreated:   flat[root+"System.TimeCreated.#attributes.SystemTime"],
			EventRecordID: flat[root+"System.EventRecordID"],
			ProcessID:     flat[root+"System.Execution.#attributes.ProcessID"],
			Channel:       flat[root+"System.Channel"],
			Computer:      flat[root+"System.Computer"]}
		if !isContextEvent(s.Provider, s.EventID) {
			return nil
		}
		d := map[string]string{}
		for k, v := range flat {
			if name, ok := strings.CutPrefix(k, root+"EventData."); ok && !strings.HasPrefix(name, "#") {
				d[name] = v
			} else if rest, ok := strings.CutPrefix(k, root+"UserData."); ok {
				// UserData.<ProviderElement>.<Field>
				if _, field, ok := strings.Cut(rest, "."); ok && !strings.HasPrefix(field, "#") && !strings.Contains(field, ".") {
					d[field] = v
				}
			}
		}
		return &evtx.Event{System: s, Data: d}
	}
	return nil
}

// flatten turns nested JSON into dot-path keys with stringified leaves.
// Arrays of scalars are kept as JSON text (cmdline arrays are re-joined).
func flatten(doc map[string]any) map[string]string {
	out := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				key := k
				if prefix != "" {
					key = prefix + "." + k
				}
				walk(key, val)
			}
		case []any:
			b, _ := json.Marshal(t)
			out[prefix] = string(b)
		case nil:
		case float64:
			if t == float64(int64(t)) {
				out[prefix] = strconv.FormatInt(int64(t), 10)
			} else {
				out[prefix] = strconv.FormatFloat(t, 'f', -1, 64)
			}
		case bool:
			out[prefix] = strconv.FormatBool(t)
		case string:
			out[prefix] = t
		}
	}
	walk("", doc)
	return out
}

// urlHost is the host of an absolute http(s) URL, or "".
func urlHost(u string) string {
	l := strings.ToLower(u)
	if !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
		return ""
	}
	h, _, _ := hostOfURL(u)
	return h
}
