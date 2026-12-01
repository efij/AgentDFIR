//go:build perf

// Command perfstream measures live field-rule detection on a tailed log
// (gate V3-stream-latency). It is not part of the normal build or test
// run:
//
//	go build -o /tmp/agentdfir ./cmd/agentdfir
//	go run -tags perf ./scripts/perfstream -bin /tmp/agentdfir -rate 100 -dur 15m -out perf.json
//
// It starts `agentdfir monitor --record --tail <file> --detect --alert
// <file>` in a scratch HOME, appends JSONL process and network records at
// a fixed rate, and records alert latency (alert time minus the event
// time written into the record), the monitor's CPU and RSS, and loss
// (marker events written versus alerts received, plus the monitor's own
// counters). Event mix per 100 events: 1 marker that a shipped rule
// matches, 19 network records, 80 benign process records.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const markerRule = "TD_PROC_CREATION_HACKINGBUDDYGPT_TMUX_SHELL_MARKERS"

type sample struct {
	At     string  `json:"at"`
	RSSKiB int64   `json:"rss_kib"`
	CPUPct float64 `json:"cpu_pct"`
	CPUSec float64 `json:"cpu_seconds_total"`
}

type result struct {
	Rate          int                `json:"rate_per_sec"`
	Duration      string             `json:"duration"`
	Interval      string             `json:"poll_interval"`
	EventsWritten int                `json:"events_written"`
	Markers       int                `json:"markers_written"`
	Alerts        int                `json:"marker_alerts_received"`
	Missing       int                `json:"markers_without_alert"`
	Duplicates    int                `json:"duplicate_alerts"`
	LatencyMS     map[string]float64 `json:"latency_ms"`
	CPUSeconds    float64            `json:"monitor_cpu_seconds"`
	CPUPctAvg     float64            `json:"monitor_cpu_pct_of_one_core_avg"`
	RSSKiBMax     int64              `json:"monitor_rss_kib_max"`
	RSSKiBLast    int64              `json:"monitor_rss_kib_last"`
	WriterLagMax  string             `json:"writer_lag_max"`
	Status        json.RawMessage    `json:"monitor_status_source"`
	Hardware      map[string]string  `json:"hardware"`
	Samples       []sample           `json:"samples"`
}

func main() {
	bin := flag.String("bin", "", "agentdfir binary")
	rate := flag.Int("rate", 100, "events per second")
	dur := flag.Duration("dur", 15*time.Minute, "how long to write")
	interval := flag.Duration("interval", 2*time.Second, "monitor poll interval (its default is 2s)")
	out := flag.String("out", "perfstream.json", "result file")
	flag.Parse()
	if *bin == "" || *rate < 1 {
		fmt.Fprintln(os.Stderr, "usage: perfstream -bin <agentdfir> [-rate 100] [-dur 15m] [-out f]")
		os.Exit(2)
	}
	home, err := os.MkdirTemp("", "perfstream-")
	must(err)
	defer os.RemoveAll(home)
	empty := filepath.Join(home, "no-transcripts")
	must(os.MkdirAll(empty, 0o700))
	in := filepath.Join(home, "events.jsonl")
	alerts := filepath.Join(home, "alerts.jsonl")
	must(os.WriteFile(in, nil, 0o600))

	logf, err := os.Create(filepath.Join(home, "monitor.out"))
	must(err)
	cmd := exec.Command(*bin, "monitor", empty, "--record", "--no-mcp-config", "--tail", in, "--detect", "--alert", alerts,
		"--quiet", "--interval", interval.String())
	cmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home)
	cmd.Stdout, cmd.Stderr = logf, logf
	must(cmd.Start())
	// Existing content is history to the monitor: write nothing until its
	// tail has opened the (empty) input.
	for t0 := time.Now(); ; time.Sleep(200 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(home, "monitor.out"))
		if strings.Contains(string(b), "monitoring ") {
			break
		}
		if time.Since(t0) > time.Minute {
			must(fmt.Errorf("monitor did not start:\n%s", b))
		}
	}
	time.Sleep(2 * *interval)

	res := result{Rate: *rate, Duration: dur.String(), Interval: interval.String(), Hardware: hardware()}
	done := make(chan struct{})
	samples := make(chan []sample, 1)
	go func() { samples <- sampleLoop(cmd.Process.Pid, done) }()

	f, err := os.OpenFile(in, os.O_APPEND|os.O_WRONLY, 0o600)
	must(err)
	step := time.Second / time.Duration(*rate)
	start := time.Now()
	n := int(dur.Seconds()) * *rate
	var lagMax time.Duration
	for i := 0; i < n; i++ {
		due := start.Add(time.Duration(i) * step)
		if d := time.Until(due); d > 0 {
			time.Sleep(d)
		} else if -d > lagMax {
			lagMax = -d
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		var line string
		switch {
		case i%100 == 0:
			res.Markers++
			line = fmt.Sprintf(`{"time":%q,"kind":"process","host":"perf","pid":%d,"Image":"/usr/bin/tmux","CommandLine":"tmux send-keys -t hacking_session echo 'CMDSTART1a2b3c4d' Enter"}`, now, 100000+i)
		case i%100 < 20:
			line = fmt.Sprintf(`{"time":%q,"kind":"network","host":"perf","pid":%d,"Image":"/usr/bin/curl","dest_ip":"198.51.100.%d","dest_port":443}`, now, 100000+i, i%250)
		default:
			line = fmt.Sprintf(`{"time":%q,"kind":"process","host":"perf","pid":%d,"Image":"/usr/bin/ls","CommandLine":"ls -la /tmp/build-%d"}`, now, 100000+i, i)
		}
		_, err := f.WriteString(line + "\n")
		must(err)
		res.EventsWritten++
	}
	f.Close()
	res.WriterLagMax = lagMax.String()
	time.Sleep(3**interval + 2*time.Second) // let the last polls land
	must(cmd.Process.Signal(syscall.SIGINT))
	_ = cmd.Wait()
	close(done)
	res.Samples = <-samples
	for _, s := range res.Samples {
		res.CPUPctAvg += s.CPUPct
		if s.RSSKiB > res.RSSKiBMax {
			res.RSSKiBMax = s.RSSKiB
		}
		res.RSSKiBLast = s.RSSKiB
		res.CPUSeconds = s.CPUSec // cumulative: the last sample before the stop
	}
	if len(res.Samples) > 0 {
		res.CPUPctAvg /= float64(len(res.Samples))
	}

	seen := map[string]bool{}
	var lat []float64
	af, err := os.Open(alerts)
	must(err)
	sc := bufio.NewScanner(af)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var a struct {
			Time    string `json:"time"`
			Finding struct {
				RuleID    string `json:"rule_id"`
				Timestamp string `json:"timestamp"`
			} `json:"finding"`
		}
		if json.Unmarshal(sc.Bytes(), &a) != nil || a.Finding.RuleID != markerRule {
			continue
		}
		if seen[a.Finding.Timestamp] {
			res.Duplicates++
			continue
		}
		seen[a.Finding.Timestamp] = true
		at, err1 := time.Parse(time.RFC3339Nano, a.Time)
		ev, err2 := time.Parse(time.RFC3339Nano, a.Finding.Timestamp)
		if err1 == nil && err2 == nil {
			lat = append(lat, float64(at.Sub(ev).Microseconds())/1000)
		}
	}
	af.Close()
	res.Alerts = len(seen)
	res.Missing = res.Markers - res.Alerts
	sort.Float64s(lat)
	res.LatencyMS = map[string]float64{"p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99), "max": pct(lat, 100)}
	res.Status = tailStatus(home)
	b, _ := json.MarshalIndent(res, "", "  ")
	must(os.WriteFile(*out, append(b, '\n'), 0o644))
	logb, _ := os.ReadFile(filepath.Join(home, "monitor.out"))
	fmt.Printf("%s\n--- monitor output (tail) ---\n%s\n", b, tailLines(string(logb), 8))
}

func pct(s []float64, p int) float64 {
	if len(s) == 0 {
		return -1
	}
	i := (len(s)*p + 99) / 100
	if i < 1 {
		i = 1
	}
	if i > len(s) {
		i = len(s)
	}
	return s[i-1]
}

func sampleLoop(pid int, done chan struct{}) []sample {
	var out []sample
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return out
		case <-t.C:
			b, err := exec.Command("ps", "-o", "rss=,%cpu=,time=", "-p", strconv.Itoa(pid)).Output()
			if err != nil {
				continue
			}
			f := strings.Fields(string(b))
			if len(f) != 3 {
				continue
			}
			rss, _ := strconv.ParseInt(f[0], 10, 64)
			cpu, _ := strconv.ParseFloat(f[1], 64)
			out = append(out, sample{At: time.Now().UTC().Format(time.RFC3339), RSSKiB: rss, CPUPct: cpu, CPUSec: psTime(f[2])})
		}
	}
}

// psTime parses ps's cumulative CPU time: [[dd-]hh:]mm:ss.ss.
func psTime(v string) float64 {
	if d, rest, ok := strings.Cut(v, "-"); ok {
		days, _ := strconv.ParseFloat(d, 64)
		return days*86400 + psTime(rest)
	}
	total := 0.0
	for _, p := range strings.Split(v, ":") {
		x, _ := strconv.ParseFloat(p, 64)
		total = total*60 + x
	}
	return total
}

func tailStatus(home string) json.RawMessage {
	b, err := os.ReadFile(filepath.Join(home, ".agentdfir", "monitor", "status.json"))
	if err != nil {
		return json.RawMessage(`null`)
	}
	var st struct {
		Sources []json.RawMessage `json:"sources"`
	}
	if json.Unmarshal(b, &st) != nil {
		return json.RawMessage(`null`)
	}
	for _, s := range st.Sources {
		var k struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(s, &k) == nil && k.Kind == "tail" {
			return s
		}
	}
	return json.RawMessage(`null`)
}

func hardware() map[string]string {
	h := map[string]string{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "ncpu": strconv.Itoa(runtime.NumCPU())}
	for k, name := range map[string]string{"model": "hw.model", "cpu": "machdep.cpu.brand_string", "mem_bytes": "hw.memsize"} {
		if b, err := exec.Command("sysctl", "-n", name).Output(); err == nil {
			h[k] = strings.TrimSpace(string(b))
		}
	}
	if b, err := exec.Command("uname", "-sr").Output(); err == nil {
		h["os"] = strings.TrimSpace(string(b))
	}
	return h
}

func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "perfstream:", err)
		os.Exit(1)
	}
}
