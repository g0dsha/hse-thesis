package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

var (
	tetragonAddress      = flag.String("tetragon-address", "localhost:54321", "Tetragon gRPC address")
	macroAgentURL        = flag.String("macro-agent", "http://localhost:8005/api/v1/trigger", "Macro ML server")
	localInferenceURL    = flag.String("local-inference", "http://localhost:8010/predict", "Local inference service URL")
	aggregationDelay     = flag.Duration("aggregation", 100*time.Millisecond, "Syscall batch time")
	rollingHashWindow    = flag.Int("rolling-hash-window", 5, "Rolling hash prefilter window size")
	rollingWhitelistPath = flag.String("rolling-hash-whitelist", "prototype/configs/rolling_hash_whitelist.json", "Rolling hash whitelist JSON path")
	disableRollingHash   = flag.Bool("disable-rolling-whitelist", false, "Disable rolling hash prefilter and keep raw benign corpus events")
	telemetryLogPath     = flag.String("telemetry-log", "artifacts/raw/telemetry_accounting.jsonl", "Telemetry accounting output path")
	windowLogPath        = flag.String("window-log", "artifacts/raw/local_inference_windows.jsonl", "Local inference windows output path")
	replayPath           = flag.String("replay", "", "Replay JSONL windows instead of reading live Tetragon events")
	includeNamespace     = flag.String("include-namespace", "", "Only process events from this namespace")
	includePodPrefix     = flag.String("include-pod-prefix", "", "Only process events from pods with this prefix (comma-separated supported)")
	debugFirstEvents     = flag.Int("debug-first-events", 0, "Log metadata for the first N raw events before filtering")
)

type RollingHashWhitelistStore struct {
	Version     string            `json:"version"`
	Description string            `json:"description"`
	WindowSize  int               `json:"window_size"`
	Hashes      []uint64          `json:"hashes"`
	HexHashes   []string          `json:"hex_hashes"`
	Sequences   []json.RawMessage `json:"sequences"`
}

// RollingHashFilter Drops redundant repetitive syscall loops pre-ML analysis
type RollingHashFilter struct {
	KnownHashes map[uint64]bool
	Window      []uint32
	WindowSize  int
	CurrentHash uint64
	Base        uint64
	Prime       uint64
}

func NewRollingHashFilter(size int) *RollingHashFilter {
	return &RollingHashFilter{
		KnownHashes: map[uint64]bool{0x123ABC: true},
		Window:      make([]uint32, 0, size),
		WindowSize:  size,
		Base:        256,
		Prime:       1000000007,
	}
}

func (r *RollingHashFilter) HashSequence(sequence []uint32) uint64 {
	var hash uint64
	for _, syscallID := range sequence {
		hash = (hash*r.Base + uint64(syscallID)) % r.Prime
	}
	return hash
}

func loadRollingHashWhitelist(path string, fallbackWindow int) (map[uint64]bool, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fallbackWindow, err
	}

	var store RollingHashWhitelistStore
	if err := json.Unmarshal(data, &store); err != nil {
		return nil, fallbackWindow, err
	}

	windowSize := fallbackWindow
	if store.WindowSize > 0 {
		windowSize = store.WindowSize
	}
	tempFilter := NewRollingHashFilter(windowSize)
	hashes := map[uint64]bool{}
	for _, value := range store.Hashes {
		hashes[value] = true
	}
	for _, raw := range store.HexHashes {
		value, parseErr := strconv.ParseUint(strings.TrimSpace(raw), 0, 64)
		if parseErr != nil {
			return nil, windowSize, fmt.Errorf("parse hex hash %q: %w", raw, parseErr)
		}
		hashes[value] = true
	}
	for _, rawSequence := range store.Sequences {
		if len(rawSequence) == 0 {
			continue
		}
		var numericSequence []uint32
		if err := json.Unmarshal(rawSequence, &numericSequence); err == nil {
			if len(numericSequence) != windowSize {
				continue
			}
			hashes[tempFilter.HashSequence(numericSequence)] = true
			continue
		}
	}
	return hashes, windowSize, nil
}

func podPrefixAllowed(podName string, rawPrefixes string) bool {
	if strings.TrimSpace(rawPrefixes) == "" {
		return true
	}
	for _, prefix := range strings.Split(rawPrefixes, ",") {
		candidate := strings.TrimSpace(prefix)
		if candidate != "" && strings.HasPrefix(podName, candidate) {
			return true
		}
	}
	return false
}

func (r *RollingHashFilter) AddAndCheck(syscallID uint32) bool {
	if len(r.Window) == r.WindowSize {
		out := r.Window[0]
		r.Window = r.Window[1:]
		val := (out * uint32(r.Base)) % uint32(r.Prime)
		r.CurrentHash = (r.CurrentHash - uint64(val) + r.Prime) % r.Prime
	}
	r.Window = append(r.Window, syscallID)
	r.CurrentHash = (r.CurrentHash*r.Base + uint64(syscallID)) % r.Prime

	if len(r.Window) == r.WindowSize {
		if r.KnownHashes[r.CurrentHash] {
			return true // Sequence is safe, filter it out
		}
	}
	return false
}

type LocalEvent struct {
	SyscallID              uint32
	TimestampMS            int64
	Binary                 string
	ExePath                string
	Cwd                    string
	ExeInode               string
	ParentBinary           string
	ParentExePath          string
	Command                string
	FileTargetTemplates    []string
	NetworkTargetTemplates []string
	TypedTargetObserved    bool
	Namespace              string
	ContainerID            string
}

type ReplayWindow struct {
	PodName      string   `json:"pod_name"`
	Namespace    string   `json:"namespace"`
	ContainerID  string   `json:"container_id"`
	Binary       string   `json:"binary"`
	Commands     []string `json:"commands"`
	SyscallIDs   []uint32 `json:"syscall_ids"`
	TimestampsMS []int64  `json:"timestamps_ms"`
}

type InferenceRequest struct {
	PodName                string   `json:"pod_name"`
	Namespace              string   `json:"namespace"`
	ContainerID            string   `json:"container_id,omitempty"`
	Binary                 string   `json:"binary,omitempty"`
	Binaries               []string `json:"binaries,omitempty"`
	Commands               []string `json:"commands,omitempty"`
	ExePath                string   `json:"exe_path,omitempty"`
	Cwd                    string   `json:"cwd,omitempty"`
	ExeInode               string   `json:"exe_inode,omitempty"`
	ParentExe              string   `json:"parent_exe,omitempty"`
	ParentExePath          string   `json:"parent_exe_path,omitempty"`
	FileTargetTemplates    []string `json:"file_target_templates,omitempty"`
	NetworkTargetTemplates []string `json:"network_target_templates,omitempty"`
	LocalReasonTags        []string `json:"local_reason_tags,omitempty"`
	SyscallIDs             []uint32 `json:"syscall_ids"`
	TimestampsMS           []int64  `json:"timestamps_ms"`
	TypedTargetObserved    bool     `json:"-"`
}

type InferenceResponse struct {
	Score            float32  `json:"score"`
	SVDDScore        float32  `json:"svdd_score"`
	DriftScore       float32  `json:"drift_score"`
	AnomalyScore     float32  `json:"anomaly_score"`
	Threshold        float32  `json:"threshold"`
	IsAnomaly        bool     `json:"is_anomaly"`
	RiskBand         string   `json:"risk_band"`
	IsDriftCandidate bool     `json:"is_drift_candidate"`
	DriftBandUpper   float32  `json:"drift_band_upper"`
	ModelVersion     string   `json:"model_version"`
	Mode             string   `json:"mode"`
	RuntimeMode      string   `json:"runtime_mode,omitempty"`
	ReasonTags       []string `json:"reason_tags"`
}

type MacroResponse struct {
	Action string `json:"action"`
}

type TelemetryCounters struct {
	mu                  sync.Mutex
	RawIngestEvents     int64
	PostKernelEvents    int64
	MLConsumedEvents    int64
	UserspaceFiltered   int64
	WhitelistHits       int64
	LocalInferenceCalls int64
	LocalAnomalies      int64
	MacroTriggers       int64
	WindowsFlushed      int64
}

var debugEventsRemaining int

type WindowTelemetry struct {
	Timestamp              float64  `json:"timestamp"`
	PodName                string   `json:"pod_name"`
	Namespace              string   `json:"namespace"`
	ContainerID            string   `json:"container_id,omitempty"`
	Binary                 string   `json:"binary,omitempty"`
	Binaries               []string `json:"binaries,omitempty"`
	Commands               []string `json:"commands,omitempty"`
	ExePath                string   `json:"exe_path,omitempty"`
	Cwd                    string   `json:"cwd,omitempty"`
	ExeInode               string   `json:"exe_inode,omitempty"`
	ParentExe              string   `json:"parent_exe,omitempty"`
	ParentExePath          string   `json:"parent_exe_path,omitempty"`
	FileTargetTemplates    []string `json:"file_target_templates,omitempty"`
	NetworkTargetTemplates []string `json:"network_target_templates,omitempty"`
	SyscallIDs             []uint32 `json:"syscall_ids,omitempty"`
	TimestampsMS           []int64  `json:"timestamps_ms,omitempty"`
	LocalReasonTags        []string `json:"local_reason_tags,omitempty"`
	EventCount             int      `json:"event_count"`
	MLConsumedEvents       int      `json:"ml_consumed_events"`
	UserspaceFiltered      int      `json:"userspace_filtered"`
	LocalScore             float32  `json:"local_score"`
	LocalSVDDScore         float32  `json:"local_svdd_score,omitempty"`
	LocalDriftScore        float32  `json:"local_drift_score,omitempty"`
	LocalAnomalyScore      float32  `json:"local_anomaly_score,omitempty"`
	LocalAnomaly           bool     `json:"local_anomaly"`
	LocalRiskBand          string   `json:"local_risk_band,omitempty"`
	LocalDriftCand         bool     `json:"local_drift_candidate,omitempty"`
	LocalRuntimeMode       string   `json:"local_runtime_mode,omitempty"`
	TypedTargetObserved    bool     `json:"typed_target_observed,omitempty"`
	MacroTriggered         bool     `json:"macro_triggered"`
	MacroAction            string   `json:"macro_action,omitempty"`
}

var telemetryCounters = &TelemetryCounters{}

func ensureParentDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "." || dir == "" {
		return nil
	}
	return os.MkdirAll(dir, 0755)
}

func appendJSONL(path string, record interface{}) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	return enc.Encode(record)
}

func (t *TelemetryCounters) snapshotRecord() map[string]interface{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	eventReductionRate := 0.0
	if t.PostKernelEvents > 0 {
		eventReductionRate = float64(t.UserspaceFiltered) / float64(t.PostKernelEvents)
	}
	mlConsumptionRate := 0.0
	if t.PostKernelEvents > 0 {
		mlConsumptionRate = float64(t.MLConsumedEvents) / float64(t.PostKernelEvents)
	}
	macroTriggerRate := 0.0
	if t.LocalInferenceCalls > 0 {
		macroTriggerRate = float64(t.MacroTriggers) / float64(t.LocalInferenceCalls)
	}
	return map[string]interface{}{
		"timestamp":             float64(time.Now().UnixNano()) / 1e9,
		"raw_ingest_events":     t.RawIngestEvents,
		"post_kernel_events":    t.PostKernelEvents,
		"ml_consumed_events":    t.MLConsumedEvents,
		"userspace_filtered":    t.UserspaceFiltered,
		"whitelist_hits":        t.WhitelistHits,
		"local_inference_calls": t.LocalInferenceCalls,
		"local_anomalies":       t.LocalAnomalies,
		"macro_triggers":        t.MacroTriggers,
		"windows_flushed":       t.WindowsFlushed,
		"event_reduction_rate":  eventReductionRate,
		"ml_consumption_rate":   mlConsumptionRate,
		"macro_trigger_rate":    macroTriggerRate,
	}
}

func (t *TelemetryCounters) inc(field string, delta int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch field {
	case "raw_ingest_events":
		t.RawIngestEvents += delta
	case "post_kernel_events":
		t.PostKernelEvents += delta
	case "ml_consumed_events":
		t.MLConsumedEvents += delta
	case "userspace_filtered":
		t.UserspaceFiltered += delta
	case "whitelist_hits":
		t.WhitelistHits += delta
	case "local_inference_calls":
		t.LocalInferenceCalls += delta
	case "local_anomalies":
		t.LocalAnomalies += delta
	case "macro_triggers":
		t.MacroTriggers += delta
	case "windows_flushed":
		t.WindowsFlushed += delta
	}
}

func recalibrationURL() string {
	base, err := url.Parse(*localInferenceURL)
	if err != nil {
		return "http://localhost:8010/recalibrate"
	}
	base.Path = "/recalibrate"
	return base.String()
}

func triggerMacroAnalysis(
	podName string,
	namespace string,
	binary string,
	containerID string,
	score float32,
	reasonTags []string,
	commands []string,
	exePath string,
	cwd string,
	exeInode string,
	parentExe string,
	parentExePath string,
	fileTargets []string,
	networkTargets []string,
) (MacroResponse, error) {
	payload := map[string]interface{}{
		"pod_name":                 podName,
		"namespace":                namespace,
		"binary":                   binary,
		"container_id":             containerID,
		"score":                    score,
		"local_reason_tags":        reasonTags,
		"local_commands":           commands,
		"exe_path":                 exePath,
		"cwd":                      cwd,
		"exe_inode":                exeInode,
		"parent_exe":               parentExe,
		"parent_exe_path":          parentExePath,
		"file_target_templates":    fileTargets,
		"network_target_templates": networkTargets,
		"file_targets":             fileTargets,
		"network_targets":          networkTargets,
		"trigger":                  "local_threshold_exceeded",
		"timestamp":                float64(time.Now().UnixNano()) / 1e9,
	}
	b, _ := json.Marshal(payload)
	resp, err := http.Post(*macroAgentURL, "application/json", bytes.NewBuffer(b))
	if err != nil {
		log.Printf("[-] Failed to reach GAT Macro-Agent: %v", err)
		return MacroResponse{}, err
	}
	defer resp.Body.Close()
	telemetryCounters.inc("macro_triggers", 1)
	log.Printf("[+] GAT Macro-Agent Triggered. Response Status: %d", resp.StatusCode)
	if resp.StatusCode >= 300 {
		return MacroResponse{}, fmt.Errorf("macro agent returned status %d", resp.StatusCode)
	}
	var result MacroResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return MacroResponse{}, err
	}
	return result, nil
}

func requestLocalRecalibration(payload InferenceRequest, previousScore float32, macroResp MacroResponse) error {
	body := map[string]interface{}{
		"pod_name":                 payload.PodName,
		"namespace":                payload.Namespace,
		"container_id":             payload.ContainerID,
		"binary":                   payload.Binary,
		"binaries":                 payload.Binaries,
		"commands":                 payload.Commands,
		"exe_path":                 payload.ExePath,
		"cwd":                      payload.Cwd,
		"exe_inode":                payload.ExeInode,
		"parent_exe":               payload.ParentExe,
		"parent_exe_path":          payload.ParentExePath,
		"file_target_templates":    payload.FileTargetTemplates,
		"network_target_templates": payload.NetworkTargetTemplates,
		"local_reason_tags":        payload.LocalReasonTags,
		"syscall_ids":              payload.SyscallIDs,
		"timestamps_ms":            payload.TimestampsMS,
		"reason":                   "macro_confirmed_benign_drift",
		"macro_action":             macroResp.Action,
		"previous_score":           previousScore,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := http.Post(recalibrationURL(), "application/json", bytes.NewBuffer(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("local recalibration returned status %d", resp.StatusCode)
	}
	return nil
}

func buildExecCommand(binary string, arguments string, parentBinary string, parentArguments string) string {
	parts := make([]string, 0, 2)
	command := strings.TrimSpace(strings.TrimSpace(binary) + " " + strings.TrimSpace(arguments))
	parentCommand := strings.TrimSpace(strings.TrimSpace(parentBinary) + " " + strings.TrimSpace(parentArguments))
	if command != "" {
		parts = append(parts, command)
	}
	if parentCommand != "" && parentCommand != command {
		parts = append(parts, parentCommand)
	}
	return strings.Join(parts, " || ")
}

func firstToken(value string) string {
	parts := strings.Fields(strings.TrimSpace(value))
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func normalizeFileTarget(raw string) string {
	value := strings.TrimSpace(strings.ToLower(raw))
	if value == "" {
		return ""
	}
	value = strings.Trim(value, "\"'")
	if !strings.HasPrefix(value, "/") {
		return ""
	}
	criticalPrefixes := []string{"/etc/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/var/run/secrets/", "/proc/"}
	for _, prefix := range criticalPrefixes {
		if strings.HasPrefix(value, prefix) {
			return value
		}
	}
	parts := strings.Split(strings.TrimPrefix(value, "/"), "/")
	if len(parts) > 3 {
		parts = append(parts[:3], "<*>")
	}
	return "/" + strings.Join(parts, "/")
}

func normalizeNetworkTarget(raw string) string {
	value := strings.TrimSpace(strings.ToLower(raw))
	if value == "" {
		return ""
	}
	value = strings.Trim(value, "\"'")
	if strings.Contains(value, ".svc.cluster.local") {
		parts := strings.Split(value, ".")
		if len(parts) >= 5 {
			suffix := strings.Join(parts[len(parts)-3:], ".")
			return "<*>.<*>." + suffix
		}
		return "<*>.<*>.svc.cluster.local"
	}
	return value
}

func extractCommandTemplates(commands []string) ([]string, []string) {
	fileTargets := make([]string, 0)
	networkTargets := make([]string, 0)
	seenFiles := map[string]bool{}
	seenNetworks := map[string]bool{}

	for _, command := range commands {
		for _, token := range strings.Fields(strings.ReplaceAll(command, "||", " ")) {
			if fileTarget := normalizeFileTarget(token); fileTarget != "" && !seenFiles[fileTarget] {
				seenFiles[fileTarget] = true
				fileTargets = append(fileTargets, fileTarget)
			}
			lowered := strings.ToLower(strings.Trim(token, "\"'"))
			if strings.Contains(lowered, ".svc.cluster.local") || strings.HasPrefix(lowered, "http://") || strings.HasPrefix(lowered, "https://") {
				networkTarget := normalizeNetworkTarget(lowered)
				if networkTarget != "" && !seenNetworks[networkTarget] {
					seenNetworks[networkTarget] = true
					networkTargets = append(networkTargets, networkTarget)
				}
			}
		}
	}
	return fileTargets, networkTargets
}

func appendUnique(values []string, seen map[string]bool, candidate string) []string {
	if candidate == "" || seen[candidate] {
		return values
	}
	seen[candidate] = true
	return append(values, candidate)
}

func extractKprobeTemplates(args []*tetragon.KprobeArgument) ([]string, []string) {
	fileTargets := make([]string, 0)
	networkTargets := make([]string, 0)
	seenFiles := map[string]bool{}
	seenNetworks := map[string]bool{}

	for _, arg := range args {
		if arg == nil {
			continue
		}
		if pathArg := arg.GetPathArg(); pathArg != nil {
			fileTargets = appendUnique(fileTargets, seenFiles, normalizeFileTarget(pathArg.GetPath()))
		}
		if fileArg := arg.GetFileArg(); fileArg != nil {
			fileTargets = appendUnique(fileTargets, seenFiles, normalizeFileTarget(fileArg.GetPath()))
		}
		if binprmArg := arg.GetLinuxBinprmArg(); binprmArg != nil {
			fileTargets = appendUnique(fileTargets, seenFiles, normalizeFileTarget(binprmArg.GetPath()))
		}
		if sockArg := arg.GetSockArg(); sockArg != nil {
			if sockArg.GetDaddr() != "" {
				networkTargets = appendUnique(networkTargets, seenNetworks, normalizeNetworkTarget(fmt.Sprintf("%s:%d", sockArg.GetDaddr(), sockArg.GetDport())))
			}
			if sockArg.GetSaddr() != "" {
				networkTargets = appendUnique(networkTargets, seenNetworks, normalizeNetworkTarget(fmt.Sprintf("%s:%d", sockArg.GetSaddr(), sockArg.GetSport())))
			}
		}
		if sockaddrArg := arg.GetSockaddrArg(); sockaddrArg != nil {
			networkTargets = appendUnique(networkTargets, seenNetworks, normalizeNetworkTarget(fmt.Sprintf("%s:%d", sockaddrArg.GetAddr(), sockaddrArg.GetPort())))
		}
		if stringArg := strings.TrimSpace(arg.GetStringArg()); stringArg != "" {
			if fileTarget := normalizeFileTarget(stringArg); fileTarget != "" {
				fileTargets = appendUnique(fileTargets, seenFiles, fileTarget)
			}
			lowered := strings.ToLower(stringArg)
			if strings.Contains(lowered, ".svc.cluster.local") || strings.HasPrefix(lowered, "http://") || strings.HasPrefix(lowered, "https://") {
				networkTargets = appendUnique(networkTargets, seenNetworks, normalizeNetworkTarget(lowered))
			}
		}
	}
	return fileTargets, networkTargets
}

func hasTypedTargets(fileTargets []string, networkTargets []string) bool {
	return len(fileTargets) > 0 || len(networkTargets) > 0
}

func summarizeKprobeCommand(functionName, binary string, fileTargets, networkTargets []string) string {
	parts := []string{strings.TrimSpace(functionName), strings.TrimSpace(binary)}
	if len(fileTargets) > 0 {
		parts = append(parts, fileTargets...)
	}
	if len(networkTargets) > 0 {
		parts = append(parts, networkTargets...)
	}
	filtered := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			filtered = append(filtered, part)
		}
	}
	return strings.Join(filtered, " ")
}

func pseudoLSMSyscallID(functionName string) uint32 {
	switch strings.ToLower(strings.TrimSpace(functionName)) {
	case "file_open":
		return 257
	case "bprm_check_security":
		return 59
	default:
		return 1
	}
}

func pseudoSyscallID(functionName string) uint32 {
	switch strings.ToLower(strings.TrimSpace(functionName)) {
	case "sys_execve", "__x64_sys_execve", "execve":
		return 59
	case "security_bprm_creds_from_file":
		return 59
	case "sys_mprotect", "__x64_sys_mprotect", "mprotect":
		return 10
	case "sys_setuid", "__x64_sys_setuid", "setuid":
		return 105
	case "sys_enter_openat", "__x64_sys_openat", "sys_openat", "openat":
		return 257
	case "security_file_permission":
		return 257
	case "sys_enter_accept4", "__x64_sys_accept4", "sys_accept4", "accept4":
		return 43
	case "sys_enter_bind", "__x64_sys_bind", "sys_bind", "bind":
		return 49
	case "sys_enter_read", "__x64_sys_read", "sys_read", "read":
		return 0
	case "sys_enter_write", "__x64_sys_write", "sys_write", "write":
		return 1
	case "tcp_connect", "connect", "__x64_sys_connect", "sys_connect":
		return 42
	case "sys_clone", "__x64_sys_clone", "clone", "sys_clone3", "__x64_sys_clone3", "clone3":
		return 56
	case "sys_fork", "__x64_sys_fork", "fork":
		return 57
	case "sys_vfork", "__x64_sys_vfork", "vfork":
		return 58
	default:
		return 1
	}
}

func deriveKprobeBinaryContext(functionName, processBinary string, fileTargets []string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(functionName)) {
	case "security_bprm_creds_from_file":
		if len(fileTargets) > 0 {
			exePath := strings.TrimSpace(fileTargets[0])
			if exePath != "" {
				base := filepath.Base(exePath)
				if base != "" && base != "." && base != string(filepath.Separator) {
					return base, exePath
				}
				return exePath, exePath
			}
		}
	}
	return processBinary, processBinary
}

func buildInferencePayload(podName string, events []LocalEvent) InferenceRequest {
	payload := InferenceRequest{
		PodName:       podName,
		Namespace:     events[0].Namespace,
		ContainerID:   events[0].ContainerID,
		Binary:        events[len(events)-1].Binary,
		ExePath:       events[len(events)-1].ExePath,
		Cwd:           events[len(events)-1].Cwd,
		ExeInode:      events[len(events)-1].ExeInode,
		ParentExe:     events[len(events)-1].ParentBinary,
		ParentExePath: events[len(events)-1].ParentExePath,
		Binaries:      make([]string, 0, len(events)),
		Commands:      make([]string, 0, len(events)),
		SyscallIDs:    make([]uint32, 0, len(events)),
		TimestampsMS:  make([]int64, 0, len(events)),
	}
	typedTargetObserved := false

	for _, event := range events {
		payload.Binaries = append(payload.Binaries, event.Binary)
		payload.Commands = append(payload.Commands, event.Command)
		if payload.ParentExe == "" && event.ParentBinary != "" {
			payload.ParentExe = event.ParentBinary
		}
		if payload.ParentExePath == "" && event.ParentExePath != "" {
			payload.ParentExePath = event.ParentExePath
		}
		if payload.ExePath == "" && event.ExePath != "" {
			payload.ExePath = event.ExePath
		}
		if payload.Cwd == "" && event.Cwd != "" {
			payload.Cwd = event.Cwd
		}
		if payload.ExeInode == "" && event.ExeInode != "" {
			payload.ExeInode = event.ExeInode
		}
		payload.SyscallIDs = append(payload.SyscallIDs, event.SyscallID)
		payload.TimestampsMS = append(payload.TimestampsMS, event.TimestampMS)
		payload.FileTargetTemplates = append(payload.FileTargetTemplates, event.FileTargetTemplates...)
		payload.NetworkTargetTemplates = append(payload.NetworkTargetTemplates, event.NetworkTargetTemplates...)
		if event.TypedTargetObserved {
			typedTargetObserved = true
		}
	}
	payload.TypedTargetObserved = typedTargetObserved
	if len(payload.FileTargetTemplates) == 0 && len(payload.NetworkTargetTemplates) == 0 {
		payload.FileTargetTemplates, payload.NetworkTargetTemplates = extractCommandTemplates(payload.Commands)
	}
	return payload
}

func inferLocalAnomaly(podName string, events []LocalEvent) (InferenceRequest, InferenceResponse, error) {
	if len(events) == 0 {
		return InferenceRequest{}, InferenceResponse{}, nil
	}

	payload := buildInferencePayload(podName, events)

	b, err := json.Marshal(payload)
	if err != nil {
		return payload, InferenceResponse{}, err
	}

	resp, err := http.Post(*localInferenceURL, "application/json", bytes.NewBuffer(b))
	if err != nil {
		return payload, InferenceResponse{}, fmt.Errorf("local inference service unavailable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return payload, InferenceResponse{}, fmt.Errorf("local inference returned status %d", resp.StatusCode)
	}

	var result InferenceResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return payload, InferenceResponse{}, err
	}
	payload.LocalReasonTags = result.ReasonTags

	return payload, result, nil
}

func processWindow(podName string, events []LocalEvent) {
	if len(events) == 0 {
		return
	}

	telemetryCounters.inc("local_inference_calls", 1)
	telemetryCounters.inc("ml_consumed_events", int64(len(events)))
	inferencePayload, inferenceResult, err := inferLocalAnomaly(podName, events)
	if err != nil {
		log.Printf("[-] Local inference failed for pod '%s': %v", podName, err)
		return
	}
	score := inferenceResult.Score
	isAnomaly := inferenceResult.IsAnomaly

	telemetryCounters.inc("windows_flushed", 1)
	if isAnomaly {
		telemetryCounters.inc("local_anomalies", 1)
	}

	windowRecord := WindowTelemetry{
		Timestamp:              float64(time.Now().UnixNano()) / 1e9,
		PodName:                podName,
		Namespace:              events[len(events)-1].Namespace,
		ContainerID:            inferencePayload.ContainerID,
		Binary:                 inferencePayload.Binary,
		Binaries:               inferencePayload.Binaries,
		Commands:               inferencePayload.Commands,
		ExePath:                inferencePayload.ExePath,
		Cwd:                    inferencePayload.Cwd,
		ExeInode:               inferencePayload.ExeInode,
		ParentExe:              inferencePayload.ParentExe,
		ParentExePath:          inferencePayload.ParentExePath,
		FileTargetTemplates:    inferencePayload.FileTargetTemplates,
		NetworkTargetTemplates: inferencePayload.NetworkTargetTemplates,
		SyscallIDs:             inferencePayload.SyscallIDs,
		TimestampsMS:           inferencePayload.TimestampsMS,
		LocalReasonTags:        inferencePayload.LocalReasonTags,
		EventCount:             len(events),
		MLConsumedEvents:       len(events),
		UserspaceFiltered:      0,
		LocalScore:             score,
		LocalSVDDScore:         inferenceResult.SVDDScore,
		LocalDriftScore:        inferenceResult.DriftScore,
		LocalAnomalyScore:      inferenceResult.AnomalyScore,
		LocalAnomaly:           isAnomaly,
		LocalRiskBand:          inferenceResult.RiskBand,
		LocalDriftCand:         inferenceResult.IsDriftCandidate,
		LocalRuntimeMode:       inferenceResult.RuntimeMode,
		TypedTargetObserved:    inferencePayload.TypedTargetObserved,
		MacroTriggered:         isAnomaly,
	}
	log.Printf("[Window] Flushing pod=%s events=%d score=%.4f anomaly=%t risk_band=%s window_log=%s telemetry_log=%s", podName, len(events), score, isAnomaly, inferenceResult.RiskBand, *windowLogPath, *telemetryLogPath)
	if isAnomaly {
		log.Printf("[!] Anomaly in Pod '%s' (Score %.2f) -> Activating GAT Macro-Agent", podName, score)
		last := events[len(events)-1]
		macroResp, macroErr := triggerMacroAnalysis(
			podName,
			last.Namespace,
			last.Binary,
			last.ContainerID,
			score,
			inferencePayload.LocalReasonTags,
			inferencePayload.Commands,
			inferencePayload.ExePath,
			inferencePayload.Cwd,
			inferencePayload.ExeInode,
			inferencePayload.ParentExe,
			inferencePayload.ParentExePath,
			inferencePayload.FileTargetTemplates,
			inferencePayload.NetworkTargetTemplates,
		)
		if macroErr != nil {
			log.Printf("[WARN] Macro analysis failed for pod '%s': %v", podName, macroErr)
		} else {
			windowRecord.MacroAction = macroResp.Action
			if macroResp.Action == "RECALIBRATE" {
				if err := requestLocalRecalibration(inferencePayload, score, macroResp); err != nil {
					log.Printf("[WARN] Local recalibration failed for pod '%s': %v", podName, err)
				} else {
					log.Printf("[+] Local profile recalibrated for pod '%s' after macro confirmation", podName)
				}
			}
		}
	}
	if err := appendJSONL(*windowLogPath, windowRecord); err != nil {
		log.Printf("[WARN] Failed to append window telemetry: %v", err)
	} else {
		log.Printf("[Window] Appended window telemetry for pod=%s", podName)
	}
	if err := appendJSONL(*telemetryLogPath, telemetryCounters.snapshotRecord()); err != nil {
		log.Printf("[WARN] Failed to append telemetry accounting: %v", err)
	} else {
		log.Printf("[Window] Appended telemetry accounting for pod=%s", podName)
	}
}

func runReplayMode() error {
	file, err := os.Open(*replayPath)
	if err != nil {
		return err
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	windowsProcessed := 0
	for {
		var record ReplayWindow
		if err := decoder.Decode(&record); err != nil {
			if err == io.EOF {
				break
			}
			return err
		}

		if len(record.SyscallIDs) == 0 {
			continue
		}

		namespace := record.Namespace
		if namespace == "" {
			namespace = "default"
		}
		events := make([]LocalEvent, 0, len(record.SyscallIDs))
		for idx, syscallID := range record.SyscallIDs {
			timestampMS := time.Now().UnixMilli()
			if idx < len(record.TimestampsMS) {
				timestampMS = record.TimestampsMS[idx]
			}
			command := record.Binary
			if idx < len(record.Commands) && strings.TrimSpace(record.Commands[idx]) != "" {
				command = record.Commands[idx]
			}
			events = append(events, LocalEvent{
				SyscallID:              syscallID,
				TimestampMS:            timestampMS,
				Binary:                 record.Binary,
				ExePath:                record.Binary,
				Cwd:                    "",
				ExeInode:               "",
				ParentBinary:           "",
				ParentExePath:          "",
				Command:                command,
				FileTargetTemplates:    nil,
				NetworkTargetTemplates: nil,
				TypedTargetObserved:    false,
				Namespace:              namespace,
				ContainerID:            record.ContainerID,
			})
		}

		telemetryCounters.inc("raw_ingest_events", int64(len(events)))
		telemetryCounters.inc("post_kernel_events", int64(len(events)))
		processWindow(record.PodName, events)
		windowsProcessed++
	}

	log.Printf("[+] Replay completed. Windows processed: %d", windowsProcessed)
	return nil
}

func shouldTrackPod(namespace string, podName string) bool {
	if *includeNamespace != "" && namespace != *includeNamespace {
		return false
	}
	if !podPrefixAllowed(podName, *includePodPrefix) {
		return false
	}
	return true
}

func shouldImmediateFlushEvent(event LocalEvent) bool {
	command := strings.ToLower(strings.TrimSpace(event.Command))
	if command == "" {
		return false
	}
	if strings.Contains(command, " -e ") || strings.Contains(command, "--exec") || strings.Contains(command, "--sh-exec") {
		return true
	}
	return false
}

func drainPodBagLocked(podBags map[string][]LocalEvent, podName string) []LocalEvent {
	events := podBags[podName]
	if len(events) == 0 {
		return nil
	}
	drained := append([]LocalEvent(nil), events...)
	podBags[podName] = podBags[podName][:0]
	return drained
}

func buildTetragonEventRequest() *tetragon.GetEventsRequest {
	filter := &tetragon.Filter{
		EventSet: []tetragon.EventType{
			tetragon.EventType_PROCESS_EXEC,
			tetragon.EventType_PROCESS_KPROBE,
			tetragon.EventType_PROCESS_LSM,
		},
	}
	if namespace := strings.TrimSpace(*includeNamespace); namespace != "" {
		filter.Namespace = []string{namespace}
	}
	if prefixes := strings.TrimSpace(*includePodPrefix); prefixes != "" {
		regexes := make([]string, 0, len(strings.Split(prefixes, ",")))
		for _, prefix := range strings.Split(prefixes, ",") {
			candidate := strings.TrimSpace(prefix)
			if candidate == "" {
				continue
			}
			regexes = append(regexes, "^"+regexp.QuoteMeta(candidate)+".*")
		}
		if len(regexes) > 0 {
			filter.PodRegex = regexes
		}
	}
	return &tetragon.GetEventsRequest{
		AllowList: []*tetragon.Filter{filter},
	}
}

func connectTetragon(ctx context.Context, address string) (tetragon.FineGuidanceSensorsClient, *grpc.ClientConn, error) {
	conn, err := grpc.DialContext(ctx, address, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		return nil, nil, err
	}
	return tetragon.NewFineGuidanceSensorsClient(conn), conn, nil
}

func handleTetragonResponse(
	res *tetragon.GetEventsResponse,
	podBags map[string][]LocalEvent,
	podBagsMu *sync.Mutex,
	filter *RollingHashFilter,
) {
	telemetryCounters.inc("raw_ingest_events", 1)

	switch ev := res.Event.(type) {
	case *tetragon.GetEventsResponse_ProcessExec:
		telemetryCounters.inc("post_kernel_events", 1)
		podName := "host"
		namespace := "host"
		containerID := ""
		if ev.ProcessExec.Process.Pod != nil {
			podName = ev.ProcessExec.Process.Pod.Name
			namespace = ev.ProcessExec.Process.Pod.Namespace
		}
		if ev.ProcessExec.Process.Docker != "" {
			containerID = ev.ProcessExec.Process.Docker
		}
		if debugEventsRemaining > 0 {
			log.Printf("[DebugEvent] type=process_exec pod=%q ns=%q binary=%q container=%q", podName, namespace, ev.ProcessExec.Process.Binary, containerID)
			debugEventsRemaining--
		}
		if !shouldTrackPod(namespace, podName) {
			return
		}
		log.Printf("[Event] Exec detected: %s (pod=%s ns=%s)", ev.ProcessExec.Process.Binary, podName, namespace)
		parentBinary := ""
		parentArguments := ""
		if ev.ProcessExec.Parent != nil {
			parentBinary = ev.ProcessExec.Parent.Binary
			parentArguments = ev.ProcessExec.Parent.Arguments
		}
		command := buildExecCommand(
			ev.ProcessExec.Process.Binary,
			ev.ProcessExec.Process.Arguments,
			parentBinary,
			parentArguments,
		)
		fileTargets, networkTargets := extractCommandTemplates([]string{command})
		immediateEvent := LocalEvent{
			SyscallID:              59,
			TimestampMS:            time.Now().UnixMilli(),
			Binary:                 ev.ProcessExec.Process.Binary,
			ExePath:                ev.ProcessExec.Process.Binary,
			Cwd:                    ev.ProcessExec.Process.Cwd,
			ExeInode:               strconv.FormatUint(ev.ProcessExec.Process.GetBinaryProperties().GetFile().GetInode().GetNumber(), 10),
			ParentBinary:           parentBinary,
			ParentExePath:          parentBinary,
			Command:                command,
			FileTargetTemplates:    fileTargets,
			NetworkTargetTemplates: networkTargets,
			TypedTargetObserved:    false,
			Namespace:              namespace,
			ContainerID:            containerID,
		}
		podBagsMu.Lock()
		podBags[podName] = append(podBags[podName], immediateEvent)
		var immediateFlush []LocalEvent
		if shouldImmediateFlushEvent(immediateEvent) {
			immediateFlush = drainPodBagLocked(podBags, podName)
		}
		podBagsMu.Unlock()
		if len(immediateFlush) > 0 {
			log.Printf("[Window] Immediate flush for pod=%s due to strong remote_exec signal", podName)
			processWindow(podName, immediateFlush)
		}

	case *tetragon.GetEventsResponse_ProcessKprobe:
		funcName := ev.ProcessKprobe.FunctionName
		telemetryCounters.inc("post_kernel_events", 1)
		podName := "host"
		namespace := "host"
		containerID := ""
		if ev.ProcessKprobe.Process.Pod != nil {
			podName = ev.ProcessKprobe.Process.Pod.Name
			namespace = ev.ProcessKprobe.Process.Pod.Namespace
		}
		if ev.ProcessKprobe.Process.Docker != "" {
			containerID = ev.ProcessKprobe.Process.Docker
		}
		if debugEventsRemaining > 0 {
			log.Printf("[DebugEvent] type=process_kprobe fn=%q pod=%q ns=%q binary=%q container=%q", funcName, podName, namespace, ev.ProcessKprobe.Process.Binary, containerID)
			debugEventsRemaining--
		}
		if !shouldTrackPod(namespace, podName) {
			return
		}

		sysID := pseudoSyscallID(funcName)
		fileTargets, networkTargets := extractKprobeTemplates(append(ev.ProcessKprobe.Args, ev.ProcessKprobe.Data...))
		if ret := ev.ProcessKprobe.Return; ret != nil {
			retFiles, retNetworks := extractKprobeTemplates([]*tetragon.KprobeArgument{ret})
			fileTargets = append(fileTargets, retFiles...)
			networkTargets = append(networkTargets, retNetworks...)
		}

		if !*disableRollingHash {
			if isSafe := filter.AddAndCheck(sysID); isSafe {
				telemetryCounters.inc("userspace_filtered", 1)
				telemetryCounters.inc("whitelist_hits", 1)
				return
			}
		}
		binaryName, exePath := deriveKprobeBinaryContext(funcName, ev.ProcessKprobe.Process.Binary, fileTargets)
		podBagsMu.Lock()
		podBags[podName] = append(podBags[podName], LocalEvent{
			SyscallID:              sysID,
			TimestampMS:            time.Now().UnixMilli(),
			Binary:                 binaryName,
			ExePath:                exePath,
			Cwd:                    ev.ProcessKprobe.Process.Cwd,
			ExeInode:               strconv.FormatUint(ev.ProcessKprobe.Process.GetBinaryProperties().GetFile().GetInode().GetNumber(), 10),
			ParentBinary:           "",
			ParentExePath:          "",
			Command:                summarizeKprobeCommand(funcName, binaryName, fileTargets, networkTargets),
			FileTargetTemplates:    fileTargets,
			NetworkTargetTemplates: networkTargets,
			TypedTargetObserved:    hasTypedTargets(fileTargets, networkTargets),
			Namespace:              namespace,
			ContainerID:            containerID,
		})
		podBagsMu.Unlock()

	case *tetragon.GetEventsResponse_ProcessLsm:
		funcName := ev.ProcessLsm.FunctionName
		telemetryCounters.inc("post_kernel_events", 1)
		podName := "host"
		namespace := "host"
		containerID := ""
		if ev.ProcessLsm.Process.Pod != nil {
			podName = ev.ProcessLsm.Process.Pod.Name
			namespace = ev.ProcessLsm.Process.Pod.Namespace
		}
		if ev.ProcessLsm.Process.Docker != "" {
			containerID = ev.ProcessLsm.Process.Docker
		}
		if debugEventsRemaining > 0 {
			log.Printf("[DebugEvent] type=process_lsm fn=%q pod=%q ns=%q binary=%q container=%q", funcName, podName, namespace, ev.ProcessLsm.Process.Binary, containerID)
			debugEventsRemaining--
		}
		if !shouldTrackPod(namespace, podName) {
			return
		}

		sysID := pseudoLSMSyscallID(funcName)
		fileTargets, networkTargets := extractKprobeTemplates(ev.ProcessLsm.Args)
		podBagsMu.Lock()
		podBags[podName] = append(podBags[podName], LocalEvent{
			SyscallID:              sysID,
			TimestampMS:            time.Now().UnixMilli(),
			Binary:                 ev.ProcessLsm.Process.Binary,
			ExePath:                ev.ProcessLsm.Process.Binary,
			Cwd:                    ev.ProcessLsm.Process.Cwd,
			ExeInode:               strconv.FormatUint(ev.ProcessLsm.Process.GetBinaryProperties().GetFile().GetInode().GetNumber(), 10),
			ParentBinary:           ev.ProcessLsm.Parent.Binary,
			ParentExePath:          ev.ProcessLsm.Parent.Binary,
			Command:                summarizeKprobeCommand(funcName, ev.ProcessLsm.Process.Binary, fileTargets, networkTargets),
			FileTargetTemplates:    fileTargets,
			NetworkTargetTemplates: networkTargets,
			TypedTargetObserved:    hasTypedTargets(fileTargets, networkTargets),
			Namespace:              namespace,
			ContainerID:            containerID,
		})
		podBagsMu.Unlock()
	}
}

func main() {
	flag.Parse()
	debugEventsRemaining = *debugFirstEvents

	if *replayPath != "" {
		log.Printf("[*] Running replay mode from %s", *replayPath)
		if err := runReplayMode(); err != nil {
			log.Fatalf("[-] Replay mode failed: %v", err)
		}
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log.Printf("[*] Initializing Dual-Path Agent... Connecting to Tetragon at %s", *tetragonAddress)
	log.Printf("[*] Window log path: %s | Telemetry log path: %s", *windowLogPath, *telemetryLogPath)

	request := buildTetragonEventRequest()
	log.Printf("[*] Tetragon request filters: namespace=%q pod_prefix=%q event_types=%d", *includeNamespace, *includePodPrefix, len(request.AllowList[0].EventSet))

	filter := NewRollingHashFilter(*rollingHashWindow)
	if *disableRollingHash {
		filter = NewRollingHashFilter(*rollingHashWindow)
		filter.KnownHashes = map[uint64]bool{}
		log.Printf("[+] Rolling hash whitelist disabled for raw collection mode")
	} else if hashes, windowSize, err := loadRollingHashWhitelist(*rollingWhitelistPath, *rollingHashWindow); err != nil {
		log.Printf("[WARN] Rolling hash whitelist not loaded from %s: %v. Using fallback store.", *rollingWhitelistPath, err)
	} else {
		filter = NewRollingHashFilter(windowSize)
		filter.KnownHashes = hashes
		log.Printf("[+] Loaded rolling hash whitelist from %s (window=%d hashes=%d)", *rollingWhitelistPath, windowSize, len(hashes))
	}

	// Map to hold syscall traces per Pod Name (Tetragon enriches this implicitly!)
	podBags := make(map[string][]LocalEvent)
	var podBagsMu sync.Mutex
	ticker := time.NewTicker(*aggregationDelay)
	defer ticker.Stop()

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	go func() {
		for {
			if ctx.Err() != nil {
				return
			}
			client, conn, err := connectTetragon(ctx, *tetragonAddress)
			if err != nil {
				log.Printf("[-] Tetragon connection failed: %v", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}

			stream, err := client.GetEvents(ctx, request)
			if err != nil {
				log.Printf("[-] Failed to open event stream: %v", err)
				_ = conn.Close()
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
			log.Println("[+] Stream established. Awaiting enriched events...")

			for {
				res, err := stream.Recv()
				if err != nil {
					log.Printf("[-] Stream closed: %v", err)
					_ = conn.Close()
					break
				}
				handleTetragonResponse(res, podBags, &podBagsMu, filter)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()

	for {
		select {
		case <-stopper:
			log.Println("[*] Agent stopping...")
			return
		case <-ticker.C:
			// Continuous Local Inference for each Pod
			podBagsMu.Lock()
			for podName, events := range podBags {
				if len(events) > 0 {
					processWindow(podName, events)
					podBags[podName] = podBags[podName][:0]
				}
			}
			podBagsMu.Unlock()
		}
	}
}
