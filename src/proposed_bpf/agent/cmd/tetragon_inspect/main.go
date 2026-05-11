package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type KprobeSample struct {
	Binary string                   `json:"binary,omitempty"`
	Args   []map[string]interface{} `json:"args,omitempty"`
}

type Report struct {
	Namespace      string                      `json:"namespace"`
	PodName        string                      `json:"pod_name"`
	EventCounts    map[string]int              `json:"event_counts"`
	FunctionCounts map[string]int              `json:"function_counts"`
	TypedArgCounts map[string]int              `json:"typed_arg_counts"`
	Samples        map[string][]map[string]any `json:"samples"`
	KprobeSamples  map[string][]KprobeSample   `json:"kprobe_samples"`
}

func summarizeArg(arg *tetragon.KprobeArgument) map[string]any {
	summary := map[string]any{}
	if arg == nil {
		return summary
	}
	switch value := arg.Arg.(type) {
	case *tetragon.KprobeArgument_StringArg:
		summary["string_arg"] = value.StringArg
	case *tetragon.KprobeArgument_IntArg:
		summary["int_arg"] = value.IntArg
	case *tetragon.KprobeArgument_SizeArg:
		summary["size_arg"] = value.SizeArg
	case *tetragon.KprobeArgument_BytesArg:
		summary["bytes_arg_len"] = len(value.BytesArg)
	case *tetragon.KprobeArgument_PathArg:
		summary["path_arg"] = value.PathArg.GetPath()
	case *tetragon.KprobeArgument_FileArg:
		summary["file_arg"] = value.FileArg.GetPath()
	case *tetragon.KprobeArgument_SockArg:
		summary["sock_arg"] = map[string]any{
			"saddr": value.SockArg.GetSaddr(),
			"sport": value.SockArg.GetSport(),
			"daddr": value.SockArg.GetDaddr(),
			"dport": value.SockArg.GetDport(),
		}
	case *tetragon.KprobeArgument_SockaddrArg:
		summary["sockaddr_arg"] = map[string]any{
			"addr": value.SockaddrArg.GetAddr(),
			"port": value.SockaddrArg.GetPort(),
		}
	case *tetragon.KprobeArgument_LinuxBinprmArg:
		summary["linux_binprm_arg"] = value.LinuxBinprmArg.GetPath()
	}
	return summary
}

func main() {
	address := flag.String("address", "127.0.0.1:54321", "Tetragon gRPC address")
	namespace := flag.String("namespace", "default", "Namespace filter")
	podName := flag.String("pod-name", "", "Pod name filter")
	durationS := flag.Float64("duration-s", 20, "Collection duration in seconds")
	output := flag.String("output", "", "Output report path")
	flag.Parse()

	if *podName == "" {
		panic("pod-name is required")
	}

	conn, err := grpc.NewClient(*address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	client := tetragon.NewFineGuidanceSensorsClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*durationS*float64(time.Second)))
	defer cancel()

	request := &tetragon.GetEventsRequest{
		AllowList: []*tetragon.Filter{
			{
				Namespace: []string{*namespace},
				PodRegex:  []string{"^" + regexp.QuoteMeta(*podName) + ".*"},
				EventSet: []tetragon.EventType{
					tetragon.EventType_PROCESS_EXEC,
					tetragon.EventType_PROCESS_KPROBE,
					tetragon.EventType_PROCESS_LSM,
				},
			},
		},
	}

	stream, err := client.GetEvents(ctx, request)
	if err != nil {
		panic(err)
	}

	report := Report{
		Namespace:      *namespace,
		PodName:        *podName,
		EventCounts:    map[string]int{},
		FunctionCounts: map[string]int{},
		TypedArgCounts: map[string]int{},
		Samples:        map[string][]map[string]any{},
		KprobeSamples:  map[string][]KprobeSample{},
	}

	for {
		event, recvErr := stream.Recv()
		if recvErr == io.EOF {
			break
		}
		if recvErr != nil {
			break
		}

		switch ev := event.Event.(type) {
		case *tetragon.GetEventsResponse_ProcessExec:
			pod := ev.ProcessExec.GetProcess().GetPod()
			if pod == nil || pod.GetName() != *podName || pod.GetNamespace() != *namespace {
				continue
			}
			report.EventCounts["process_exec"]++
			if len(report.Samples["process_exec"]) < 5 {
				report.Samples["process_exec"] = append(report.Samples["process_exec"], map[string]any{
					"binary":           ev.ProcessExec.GetProcess().GetBinary(),
					"arguments":        ev.ProcessExec.GetProcess().GetArguments(),
					"parent_binary":    ev.ProcessExec.GetParent().GetBinary(),
					"parent_arguments": ev.ProcessExec.GetParent().GetArguments(),
				})
			}
		case *tetragon.GetEventsResponse_ProcessKprobe:
			pod := ev.ProcessKprobe.GetProcess().GetPod()
			if pod == nil || pod.GetName() != *podName || pod.GetNamespace() != *namespace {
				continue
			}
			report.EventCounts["process_kprobe"]++
			fn := ev.ProcessKprobe.GetFunctionName()
			if fn == "" {
				fn = "<unknown>"
			}
			report.FunctionCounts[fn]++
			args := append([]*tetragon.KprobeArgument{}, ev.ProcessKprobe.GetArgs()...)
			args = append(args, ev.ProcessKprobe.GetData()...)
			if ev.ProcessKprobe.Return != nil {
				args = append(args, ev.ProcessKprobe.Return)
			}
			summaries := make([]map[string]any, 0, len(args))
			hasTyped := false
			for _, arg := range args {
				summary := summarizeArg(arg)
				if len(summary) > 0 {
					hasTyped = true
				}
				summaries = append(summaries, summary)
			}
			if hasTyped {
				report.TypedArgCounts[fn]++
			}
			if len(report.KprobeSamples[fn]) < 5 {
				report.KprobeSamples[fn] = append(report.KprobeSamples[fn], KprobeSample{
					Binary: ev.ProcessKprobe.GetProcess().GetBinary(),
					Args:   summaries,
				})
			}
		case *tetragon.GetEventsResponse_ProcessLsm:
			pod := ev.ProcessLsm.GetProcess().GetPod()
			if pod == nil || pod.GetName() != *podName || pod.GetNamespace() != *namespace {
				continue
			}
			report.EventCounts["process_lsm"]++
			fn := ev.ProcessLsm.GetFunctionName()
			if fn == "" {
				fn = "<unknown_lsm>"
			}
			report.FunctionCounts[fn]++
			summaries := make([]map[string]any, 0, len(ev.ProcessLsm.GetArgs()))
			hasTyped := false
			for _, arg := range ev.ProcessLsm.GetArgs() {
				summary := summarizeArg(arg)
				if len(summary) > 0 {
					hasTyped = true
				}
				summaries = append(summaries, summary)
			}
			if hasTyped {
				report.TypedArgCounts[fn]++
			}
			if len(report.KprobeSamples[fn]) < 5 {
				report.KprobeSamples[fn] = append(report.KprobeSamples[fn], KprobeSample{
					Binary: ev.ProcessLsm.GetProcess().GetBinary(),
					Args:   summaries,
				})
			}
		}
	}

	payload, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		panic(err)
	}
	if *output != "" {
		if err := os.WriteFile(*output, payload, 0o644); err != nil {
			panic(err)
		}
	}
	fmt.Println(string(payload))
}
