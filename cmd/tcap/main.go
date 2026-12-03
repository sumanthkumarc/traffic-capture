// Command tcap supervises a patched ecapture (gotls for TLS; ecapture tcp with
// --source plain) to capture an app's
// requests and writes them to its --output sinks (see README.md), or, as `tcap
// validate`, checks goreplay record files produced by a capture run.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/sumanthkumarc/traffic-capture/internal/supervisor"
)

// stopSignals start the ordered shutdown. SIGHUP is included so a closed terminal
// (e.g. a dropped `kubectl debug -it` session) also stops cleanly, flushing the sinks.
var stopSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "validate" {
		return runValidate(args[1:], stdout, stderr)
	}

	cfg, err := supervisor.ParseArgs(args)
	var help *supervisor.HelpError
	if errors.As(err, &help) {
		fmt.Fprint(stdout, help.Usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "tcap: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()

	return supervisor.Run(ctx, cfg, stderr)
}
