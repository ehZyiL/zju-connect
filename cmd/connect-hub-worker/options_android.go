package main

import (
	"context"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/desktop"
	"github.com/mythologyli/zju-connect/underlay"
)

func runtimeOptions() (desktop.RunOptions, error) {
	flags := flag.NewFlagSet("connect-hub-worker", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("underlay-mode", "", "host-confirmed socket routing policy")
	dns := flags.String("underlay-dns", "", "physical network DNS server addresses")
	epoch := flags.Uint64("underlay-epoch", 0, "physical network generation")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return desktop.RunOptions{}, err
	}
	return desktop.RunOptions{UnderlayFactory: func(ctx context.Context) (client.ManagedUnderlay, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return underlay.NewUIDExcluded(underlay.UIDExcludedOptions{
			Confirmed: *mode == "uid-excluded", Epoch: *epoch, DNSServers: strings.Split(*dns, ","),
		})
	}}, nil
}
