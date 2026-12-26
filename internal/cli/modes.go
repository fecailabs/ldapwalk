package cli

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fecailabs/ldapwalk/internal/banner"
	"github.com/fecailabs/ldapwalk/internal/bind"
	"github.com/fecailabs/ldapwalk/internal/client"
	"github.com/fecailabs/ldapwalk/internal/escape"
	"github.com/fecailabs/ldapwalk/internal/output"
	"github.com/fecailabs/ldapwalk/internal/probe"
	"github.com/fecailabs/ldapwalk/internal/search"
)

func Run(args []string, stdout, stderr io.Writer) int {
	opts, err := Parse(args)
	if err != nil {
		fmt.Fprintf(stderr, "ldapwalk: %s\n", err)
		return 2
	}
	if opts.Mode == "version" {
		fmt.Fprintf(stdout, "ldapwalk %s\n", Version)
		return 0
	}
	var runErr error
	switch opts.Mode {
	case "rootdse":
		runErr = runRootDSE(opts, stdout)
	case "walk":
		runErr = runWalk(opts, stdout)
	case "probe":
		runErr = runProbe(opts, stdout)
	case "escape":
		runErr = runEscape(opts, stdout)
	case "hexdump":
		runErr = runHexdump(opts, stdout)
	}
	if runErr != nil {
		fmt.Fprintf(stderr, "ldapwalk: %s\n", runErr)
		return 1
	}
	return 0
}

func showBanner(opts Options, stdout io.Writer) {
	if opts.Quiet {
		return
	}
	fmt.Fprint(stdout, banner.Render(Version, !opts.NoColor))
}

func timeoutOf(opts Options) time.Duration {
	return time.Duration(opts.Timeout) * time.Second
}

func connect(opts Options) (*client.Conn, error) {
	conn, err := client.Dial(client.Options{Host: opts.Host, Port: opts.Port, Timeout: timeoutOf(opts)})
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func bindConn(opts Options, conn *client.Conn) error {
	response, err := conn.Bind(opts.BindDN, opts.Password, timeoutOf(opts))
	if err != nil {
		return err
	}
	if response.Failed() {
		return fmt.Errorf("bind failed: %s", response.Error())
	}
	return nil
}

func writeResult(opts Options, stdout io.Writer, data []byte) error {
	if opts.Output == "" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(opts.Output, data, 0o644)
}

func runRootDSE(opts Options, stdout io.Writer) error {
	showBanner(opts, stdout)
	conn, err := connect(opts)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := bindConn(opts, conn); err != nil {
		return err
	}
	request := search.Request{Base: "", Scope: search.ScopeBase, Filter: search.Present("objectClass")}
	entries, done, err := conn.Search(request, timeoutOf(opts))
	if err != nil {
		return err
	}
	if done.ResultCode != 0 {
		return fmt.Errorf("rootdse search failed: %s (%s)", bind.Name(done.ResultCode), done.Diagnostic)
	}
	data, err := output.Entries(entries, done, opts.JSON)
	if err != nil {
		return err
	}
	if err := writeResult(opts, stdout, data); err != nil {
		return err
	}
	return conn.Unbind(timeoutOf(opts))
}

func runWalk(opts Options, stdout io.Writer) error {
	showBanner(opts, stdout)
	filter, err := search.Parse(opts.Filter)
	if err != nil {
		return err
	}
	conn, err := connect(opts)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := bindConn(opts, conn); err != nil {
		return err
	}
	request := search.Request{Base: opts.Base, Scope: search.ScopeSub, Filter: filter, SizeLimit: opts.Limit}
	entries, done, err := conn.Search(request, timeoutOf(opts))
	if err != nil {
		return err
	}
	if done.ResultCode != 0 && done.ResultCode != bind.SizeLimitExceeded {
		return fmt.Errorf("search failed: %s (%s)", bind.Name(done.ResultCode), done.Diagnostic)
	}
	data, err := output.Entries(entries, done, opts.JSON)
	if err != nil {
		return err
	}
	if err := writeResult(opts, stdout, data); err != nil {
		return err
	}
	return conn.Unbind(timeoutOf(opts))
}

func runProbe(opts Options, stdout io.Writer) error {
	showBanner(opts, stdout)
	conn, err := connect(opts)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := bindConn(opts, conn); err != nil {
		return err
	}
	report := probe.Run(conn, opts.Base, opts.Attr, opts.Value, timeoutOf(opts))
	data, err := output.Probe(report, opts.JSON)
	if err != nil {
		return err
	}
	if err := writeResult(opts, stdout, data); err != nil {
		return err
	}
	return conn.Unbind(timeoutOf(opts))
}

type escapeDocument struct {
	Input   string `json:"input"`
	Escaped string `json:"escaped"`
}

func runEscape(opts Options, stdout io.Writer) error {
	escaped := escape.Value(opts.Payload)
	var data []byte
	if opts.JSON {
		encoded, err := output.JSON(escapeDocument{Input: opts.Payload, Escaped: escaped})
		if err != nil {
			return err
		}
		data = encoded
	} else {
		data = []byte(escaped + "\n")
	}
	return writeResult(opts, stdout, data)
}

type hexdumpDocument struct {
	Filter string `json:"filter"`
	Length int    `json:"length"`
	Hex    string `json:"hex"`
}

func runHexdump(opts Options, stdout io.Writer) error {
	filter, err := search.Parse(opts.Filter)
	if err != nil {
		return err
	}
	encoded := filter.Encode()
	hexed := hex.EncodeToString(encoded)
	var data []byte
	if opts.JSON {
		encoded, err := output.JSON(hexdumpDocument{Filter: filter.String(), Length: len(encoded), Hex: hexed})
		if err != nil {
			return err
		}
		data = encoded
	} else {
		data = []byte(fmt.Sprintf("filter %s\nlength %d\nhex %s\n", filter.String(), len(encoded), hexed))
	}
	return writeResult(opts, stdout, data)
}
