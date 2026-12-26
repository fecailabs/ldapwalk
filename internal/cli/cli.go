package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/fecailabs/ldapwalk/internal/search"
)

const Version = "0.1.0"

type Options struct {
	Mode     string
	Host     string
	Port     int
	Base     string
	Filter   string
	BindDN   string
	Password string
	Limit    int
	Timeout  int
	Attr     string
	Value    string
	Payload  string
	JSON     bool
	Quiet    bool
	NoColor  bool
	Output   string
}

const usage = `usage: ldapwalk <mode> [flags]

modes:
  rootdse   read the root DSE (naming contexts, vendor, supported versions)
  walk      enumerate entries under a base DN
  probe     send a filter injection corpus and diff results against the baseline
  escape    render a value in RFC 4515 escaped form
  hexdump   print the BER encoding of an encoded filter

flags:
  --host H     LDAP server host
  --port N     LDAP server port (default 389)
  -b DN        base DN for search
  -f FILTER    RFC 4515 filter string (default "(objectClass=*)")
  -D DN        bind DN, empty for anonymous bind
  -w PASS      bind password
  -l N         entry size limit
  -t SECONDS   operation timeout (default 5)
  -a ATTR      attribute for probe mode
  -v VALUE     value for probe mode
  -p VALUE     payload for escape mode
  --json       emit JSON
  -o FILE      write output to file
  -q           suppress the banner
  -nc          disable colored banner
  -version     print version and exit`

func Parse(args []string) (Options, error) {
	if len(args) == 0 {
		return Options{}, fmt.Errorf("missing mode\n%s", usage)
	}
	opts := Options{Mode: args[0], Port: 389, Timeout: 5, Filter: "(objectClass=*)"}
	if opts.Mode == "-version" || opts.Mode == "--version" {
		return Options{Mode: "version"}, nil
	}
	fs := flag.NewFlagSet("ldapwalk", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.Host, "host", "", "LDAP server host")
	fs.IntVar(&opts.Port, "port", 389, "LDAP server port")
	fs.StringVar(&opts.Base, "b", "", "base DN for search")
	fs.StringVar(&opts.Filter, "f", "(objectClass=*)", "filter string")
	fs.StringVar(&opts.BindDN, "D", "", "bind DN")
	fs.StringVar(&opts.Password, "w", "", "bind password")
	fs.IntVar(&opts.Limit, "l", 0, "entry size limit")
	fs.IntVar(&opts.Timeout, "t", 5, "operation timeout in seconds")
	fs.StringVar(&opts.Attr, "a", "", "attribute for probe mode")
	fs.StringVar(&opts.Value, "v", "", "value for probe mode")
	fs.StringVar(&opts.Payload, "p", "", "payload for escape mode")
	fs.BoolVar(&opts.JSON, "json", false, "emit JSON")
	fs.BoolVar(&opts.Quiet, "q", false, "suppress the banner")
	fs.BoolVar(&opts.NoColor, "nc", false, "disable colored banner")
	fs.StringVar(&opts.Output, "o", "", "write output to file")
	if err := fs.Parse(args[1:]); err != nil {
		return Options{}, fmt.Errorf("bad flags\n%s", usage)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if err := validateMode(opts, set); err != nil {
		return Options{}, err
	}
	return opts, nil
}

func validateMode(opts Options, set map[string]bool) error {
	switch opts.Mode {
	case "rootdse":
		return require(set, "host")
	case "walk":
		if err := require(set, "host", "b"); err != nil {
			return err
		}
	case "probe":
		if err := require(set, "host", "b", "a", "v"); err != nil {
			return err
		}
		if !search.ValidAttribute(opts.Attr) {
			return fmt.Errorf("probe: %q is not a valid attribute name", opts.Attr)
		}
	case "escape":
		return require(set, "p")
	case "hexdump":
		return require(set, "f")
	default:
		return fmt.Errorf("unknown mode %q\n%s", opts.Mode, usage)
	}
	return nil
}

func require(set map[string]bool, names ...string) error {
	for _, name := range names {
		if !set[name] {
			return fmt.Errorf("missing required flag -%s", name)
		}
	}
	return nil
}
