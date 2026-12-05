package lists

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// feed is one list file built from open feeds that approximate the (non-public) AWS list.
type feed struct {
	File, Label string
	URLs        []string
}

// Feeds: AWSManagedRulesAmazonIpReputationList (3 lists) and AWSManagedRulesAnonymousIpList (Tor).
var Feeds = []feed{
	{"AWSManagedIPReputationList.txt", "AWSManagedIPReputationList (approx)", []string{
		"https://www.spamhaus.org/drop/drop_v4.json",
		"https://www.spamhaus.org/drop/drop_v6.json",
		"https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
		"https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
	}},
	{"AWSManagedReconnaissanceList.txt", "AWSManagedReconnaissanceList (approx)", []string{
		"https://feeds.dshield.org/block.txt",
		"https://cinsscore.com/list/ci-badguys.txt",
	}},
	{"AnonymousIPList.txt", "AnonymousIPList (approx, Tor)", []string{
		"https://check.torproject.org/torbulkexitlist",
	}},
}

const ddosList = "AWSManagedIPDDoSList.txt" // no public equivalent feed: comment only

// nonGlobal are the special-purpose ranges (Python ipaddress is_global): a feed entry inside one
// of them is dropped, so private/test traffic is never blocked.
var nonGlobal = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Normalize extracts the IPs/CIDRs of feed bodies (plain lists, Spamhaus JSON lines, DShield
// start/end/prefix rows), masks host bits, drops non-global and too broad (< /8, IPv6 < /16)
// networks, dedups and sorts (IPv4 first).
func Normalize(bodies ...[]byte) []netip.Prefix {
	set := map[netip.Prefix]bool{}
	for _, b := range bodies {
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			if p, ok := parseLine(strings.TrimSpace(sc.Text())); ok {
				set[p] = true
			}
		}
	}
	out := make([]netip.Prefix, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if a.Addr().Is4() != b.Addr().Is4() {
			if a.Addr().Is4() {
				return -1
			}
			return 1
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

func parseLine(l string) (netip.Prefix, bool) {
	if l == "" || l[0] == '#' || l[0] == ';' {
		return netip.Prefix{}, false
	}
	var cand string
	switch {
	case l[0] == '{': // Spamhaus: {"cidr":"1.2.3.0/24",...}
		var j struct{ Cidr string }
		if json.Unmarshal([]byte(l), &j) != nil {
			return netip.Prefix{}, false
		}
		cand = j.Cidr
	case strings.Contains(l, "\t"): // DShield: start end prefix ...
		f := strings.Split(l, "\t")
		a, err := netip.ParseAddr(f[0])
		if err != nil || !a.Is4() || len(f) < 3 {
			return netip.Prefix{}, false
		}
		cand = f[0] + "/" + strings.TrimSpace(f[2])
	default:
		cand = strings.Fields(l)[0]
	}
	p, err := netip.ParsePrefix(cand)
	if err != nil {
		a, err := netip.ParseAddr(cand)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	if p.Bits() < 8 || (p.Addr().Is6() && p.Bits() < 16) {
		return netip.Prefix{}, false
	}
	last := lastAddr(p)
	for _, n := range nonGlobal {
		if n.Contains(p.Addr()) && n.Contains(last) {
			return netip.Prefix{}, false
		}
	}
	return p, true
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// WriteList writes one list file: a comment header, then one IP (single host) or CIDR per line.
func WriteList(path, label string, nets []netip.Prefix, now time.Time) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s - generato %s - %d voci\n", label, now.UTC().Format("2006-01-02T15:04Z"), len(nets))
	for _, p := range nets {
		if p.IsSingleIP() {
			b.WriteString(p.Addr().String() + "\n")
		} else {
			b.WriteString(p.String() + "\n")
		}
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// HTTPFetcher downloads the feeds and writes the lists into outDir, progress to w. A failed
// download counts as an empty feed (warning): the 50 % guard of Update then keeps the old list.
func HTTPFetcher(w io.Writer) func(string) error {
	return func(out string) error {
		_, err := fetchAll(w, out, false)
		return err
	}
}

// Fetch writes into out only the lists whose feeds all downloaded: the others keep their
// current file (if any) and are counted in failed.
func Fetch(w io.Writer, out string) (failed int, err error) {
	return fetchAll(w, out, true)
}

func fetchAll(w io.Writer, out string, keepOnFail bool) (failed int, err error) {
	hc := &http.Client{Timeout: 60 * time.Second}
	for _, f := range Feeds {
		var bodies [][]byte
		ok := true
		for _, u := range f.URLs {
			b, err := download(hc, u)
			if err != nil {
				fmt.Fprintf(w, "WARN  download fallito: %s: %v\n", u, err)
				ok = false
			}
			bodies = append(bodies, b)
		}
		if !ok && keepOnFail {
			failed++
			fmt.Fprintf(w, "WARN  %-36s non aggiornata\n", f.File)
			continue
		}
		nets := Normalize(bodies...)
		if err := WriteList(filepath.Join(out, f.File), f.Label, nets, time.Now()); err != nil {
			return failed, err
		}
		fmt.Fprintf(w, "ok    %-36s %7d voci\n", f.File, len(nets))
	}
	if err := os.WriteFile(filepath.Join(out, ddosList), []byte("# AWSManagedIPDDoSList - nessun feed pubblico equivalente\n"), 0o644); err != nil {
		return failed, err
	}
	fmt.Fprintf(w, "ok    %s (vuoto)\n", ddosList)
	return failed, nil
}

var retryDelay = 2 * time.Second

func download(hc *http.Client, url string) (b []byte, err error) {
	for try := 0; try < 3; try++ {
		if try > 0 {
			time.Sleep(time.Duration(try) * retryDelay)
		}
		var resp *http.Response
		if resp, err = hc.Get(url); err != nil {
			continue
		}
		b, err = io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err == nil && resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if err == nil {
			return b, nil
		}
	}
	return nil, err
}
