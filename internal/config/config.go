// Package config loads and validates torii's TOML configuration.
package config

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/BurntSushi/toml"

	"torii/internal/netx"
)

// Config is the fully-parsed relay configuration.
type Config struct {
	ListenAddr    string `toml:"listen_addr"`     // default 127.0.0.1:3334 (private: localhost)
	DataDir       string `toml:"data_dir"`        // where the LMDB store lives
	ServiceURL    string `toml:"service_url"`     // public wss:// URL, used for NIP-42 challenges
	MaxQueryLimit int    `toml:"max_query_limit"` // cap on events returned per REQ
	MapSizeGB     int    `toml:"map_size_gb"`     // LMDB max map size (must exceed on-disk size)

	// TrustedProxies lists the reverse proxies (IPs or CIDRs) whose
	// X-Forwarded-For torii will believe. Empty (the default) means a directly
	// exposed relay: XFF is ignored entirely so a client can't spoof its source
	// IP past the per-IP rate limits. Set this to your Caddy/nginx address when
	// running a public instance behind a proxy. Restart to apply.
	TrustedProxies []string `toml:"trusted_proxies"`

	// MaxConnsPerIP caps concurrent websocket connections from one client IP, a
	// defense against anonymous connection floods on a public instance (this is
	// INBOUND clients connecting to torii; it does not touch torii's own outbound
	// outbox/aggregator pool). Unset (0) applies the default of 32 -- generous for a
	// household of devices, since loopback and trusted-proxy sources are never capped
	// (localhost, Tor, an onion, or a proxy that didn't forward XFF all aggregate
	// many real clients). Set a NEGATIVE value to disable the cap entirely. Restart
	// to apply.
	MaxConnsPerIP int `toml:"max_conns_per_ip"`

	RelayInfo RelayInfo `toml:"relay_info"`
	Members   []Member  `toml:"members"`
	Retention Retention `toml:"retention"`
	Tor       Tor       `toml:"tor"`
	Discovery Discovery `toml:"discovery"`
	Ingest    Ingest    `toml:"ingest"`
	Dashboard Dashboard `toml:"dashboard"`

	members  []ResolvedMember // resolved from Members during Load
	owner    nostr.PubKey     // resolved relay owner (dashboard.owner, else first member)
	hasOwner bool
	trusted  []netip.Prefix // parsed TrustedProxies
}

// Dashboard configures the built-in operational dashboard. Access is gated by
// nostr identity (NIP-07 sign-in), not a shared secret: the owner gets full
// control, other members are read-only, and everyone else is rejected. Until the
// first member exists the dashboard is open so you can bootstrap.
type Dashboard struct {
	Owner string `toml:"owner"` // relay owner npub/hex; blank = the first member
	// ListenAddr binds the dashboard to its own address, keeping the control
	// plane off the public relay port. Blank (default) serves the dashboard on
	// the relay port. On a public instance, set this to a private interface
	// (e.g. "127.0.0.1:3335" reached over SSH/Tailscale) so the relay is public
	// but the login/settings surface is not. /healthz stays on the relay port
	// regardless. Restart to apply.
	ListenAddr string `toml:"listen_addr"`
}

// RelayInfo populates the NIP-11 document.
type RelayInfo struct {
	Name        string `toml:"name"`
	Description string `toml:"description"`
	Icon        string `toml:"icon"`
	Contact     string `toml:"contact"`
}

// Member is a trusted npub allowed to read via NIP-42 AUTH.
type Member struct {
	Pubkey string `toml:"pubkey"` // npub1... or 64-char hex
	Ingest *bool  `toml:"ingest"` // drive ingestion from this member's follow graph (default true)
}

// ResolvedMember is a Member with its pubkey decoded to bytes.
type ResolvedMember struct {
	Pubkey nostr.PubKey
	Ingest bool
}

// Retention bounds storage growth via kind-tiered age windows plus a global cap.
// Only regular kinds are age-pruned; replaceable/addressable kinds are naturally
// bounded (one current version per coordinate) and always kept.
type Retention struct {
	DefaultDays       int             `toml:"default_days"`        // fallback window for regular kinds not in a tier
	GlobalMaxGB       int             `toml:"global_max_gb"`       // 0 = no cap
	GCIntervalMinutes int             `toml:"gc_interval_minutes"` // how often the prune job runs
	Tiers             []RetentionTier `toml:"tiers"`
	KeepForever       []int           `toml:"keep_forever"` // regular kinds never age-pruned (pinned)
}

// RetentionTier assigns a retention window (in days) to a set of kinds.
type RetentionTier struct {
	Days  int   `toml:"days"`
	Kinds []int `toml:"kinds"`
}

// Retention tier kind-groups — the single source of truth for which kinds fall
// in each tier, shared by Default() below and the dashboard's settings form so
// the two can't silently diverge.
var (
	TierNotes = []int{1, 6, 16, 1111, 7, 9735}         // notes, reposts, comments, reactions, zaps
	TierMedia = []int{20, 21, 22, 34235, 34236}        // pictures, videos
	TierLong  = []int{9802, 1337, 30023, 30818, 30402} // highlights, code, articles, wiki, classifieds
)

// defaultRetentionTiers: high-volume 30d, media 90d, long-form/regular 365d.
var defaultRetentionTiers = []RetentionTier{
	{Days: 30, Kinds: TierNotes},
	{Days: 90, Kinds: TierMedia},
	{Days: 365, Kinds: TierLong},
}

// Tor routes outbound source-relay connections through a SOCKS5 proxy.
type Tor struct {
	Enabled   bool   `toml:"enabled"`
	Socks5    string `toml:"socks5"`
	OnionFile string `toml:"onion_file"` // path to the hidden-service hostname file, to display the .onion
}

// Discovery overrides the "phone book" relays used to look up kind:0/3/10002
// (profiles, follow lists, relay lists). Empty = use the SDK's sensible defaults.
// These are only consulted to discover where authors publish; feed events are
// ingested from each author's own write relays, not from these.
type Discovery struct {
	Relays []string `toml:"relays"`
}

// Ingest controls what the aggregator pulls and how often it re-resolves the graph.
type Ingest struct {
	Kinds                []int `toml:"kinds"`                  // event kinds to aggregate; empty = DefaultIngestKinds
	RefreshMinutes       int   `toml:"refresh_minutes"`        // follow-graph re-resolve interval
	InitialLookbackHours int   `toml:"initial_lookback_hours"` // first-paint history window for live subs
	BackfillPageSize     int   `toml:"backfill_page_size"`     // events per historical page, per relay
	BackfillMaxPages     int   `toml:"backfill_max_pages"`     // max pages to walk back, per relay
	NegentropySync       bool  `toml:"negentropy_sync"`        // NIP-77 gap-fill against capable relays
	ReconcileHours       int   `toml:"reconcile_hours"`        // negentropy reconcile interval
	MaxAuthorsPerReq     int   `toml:"max_authors_per_req"`    // split big per-relay author batches so queries aren't capped-thin
	AvoidDeadRelays      bool  `toml:"avoid_dead_relays"`      // stop routing to relays that have proven to deliver ~nothing
	WoTInbox             *bool `toml:"wot_inbox"`              // filter the inbox to your web of trust (degree<=2); nil = on (default), false = off
	ThreadCompletion     *bool `toml:"thread_completion"`      // backfill full reply subtrees for conversations you're in; nil = on
	CommentBackfill      *bool `toml:"comment_backfill"`       // backfill and keep comments on your own articles; nil = on
}

// DefaultIngestKinds is the "content feed" set: infrastructure kinds
// (profiles, follow lists, relay lists) plus browsable content, including
// reactions and zaps so engagement counts on follows' notes aren't zero.
var DefaultIngestKinds = []int{
	0, 3, 10002, // infra: profiles, follow lists, relay lists
	1,     // short text notes
	6, 16, // reposts / generic reposts
	1111,    // comments
	7, 9735, // reactions, zaps (so engagement counts on follows' notes aren't zero)
	20,                   // pictures
	21, 22, 34235, 34236, // videos (incl. addressable)
	9802,  // highlights
	1337,  // code snippets
	30023, // long-form articles
	30818, // wiki
	30402, // classifieds
}

// ContentListKinds are the NIP-51 lists/sets that collect content a member curates
// and wants to keep: pins (10001), bookmarks (10003), and the note-collecting sets
// (30001 legacy lists, 30003 bookmark sets, 30004 curation sets, 30005 video
// curation sets). torii both hydrates the items these reference (so a torii-only
// client can render them) and exempts those items from retention pruning. Mute
// lists (10000) are deliberately excluded (their refs are content to hide, not
// keep), as are lists that carry no note references (relay/interest/emoji/follow).
var ContentListKinds = []nostr.Kind{10001, 10003, 30001, 30003, 30004, 30005, 30006}

// Default returns a Config with sane defaults for a private, single-box relay.
func Default() *Config {
	return &Config{
		ListenAddr:    "127.0.0.1:3334",
		DataDir:       "./data",
		MaxQueryLimit: 500,
		MapSizeGB:     10,
		RelayInfo: RelayInfo{
			Name:        "torii",
			Description: "private outbox aggregator",
		},
		Retention: Retention{
			DefaultDays:       90,
			GlobalMaxGB:       10,
			GCIntervalMinutes: 60,
			Tiers:             defaultRetentionTiers,
		},
		Tor: Tor{Socks5: "127.0.0.1:9050"},
		Ingest: Ingest{
			RefreshMinutes:       15,
			InitialLookbackHours: 6,
			BackfillPageSize:     200,
			BackfillMaxPages:     20,
			NegentropySync:       true,
			ReconcileHours:       3,
			MaxAuthorsPerReq:     50,
			AvoidDeadRelays:      true,
		},
	}
}

// Load reads and validates the TOML config at path.
func Load(path string) (*Config, error) {
	// A Docker bind-mount of a config file that doesn't exist yet creates an empty
	// directory at the mount point; give that a clear message instead of a cryptic
	// "is a directory" decode error.
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return nil, fmt.Errorf("config path %s is a directory, not a file "+
			"(if using Docker, create the config first: cp config.docker.toml.example config.docker.toml)", path)
	}
	c := Default()
	if _, err := toml.DecodeFile(path, c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if err := c.resolve(); err != nil {
		return nil, err
	}
	return c, nil
}

// Save writes the config back to path as TOML, atomically (temp file + rename)
// so a crash mid-write can't truncate the live config. Settings edited from the
// dashboard are persisted this way. Note: this rewrites the file and drops any
// hand-authored comments/ordering — the running config is the source of truth.
func Save(c *Config, path string) error {
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(c); err != nil {
		return err
	}

	// Prefer atomic temp+rename. But fall back to an in-place write when that
	// can't work — under Docker the config is a bind-mounted file whose directory
	// is root-owned (torii can't create a sibling temp) and which can't be renamed
	// over anyway. The file itself is writable, so in-place succeeds there. The
	// fallback isn't crash-atomic (a crash mid-write could truncate the config),
	// but it's a small file written on an explicit, rare user action.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err == nil {
		if err := os.Rename(tmp, path); err == nil {
			return nil
		}
		os.Remove(tmp)
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// ParsePubKey decodes an npub or 64-char hex pubkey, for validating input before
// it's persisted. Exported so callers can reject a bad key before Save.
func ParsePubKey(s string) (nostr.PubKey, error) { return parsePubKey(s) }

// defaultMaxConnsPerIP is the inbound per-client-IP websocket cap applied when
// unset. Generous for a household of devices on one IP (loopback/Tor/proxy sources
// are exempt), while bounding a direct-IP connection flood to a trivial footprint.
const defaultMaxConnsPerIP = 32

func clampMax(v *int, max int) {
	if *v > max {
		*v = max
	}
}

// addrsOverlap reports whether two listen addresses would contend for the same
// socket: same port, and either the same host or one side binding a wildcard
// (empty / 0.0.0.0 / ::). Catches "0.0.0.0:3334" vs "127.0.0.1:3334" at config
// load instead of leaving it to a runtime bind race or a mis-routed health probe.
func addrsOverlap(a, b string) bool {
	ah, ap, err1 := net.SplitHostPort(a)
	bh, bp, err2 := net.SplitHostPort(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	if ap != bp {
		return false
	}
	wild := func(h string) bool { return h == "" || h == "0.0.0.0" || h == "::" }
	return ah == bh || wild(ah) || wild(bh)
}

func (c *Config) resolve() error {
	if c.MaxQueryLimit <= 0 {
		c.MaxQueryLimit = 500
	}
	if c.MapSizeGB <= 0 {
		c.MapSizeGB = 10
	}
	// The LMDB map must sit comfortably above the retention high-water cap, or the
	// store hits MDB_MAP_FULL (a hard wall) before the retention backstop gets a
	// chance to prune, and ingestion silently stops. Give it 50% headroom.
	if want := c.Retention.GlobalMaxGB + c.Retention.GlobalMaxGB/2; c.Retention.GlobalMaxGB > 0 && c.MapSizeGB < want {
		log.Printf("config: raising map_size_gb from %d to %d for headroom above global_max_gb=%d "+
			"(the LMDB map must exceed the retention cap or writes hit MDB_MAP_FULL)", c.MapSizeGB, want, c.Retention.GlobalMaxGB)
		c.MapSizeGB = want
	}
	clampMax(&c.MapSizeGB, 1_000_000) // sanity backstop against int64 overflow in MapSize()
	if len(c.Ingest.Kinds) == 0 {
		c.Ingest.Kinds = append([]int(nil), DefaultIngestKinds...)
	}
	if c.Ingest.RefreshMinutes <= 0 {
		c.Ingest.RefreshMinutes = 15
	}
	if c.Ingest.InitialLookbackHours <= 0 {
		c.Ingest.InitialLookbackHours = 6
	}
	if c.Ingest.BackfillPageSize <= 0 {
		c.Ingest.BackfillPageSize = 200
	}
	if c.Ingest.BackfillMaxPages <= 0 {
		c.Ingest.BackfillMaxPages = 20
	}
	if c.Ingest.ReconcileHours <= 0 {
		c.Ingest.ReconcileHours = 3
	}
	if c.Ingest.MaxAuthorsPerReq <= 0 {
		c.Ingest.MaxAuthorsPerReq = 50
	}
	if c.Retention.DefaultDays <= 0 {
		c.Retention.DefaultDays = 90
	}
	if c.Retention.GCIntervalMinutes <= 0 {
		c.Retention.GCIntervalMinutes = 60
	}
	if c.Retention.GlobalMaxGB < 0 {
		c.Retention.GlobalMaxGB = 0
	}
	switch {
	case c.MaxConnsPerIP < 0:
		c.MaxConnsPerIP = 0 // explicit opt-out: ConnLimiter treats <=0 as disabled
	case c.MaxConnsPerIP == 0:
		c.MaxConnsPerIP = defaultMaxConnsPerIP // unset: harden with a sane default
	}
	clampMax(&c.MaxConnsPerIP, 100000)
	if c.Dashboard.ListenAddr != "" && addrsOverlap(c.Dashboard.ListenAddr, c.ListenAddr) {
		return fmt.Errorf("dashboard.listen_addr %q overlaps listen_addr %q; bind them to distinct host:port",
			c.Dashboard.ListenAddr, c.ListenAddr)
	}
	// Upper bounds: keep runaway values (or a Duration overflow that would panic
	// NewTicker) out of the tickers and fan-out loops.
	clampMax(&c.Ingest.RefreshMinutes, 1440)
	clampMax(&c.Ingest.InitialLookbackHours, 8760)
	clampMax(&c.Ingest.BackfillPageSize, 1000)
	clampMax(&c.Ingest.BackfillMaxPages, 5000)
	clampMax(&c.Ingest.ReconcileHours, 720)
	clampMax(&c.Ingest.MaxAuthorsPerReq, 500)
	clampMax(&c.Retention.DefaultDays, 36500)
	clampMax(&c.Retention.GCIntervalMinutes, 10080)
	clampMax(&c.Retention.GlobalMaxGB, 1_000_000)
	if len(c.Retention.Tiers) == 0 {
		c.Retention.Tiers = defaultRetentionTiers
	}
	// Sanitize each tier window: a 0/negative Days would make the prune cutoff "now"
	// (or the future) and wipe every event of that tier's kinds. A cleared dashboard
	// field posts 0, so this guard turns that into "use the default window" rather
	// than data loss. Pin a kind via keep_forever to actually keep it forever.
	for i := range c.Retention.Tiers {
		if c.Retention.Tiers[i].Days <= 0 {
			c.Retention.Tiers[i].Days = c.Retention.DefaultDays
		}
		clampMax(&c.Retention.Tiers[i].Days, 36500)
	}
	for _, raw := range c.TrustedProxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := netx.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("trusted_proxies: invalid entry %q", raw)
		}
		c.trusted = append(c.trusted, p)
	}
	seen := make(map[nostr.PubKey]bool, len(c.Members))
	for _, m := range c.Members {
		pk, err := parsePubKey(m.Pubkey)
		if err != nil {
			return fmt.Errorf("member %q: %w", m.Pubkey, err)
		}
		if seen[pk] {
			continue
		}
		seen[pk] = true
		ingest := true
		if m.Ingest != nil {
			ingest = *m.Ingest
		}
		c.members = append(c.members, ResolvedMember{Pubkey: pk, Ingest: ingest})
	}

	// Resolve the relay owner: an explicit dashboard.owner wins; otherwise the
	// first member becomes owner the moment the allowlist is non-empty.
	if c.Dashboard.Owner != "" {
		pk, err := parsePubKey(c.Dashboard.Owner)
		if err != nil {
			return fmt.Errorf("dashboard owner %q: %w", c.Dashboard.Owner, err)
		}
		c.owner, c.hasOwner = pk, true
	} else if len(c.members) > 0 {
		c.owner, c.hasOwner = c.members[0].Pubkey, true
	}
	return nil
}

// OwnerPubkey returns the relay owner and whether one is set. The owner is the
// explicit dashboard.owner if given, else the first member. No owner means no
// members yet — the dashboard is open for bootstrap.
func (c *Config) OwnerPubkey() (nostr.PubKey, bool) { return c.owner, c.hasOwner }

// IsOwner reports whether pk is the relay owner.
func (c *Config) IsOwner(pk nostr.PubKey) bool { return c.hasOwner && pk == c.owner }

// IsMember reports whether pk is on the read allowlist.
func (c *Config) IsMember(pk nostr.PubKey) bool {
	for _, m := range c.members {
		if m.Pubkey == pk {
			return true
		}
	}
	return false
}

// DashboardGated reports whether dashboard access requires nostr sign-in. Until
// the first member exists it's open for bootstrap.
func (c *Config) DashboardGated() bool { return len(c.members) > 0 }

// MapSize returns the configured LMDB map size in bytes.
func (c *Config) MapSize() int64 { return int64(c.MapSizeGB) << 30 }

// WoTInboxEnabled reports whether the web-of-trust inbox filter is on. It defaults
// on: an unset wot_inbox (nil) enables it; set wot_inbox = false to turn it off.
func (c *Config) WoTInboxEnabled() bool {
	return c.Ingest.WoTInbox == nil || *c.Ingest.WoTInbox
}

// ThreadCompletionEnabled reports whether reply-subtree backfill is on (default on).
func (c *Config) ThreadCompletionEnabled() bool {
	return c.Ingest.ThreadCompletion == nil || *c.Ingest.ThreadCompletion
}

// CommentBackfillEnabled reports whether comment backfill on your own addressable
// content is on (default on).
func (c *Config) CommentBackfillEnabled() bool {
	return c.Ingest.CommentBackfill == nil || *c.Ingest.CommentBackfill
}

// TrustedProxyPrefixes returns the parsed reverse-proxy prefixes whose
// X-Forwarded-For torii will trust for client-IP extraction. Empty = trust none.
func (c *Config) TrustedProxyPrefixes() []netip.Prefix { return c.trusted }

// RetentionWindows maps each regular ingest kind to its retention window in days.
// Replaceable/addressable kinds are omitted (never age-pruned).
func (c *Config) RetentionWindows() map[nostr.Kind]int {
	pinned := make(map[nostr.Kind]bool, len(c.Retention.KeepForever))
	for _, k := range c.Retention.KeepForever {
		pinned[nostr.Kind(k)] = true
	}
	m := make(map[nostr.Kind]int)
	for _, t := range c.Retention.Tiers {
		for _, k := range t.Kinds {
			kk := nostr.Kind(k)
			if kk.IsRegular() && !pinned[kk] {
				m[kk] = t.Days
			}
		}
	}
	for _, k := range c.Ingest.Kinds {
		kk := nostr.Kind(k)
		if kk.IsRegular() && !pinned[kk] {
			if _, ok := m[kk]; !ok {
				m[kk] = c.Retention.DefaultDays
			}
		}
	}
	return m
}

// MaxRetentionDays is the largest configured window; backfill goes no deeper.
func (c *Config) MaxRetentionDays() int {
	max := c.Retention.DefaultDays
	for _, t := range c.Retention.Tiers {
		if t.Days > max {
			max = t.Days
		}
	}
	return max
}

// GlobalMaxBytes returns the global size cap in bytes (0 = uncapped).
func (c *Config) GlobalMaxBytes() int64 { return int64(c.Retention.GlobalMaxGB) << 30 }

// IngestKinds returns the configured ingest kinds as nostr.Kind values.
func (c *Config) IngestKinds() []nostr.Kind {
	ks := make([]nostr.Kind, len(c.Ingest.Kinds))
	for i, k := range c.Ingest.Kinds {
		ks[i] = nostr.Kind(k)
	}
	return ks
}

// ResolvedMembers returns the decoded member list.
func (c *Config) ResolvedMembers() []ResolvedMember { return c.members }

// AllowedReaders is the set of pubkeys permitted to read via NIP-42 AUTH.
func (c *Config) AllowedReaders() map[nostr.PubKey]bool {
	m := make(map[nostr.PubKey]bool, len(c.members))
	for _, rm := range c.members {
		m[rm.Pubkey] = true
	}
	return m
}

// IngestPubkeys returns members whose follow graph should drive ingestion.
func (c *Config) IngestPubkeys() []nostr.PubKey {
	out := make([]nostr.PubKey, 0, len(c.members))
	for _, rm := range c.members {
		if rm.Ingest {
			out = append(out, rm.Pubkey)
		}
	}
	return out
}

func parsePubKey(s string) (nostr.PubKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nostr.PubKey{}, fmt.Errorf("empty pubkey")
	}
	if strings.HasPrefix(s, "npub1") {
		_, v, err := nip19.Decode(s)
		if err != nil {
			return nostr.PubKey{}, err
		}
		pk, ok := v.(nostr.PubKey)
		if !ok {
			return nostr.PubKey{}, fmt.Errorf("expected npub, decoded %T", v)
		}
		return pk, nil
	}
	return nostr.PubKeyFromHex(s)
}
