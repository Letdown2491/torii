// Package config loads and validates torii's TOML configuration.
package config

import (
	"fmt"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/BurntSushi/toml"
)

// Config is the fully-parsed relay configuration.
type Config struct {
	ListenAddr    string `toml:"listen_addr"`     // default 127.0.0.1:3334 (private: localhost)
	DataDir       string `toml:"data_dir"`        // where the LMDB store lives
	ServiceURL    string `toml:"service_url"`     // public wss:// URL, used for NIP-42 challenges
	MaxQueryLimit int    `toml:"max_query_limit"` // cap on events returned per REQ
	MapSizeGB     int    `toml:"map_size_gb"`     // LMDB max map size (must exceed on-disk size)

	RelayInfo RelayInfo `toml:"relay_info"`
	Members   []Member  `toml:"members"`
	Retention Retention `toml:"retention"`
	Tor       Tor       `toml:"tor"`
	WoT       WoT       `toml:"wot"`
	Discovery Discovery `toml:"discovery"`
	Ingest    Ingest    `toml:"ingest"`

	members []ResolvedMember // resolved from Members during Load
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

// Retention bounds storage growth (enforced in Phase 3).
type Retention struct {
	DefaultDays int `toml:"default_days"`
	GlobalMaxGB int `toml:"global_max_gb"`
}

// Tor routes outbound source-relay connections through a SOCKS5 proxy (Phase 6).
type Tor struct {
	Enabled bool   `toml:"enabled"`
	Socks5  string `toml:"socks5"`
}

// WoT gates peripheral/discovery ingestion by web-of-trust distance (Phase 8).
type WoT struct {
	Enabled bool `toml:"enabled"`
	MaxHops int  `toml:"max_hops"`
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
}

// DefaultIngestKinds is the "content feed" set: infrastructure kinds
// (profiles, follow lists, relay lists) plus browsable content. Reactions and
// zaps are intentionally excluded by default; add them to [ingest].kinds to opt in.
var DefaultIngestKinds = []int{
	0, 3, 10002, // infra: profiles, follow lists, relay lists
	1,                    // short text notes
	6, 16,                // reposts / generic reposts
	1111,                 // comments
	20,                   // pictures
	21, 22, 34235, 34236, // videos (incl. addressable)
	9802,  // highlights
	1337,  // code snippets
	30023, // long-form articles
	30818, // wiki
	30402, // classifieds
}

// Default returns a Config with sane defaults for a private, single-box relay.
func Default() *Config {
	return &Config{
		ListenAddr:    "127.0.0.1:3334",
		DataDir:       "./data",
		MaxQueryLimit: 500,
		MapSizeGB:     10,
		RelayInfo: RelayInfo{
			Name:        "torii",
			Description: "private outbox aggregator (not a public relay)",
		},
		Retention: Retention{DefaultDays: 60, GlobalMaxGB: 10},
		Tor:       Tor{Socks5: "127.0.0.1:9050"},
		WoT:       WoT{MaxHops: 1},
		Ingest:    Ingest{RefreshMinutes: 15, InitialLookbackHours: 6},
	}
}

// Load reads and validates the TOML config at path.
func Load(path string) (*Config, error) {
	c := Default()
	if _, err := toml.DecodeFile(path, c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if err := c.resolve(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) resolve() error {
	if c.MaxQueryLimit <= 0 {
		c.MaxQueryLimit = 500
	}
	if c.MapSizeGB <= 0 {
		c.MapSizeGB = 10
	}
	if len(c.Ingest.Kinds) == 0 {
		c.Ingest.Kinds = append([]int(nil), DefaultIngestKinds...)
	}
	if c.Ingest.RefreshMinutes <= 0 {
		c.Ingest.RefreshMinutes = 15
	}
	if c.Ingest.InitialLookbackHours <= 0 {
		c.Ingest.InitialLookbackHours = 6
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
	return nil
}

// MapSize returns the configured LMDB map size in bytes.
func (c *Config) MapSize() int64 { return int64(c.MapSizeGB) << 30 }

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
