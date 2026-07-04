package main

import (
	"context"
	"fmt"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip86"

	"torii/internal/config"
)

// wireManagement enables the NIP-86 relay management API, gated to members.
// torii is whitelist-only, so: allowpubkey adds a member, banpubkey removes one,
// listallowedpubkeys returns the members. Changes persist to config and apply
// live via the reload hook (same path as the dashboard's Settings).
func wireManagement(rl *khatru.Relay, configPath string, reload func() error) {
	rl.Info.AddSupportedNIP(86) // advertise the management API in NIP-11

	// Management mutates the member allowlist, so it's an owner-only surface — a
	// read-only member must not be able to add members or ban the owner (which,
	// with an implicit owner = first member, would hand over ownership).
	rl.ManagementAPI.OnAPICall = func(ctx context.Context, _ nip86.MethodParams) (bool, string) {
		pk, ok := khatru.GetAuthed(ctx)
		if !ok {
			return true, "restricted: authenticate to manage this relay"
		}
		nc, err := config.Load(configPath)
		if err != nil {
			return true, "restricted: could not verify ownership"
		}
		if !nc.IsOwner(pk) {
			return true, "restricted: management is limited to the relay owner"
		}
		return false, ""
	}

	rl.ManagementAPI.AllowPubKey = func(_ context.Context, pubkey nostr.PubKey, _ string) error {
		return mutateMembers(configPath, reload, func(ms []config.ResolvedMember) []config.ResolvedMember {
			for _, m := range ms {
				if m.Pubkey == pubkey {
					return ms // already a member
				}
			}
			return append(ms, config.ResolvedMember{Pubkey: pubkey, Ingest: true})
		})
	}

	rl.ManagementAPI.BanPubKey = func(_ context.Context, pubkey nostr.PubKey, _ string) error {
		return mutateMembers(configPath, reload, func(ms []config.ResolvedMember) []config.ResolvedMember {
			out := ms[:0]
			for _, m := range ms {
				if m.Pubkey != pubkey {
					out = append(out, m)
				}
			}
			return out
		})
	}

	rl.ManagementAPI.ListAllowedPubKeys = func(_ context.Context) ([]nip86.PubKeyReason, error) {
		nc, err := config.Load(configPath)
		if err != nil {
			return nil, err
		}
		out := make([]nip86.PubKeyReason, 0)
		for _, m := range nc.ResolvedMembers() {
			out = append(out, nip86.PubKeyReason{PubKey: m.Pubkey})
		}
		return out, nil
	}
}

// mutateMembers loads the config, applies fn to the member set, writes it back,
// and reloads it live.
func mutateMembers(configPath string, reload func() error, fn func([]config.ResolvedMember) []config.ResolvedMember) error {
	nc, err := config.Load(configPath)
	if err != nil {
		return err
	}
	updated := fn(append([]config.ResolvedMember(nil), nc.ResolvedMembers()...))
	nc.Members = make([]config.Member, 0, len(updated))
	for _, m := range updated {
		ing := m.Ingest
		nc.Members = append(nc.Members, config.Member{Pubkey: m.Pubkey.Hex(), Ingest: &ing})
	}
	if err := config.Save(nc, configPath); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	return reload()
}
