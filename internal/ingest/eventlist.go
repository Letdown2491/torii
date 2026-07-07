package ingest

import (
	"fmt"

	"fiatjaf.com/nostr"
)

// EventCard is one row in a paginated inbox/outbox listing for the dashboard.
type EventCard struct {
	ID        string       `json:"id"`
	Pubkey    string       `json:"pubkey"`
	Kind      int          `json:"kind"`
	Content   string       `json:"content"`
	At        int64        `json:"at"`
	Delivered string       `json:"delivered,omitempty"` // outbox only: "ok/total" when a blast record exists
	Delivery  []BlastRelay `json:"delivery,omitempty"`  // outbox only: per-relay accept/fail for the drill-down
}

// EventPage returns one newest-first page of a member's own view, older than
// `before` (0 = from newest). view "inbox" is events that tag them; anything else
// is their outbox — their own authored events (the archive). The second return is
// the cursor for the next page (0 when exhausted). Self-scoped by construction:
// the filter pins either authors==member or #p==member.
func (e *Engine) EventPage(member nostr.PubKey, view string, before int64, limit int, wotOnly, hiddenOnly bool) ([]EventCard, int64) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	filter := nostr.Filter{Limit: limit}
	if before > 0 {
		filter.Until = nostr.Timestamp(before)
	}

	inbox := view == "inbox"
	wotOn := inbox && e.conf().WoTInboxEnabled()
	applyWoT := wotOn && wotOnly && !hiddenOnly // normal filtering; the review mode inverts it below
	var wotFollows map[nostr.PubKey]struct{}
	var ts *trustSet
	wotFilter := e.wotFor(member)
	if wotOn {
		e.followMu.RLock()
		wotFollows = e.follows[member]
		e.followMu.RUnlock()
		ts = e.trustFor(member)
	}
	if inbox {
		filter.Tags = nostr.TagMap{"p": []string{member.Hex()}}
		filter.Kinds = inboxKinds
	} else {
		filter.Authors = []nostr.PubKey{member}
	}

	var blasts map[string]BlastRecord
	if !inbox {
		blasts = e.blastsByID(member) // annotate the archive with fan-out results
	}

	memberHex := member.Hex()
	out := make([]EventCard, 0, limit)
	var oldest int64
	scanned := 0
	for ev := range e.store.QueryEvents(filter, limit) {
		scanned++
		oldest = int64(ev.CreatedAt) // cursor advances even for rows we filter out
		if inbox {
			if e.dismissedBy(memberHex, ev.ID.Hex()) {
				continue // hidden from this member's inbox
			}
			if hiddenOnly {
				// Review mode: keep ONLY the WoT-filtered, undecided items. A direct
				// reply to the member's own note is shown (not held), so it isn't a
				// review candidate.
				if !wotOn || !wotFiltered(member, ev.PubKey, wotFollows, wotFilter, ts) || e.repliesToOwnNote(member, &ev) {
					continue
				}
			} else if applyWoT && e.inboxSuppressed(member, &ev, wotFollows, wotFilter, ts) {
				continue // outside the member's web of trust (and not a reply to your note)
			}
		} else if ev.Kind == 5 {
			continue // deletion tombstones aren't archive content
		}
		c := ev.Content
		if r := []rune(c); len(r) > 400 {
			c = string(r[:400])
		}
		card := EventCard{
			ID: ev.ID.Hex(), Pubkey: ev.PubKey.Hex(), Kind: int(ev.Kind),
			Content: c, At: int64(ev.CreatedAt),
		}
		if rec, ok := blasts[card.ID]; ok {
			card.Delivered = fmt.Sprintf("%d/%d", rec.OK, rec.OK+rec.Failed)
			card.Delivery = rec.Relays
		}
		out = append(out, card)
	}

	next := int64(0)
	if scanned == limit && oldest > 0 { // a full page from the store — more may follow
		next = oldest - 1
	}
	return out, next
}

// blastsByID maps a member's recently-blasted event ids to their full blast
// record (per-relay outcomes), for annotating that member's own archive.
func (e *Engine) blastsByID(member nostr.PubKey) map[string]BlastRecord {
	recs := e.BlastRecordsFor(member)
	m := make(map[string]BlastRecord, len(recs))
	for _, b := range recs {
		m[b.ID] = b
	}
	return m
}
