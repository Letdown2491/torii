package ingest

import (
	"fmt"

	"fiatjaf.com/nostr"
)

// EventCard is one row in a paginated inbox/outbox listing for the dashboard.
type EventCard struct {
	ID        string `json:"id"`
	Pubkey    string `json:"pubkey"`
	Kind      int    `json:"kind"`
	Content   string `json:"content"`
	At        int64  `json:"at"`
	Delivered string `json:"delivered,omitempty"` // outbox only: "ok/total" when a blast record exists
}

// EventPage returns one newest-first page of a member's own view, older than
// `before` (0 = from newest). view "inbox" is events that tag them; anything else
// is their outbox — their own authored events (the archive). The second return is
// the cursor for the next page (0 when exhausted). Self-scoped by construction:
// the filter pins either authors==member or #p==member.
func (e *Engine) EventPage(member nostr.PubKey, view string, before int64, limit int) ([]EventCard, int64) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	filter := nostr.Filter{Limit: limit}
	if before > 0 {
		filter.Until = nostr.Timestamp(before)
	}

	inbox := view == "inbox"
	if inbox {
		filter.Tags = nostr.TagMap{"p": []string{member.Hex()}}
		filter.Kinds = inboxKinds
	} else {
		filter.Authors = []nostr.PubKey{member}
	}

	var delivered map[string]string
	if !inbox {
		delivered = e.blastStatus() // annotate the archive with fan-out results
	}

	out := make([]EventCard, 0, limit)
	var oldest int64
	for ev := range e.store.QueryEvents(filter, limit) {
		c := ev.Content
		if r := []rune(c); len(r) > 400 {
			c = string(r[:400])
		}
		card := EventCard{
			ID: ev.ID.Hex(), Pubkey: ev.PubKey.Hex(), Kind: int(ev.Kind),
			Content: c, At: int64(ev.CreatedAt),
		}
		if delivered != nil {
			card.Delivered = delivered[card.ID]
		}
		out = append(out, card)
		oldest = int64(ev.CreatedAt)
	}

	next := int64(0)
	if len(out) == limit && oldest > 0 {
		next = oldest - 1
	}
	return out, next
}

// blastStatus maps recently-blasted event ids to their "ok/total" delivery.
func (e *Engine) blastStatus() map[string]string {
	recs := e.BlastRecords()
	m := make(map[string]string, len(recs))
	for _, b := range recs {
		m[b.ID] = fmt.Sprintf("%d/%d", b.OK, b.OK+b.Failed)
	}
	return m
}
