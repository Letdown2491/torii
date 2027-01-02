//! NIP-50 search: the words an event is found by, and what a `search`
//! string asks for.
//!
//! Only notes (1), comments (1111), long-form articles (30023, with their
//! title and summary) and profiles (0: name, display name, NIP-05 and about)
//! are indexed. Text is split into words at anything that isn't a letter or
//! a digit, and lowercased. Links, `nostr:` references, bech32 keys and ids,
//! and long hex strings are left out: nobody searches for them, and they
//! would fill the index with words found once, and so are a few very common
//! English words ([`STOPWORDS`]). A word is 2 to 40 characters; an event is
//! found by at most [`MAX_WORDS`] of its words.
//!
//! Chinese, Japanese and Korean are written without spaces between words,
//! so a run of their characters is indexed as overlapping pairs (東京都 as
//! 東京 and 京都), and a query is split the same way: a search for 京都 finds
//! it, and one for 東京都 finds text with both pairs. A lone character is a
//! word of its own. Other scripts written without spaces (Thai, say) are
//! found only by whole runs.
//!
//! A query matches an event holding every one of its words, the last of
//! them as a prefix when it is three characters or more ("bitc" finds
//! "bitcoin"), so a client searching as its user types gets answers.
//! NIP-50's `key:value` extensions are ignored, as are queries left with no
//! words: those match nothing.

use std::collections::HashSet;

use nostr::prelude::*;

/// The kinds search covers.
pub const KINDS: [u16; 4] = [0, 1, 1111, 30023];

/// Words shorter or longer than this aren't indexed (a lone CJK character
/// is the one exception).
const MIN_CHARS: usize = 2;
const MAX_CHARS: usize = 40;

/// The most distinct words one event is indexed under: a long article's
/// first ones. Enough for any note, and it bounds what one event costs.
pub const MAX_WORDS: usize = 1000;

/// The most words of a query that count; the rest are ignored.
const MAX_TERMS: usize = 16;

/// A prefix shorter than this matches only itself.
const MIN_PREFIX: usize = 3;

/// English words so common they find nothing: most notes hold several, and
/// on the benchmark's notes they were a third of the index. Left out of
/// events and queries alike.
const STOPWORDS: [&str; 28] = [
    "an", "and", "are", "as", "at", "be", "but", "by", "for", "from", "has", "have", "in", "is",
    "it", "its", "of", "on", "or", "so", "that", "the", "this", "to", "was", "were", "with", "you",
];

/// Whether events of `kind` are indexed.
pub fn indexed(kind: u16) -> bool {
    KINDS.contains(&kind)
}

/// The words `ev` is found by, each once, in the order they first appear:
/// none for a kind that isn't indexed.
pub fn words(ev: &Event) -> Vec<String> {
    let mut out = Words::default();
    match ev.kind.as_u16() {
        0 => {
            if let Ok(serde_json::Value::Object(m)) =
                serde_json::from_str::<serde_json::Value>(&ev.content)
            {
                for field in ["name", "display_name", "displayName", "nip05", "about"] {
                    if let Some(serde_json::Value::String(s)) = m.get(field) {
                        out.text(s);
                    }
                }
            }
        }
        1 | 1111 => out.text(&ev.content),
        30023 => {
            for t in ev.tags.iter() {
                if matches!(t.kind(), "title" | "summary")
                    && let Some(v) = t.content()
                {
                    out.text(v);
                }
            }
            out.text(&ev.content);
        }
        _ => {}
    }
    out.list
}

/// Words gathered so far, deduplicated, up to a cap.
struct Words {
    list: Vec<String>,
    seen: HashSet<String>,
    cap: usize,
    /// Whether the last word came from a run of letters (not CJK pairs),
    /// and so may stand as a prefix.
    last_plain: bool,
    /// A query's words: a repeat moves to the end, so the last word is
    /// the one the query ends with.
    query: bool,
}

impl Default for Words {
    fn default() -> Self {
        Words {
            list: Vec::new(),
            seen: HashSet::new(),
            cap: MAX_WORDS,
            last_plain: false,
            query: false,
        }
    }
}

impl Words {
    fn full(&self) -> bool {
        self.list.len() >= self.cap
    }

    fn push(&mut self, w: String, plain: bool) {
        if self.full() {
            return;
        }
        // The last word is the last one met, even when it's a repeat.
        self.last_plain = plain;
        if self.seen.insert(w.clone()) {
            self.list.push(w);
        } else if self.query
            && let Some(i) = self.list.iter().position(|x| *x == w)
        {
            let w = self.list.remove(i);
            self.list.push(w);
        }
    }

    /// Split `text` into words and add them.
    fn text(&mut self, text: &str) {
        for chunk in text.split_whitespace() {
            if self.full() {
                return;
            }
            if unsearchable(chunk) {
                continue;
            }
            let mut word = String::new();
            let mut cjk: Vec<char> = Vec::new();
            for c in chunk.chars() {
                if is_cjk(c) {
                    self.plain(&mut word);
                    cjk.push(c);
                } else if c.is_alphanumeric() {
                    self.pairs(&mut cjk);
                    word.extend(c.to_lowercase());
                } else {
                    self.plain(&mut word);
                    self.pairs(&mut cjk);
                }
            }
            self.plain(&mut word);
            self.pairs(&mut cjk);
        }
    }

    /// Add a run of letters and digits as a word, if it is one.
    fn plain(&mut self, word: &mut String) {
        if word.is_empty() {
            return;
        }
        let w = std::mem::take(word);
        let n = w.chars().count();
        let hex = n >= 32 && w.bytes().all(|b| b.is_ascii_hexdigit());
        if (MIN_CHARS..=MAX_CHARS).contains(&n) && !hex && !STOPWORDS.contains(&w.as_str()) {
            self.push(w, true);
        }
    }

    /// Add a run of CJK characters as overlapping pairs, or a lone one.
    fn pairs(&mut self, run: &mut Vec<char>) {
        match run.len() {
            0 => {}
            1 => self.push(run[0].to_string(), false),
            _ => {
                for p in run.windows(2) {
                    self.push(p.iter().collect(), false);
                }
            }
        }
        run.clear();
    }
}

/// A chunk of text (between spaces) that holds nothing worth finding: a
/// link, a `nostr:` reference, or a bech32 key, id or invoice.
fn unsearchable(chunk: &str) -> bool {
    let c = chunk
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_ascii_lowercase();
    if c.contains("://") || c.contains("nostr:") || c.starts_with("www.") {
        return true;
    }
    const BECH32: [&str; 9] = [
        "npub1",
        "nsec1",
        "note1",
        "nevent1",
        "nprofile1",
        "naddr1",
        "nrelay1",
        "lnbc",
        "lnurl",
    ];
    c.len() >= 40 && BECH32.iter().any(|p| c.starts_with(p))
}

/// Chinese, Japanese and Korean characters, which are indexed in pairs.
fn is_cjk(c: char) -> bool {
    matches!(c as u32,
        0x1100..=0x11FF // Hangul Jamo
        | 0x3040..=0x30FF // Hiragana, Katakana
        | 0x3130..=0x318F // Hangul compatibility Jamo
        | 0x31F0..=0x31FF // Katakana extensions
        | 0x3400..=0x4DBF // CJK extension A
        | 0x4E00..=0x9FFF // CJK unified ideographs
        | 0xAC00..=0xD7AF // Hangul syllables
        | 0xF900..=0xFAFF // CJK compatibility ideographs
        | 0x20000..=0x2FA1F // CJK extensions B to F, and supplements
    )
}

/// What a `search` string asks for: events holding every word of `exact`,
/// and a word starting with `prefix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub exact: Vec<String>,
    pub prefix: Option<String>,
}

impl Query {
    pub fn parse(q: &str) -> Query {
        let mut w = Words {
            cap: MAX_TERMS,
            query: true,
            ..Words::default()
        };
        for chunk in q.split_whitespace() {
            if !extension(chunk) {
                w.text(chunk);
            }
        }
        let mut exact = w.list;
        let prefix = match exact.last() {
            Some(last) if w.last_plain && last.chars().count() >= MIN_PREFIX => exact.pop(),
            _ => None,
        };
        Query { exact, prefix }
    }

    /// A query with no words, which matches nothing.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefix.is_none()
    }

    /// Whether `ev` holds the query's words, as the index has them.
    pub fn matches(&self, ev: &Event) -> bool {
        if self.is_empty() || !indexed(ev.kind.as_u16()) {
            return false;
        }
        let words = words(ev);
        self.exact.iter().all(|t| words.contains(t))
            && self
                .prefix
                .as_ref()
                .is_none_or(|p| words.iter().any(|w| w.starts_with(p.as_str())))
    }
}

/// A NIP-50 extension (`include:spam`, `language:en`): a lowercase key, a
/// colon and a value, all one chunk.
fn extension(chunk: &str) -> bool {
    chunk.split_once(':').is_some_and(|(k, v)| {
        !k.is_empty()
            && !v.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(kind: u16, content: &str, tags: Vec<Tag>) -> Event {
        EventBuilder::new(Kind::from(kind), content)
            .tags(tags)
            .finalize(&Keys::generate())
            .unwrap()
    }

    fn words_of(text: &str) -> Vec<String> {
        words(&note(1, text, vec![]))
    }

    #[test]
    fn words_are_lowercased_split_and_deduplicated() {
        assert_eq!(
            words_of("Hello, World! hello again #Nostr @alice I"),
            ["hello", "world", "again", "nostr", "alice"]
        );
        assert_eq!(words_of("Straße ÉCOLE café"), ["straße", "école", "café"]);
        assert_eq!(words_of("don't 2024 x1"), ["don", "2024", "x1"]);
    }

    #[test]
    fn links_references_and_blobs_are_left_out() {
        let text = "see https://example.com/page and www.torii.dev, nostr:npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m or (npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m) 3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
        assert_eq!(words_of(text), ["see"]);
        let long = "a".repeat(41);
        assert_eq!(words_of(&format!("ok {long} fine")), ["ok", "fine"]);
    }

    #[test]
    fn common_english_words_are_left_out() {
        assert_eq!(
            words_of("The cat is on the mat, and that's it"),
            ["cat", "mat"]
        );
        let q = Query::parse("the cat");
        assert_eq!(q.exact, Vec::<String>::new());
        assert_eq!(q.prefix.as_deref(), Some("cat"));
        assert_eq!(Query::parse("to be or not").prefix.as_deref(), Some("not"));
        assert!(Query::parse("the and").is_empty());
    }

    #[test]
    fn cjk_is_indexed_in_pairs() {
        assert_eq!(
            words_of("東京都に住む"),
            ["東京", "京都", "都に", "に住", "住む"]
        );
        assert_eq!(words_of("猫 cat"), ["猫", "cat"]);
        assert_eq!(words_of("서울에서"), ["서울", "울에", "에서"]);
    }

    #[test]
    fn an_event_is_indexed_under_a_bounded_number_of_words() {
        let text: Vec<String> = (0..MAX_WORDS + 50).map(|i| format!("w{i}")).collect();
        assert_eq!(words_of(&text.join(" ")).len(), MAX_WORDS);
    }

    #[test]
    fn profiles_articles_and_other_kinds() {
        let profile = note(
            0,
            r#"{"name":"Alice","display_name":"Alice Smith","nip05":"alice@example.com","about":"Gardener","website":"https://x.y","picture":"pic"}"#,
            vec![],
        );
        assert_eq!(
            words(&profile),
            ["alice", "smith", "example", "com", "gardener"]
        );
        assert!(words(&note(0, "not json", vec![])).is_empty());
        let article = note(
            30023,
            "Body text",
            vec![
                Tag::parse(["title", "The Title"]).unwrap(),
                Tag::parse(["summary", "short"]).unwrap(),
                Tag::parse(["d", "slug"]).unwrap(),
            ],
        );
        assert_eq!(words(&article), ["title", "short", "body", "text"]);
        assert!(words(&note(7, "hello there", vec![])).is_empty());
        assert!(!words(&note(1111, "a comment", vec![])).is_empty());
    }

    #[test]
    fn queries() {
        let q = Query::parse("Bitcoin garden");
        assert_eq!(q.exact, ["bitcoin"]);
        assert_eq!(q.prefix.as_deref(), Some("garden"));
        // Extensions go; a short last word is exact.
        let q = Query::parse("include:spam language:en nostr go");
        assert_eq!(q.exact, ["nostr", "go"]);
        assert_eq!(q.prefix, None);
        // CJK pairs are never prefixes.
        let q = Query::parse("東京都");
        assert_eq!(q.exact, ["東京", "京都"]);
        assert_eq!(q.prefix, None);
        // A repeated word is still the last.
        let q = Query::parse("tree moss tree");
        assert_eq!(q.exact, ["moss"]);
        assert_eq!(q.prefix.as_deref(), Some("tree"));
        assert!(Query::parse("include:spam").is_empty());
        assert!(Query::parse("a ! https://x.y").is_empty());
        assert!(Query::parse("").is_empty());
    }

    #[test]
    fn matching() {
        let ev = note(1, "Planting the Garden with bitcoiners", vec![]);
        assert!(Query::parse("garden").matches(&ev));
        assert!(Query::parse("GARDEN planting").matches(&ev));
        assert!(Query::parse("planting bitc").matches(&ev));
        // Only the last word is a prefix.
        assert!(!Query::parse("gard planting").matches(&ev));
        assert!(!Query::parse("garden moss").matches(&ev));
        assert!(!Query::parse("include:spam").matches(&ev));
        assert!(!Query::parse("garden").matches(&note(7, "garden", vec![])));
        let jp = note(1, "東京都に住む", vec![]);
        assert!(Query::parse("京都").matches(&jp));
        assert!(Query::parse("東京都").matches(&jp));
        assert!(!Query::parse("大阪").matches(&jp));
    }
}
