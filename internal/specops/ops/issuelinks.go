package ops

// External links on issues (docs/SPEC-PROJECTS.md §3.4, registry 1.12.0,
// LUMI-345): the issue frontmatter key `links`, a flat list of strings,
// each one https URL, written bare or as a markdown link with a title:
//
//	links:
//	  - "https://forge.example/acme/app/pull/12"
//	  - "[Build log](https://ci.example/runs/981)"
//
// The kind (commit, pr, repo, url), the repository and the short ref are
// derived from the URL's path shape (IssueLinkOf), never stored and never
// fetched. issue.link.add / issue.link.remove are the only writers lumi
// has; readers validate every item again, so a hand-written item that
// fails the rules shows as inert text. Vectors: ops/vectors/issue-links.json.

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

const (
	// IssueLinksKey is the issue frontmatter key holding the links.
	IssueLinksKey = "links"
	// IssueLinksMax is the most links one issue holds.
	IssueLinksMax = 32
	// IssueLinkURLMax is the longest URL (bytes; a valid URL is ASCII).
	IssueLinkURLMax = 1024
	// IssueLinkTitleMax is the longest title (UTF-16 code units).
	IssueLinkTitleMax = 120
)

// Link kinds.
const (
	LinkCommit = "commit"
	LinkPR     = "pr"
	LinkRepo   = "repo"
	LinkURL    = "url"
)

// Refusal reasons (details.reason of invalid_args).
const (
	LinkErrScheme      = "url_scheme"
	LinkErrCredentials = "url_credentials"
	LinkErrMalformed   = "url_malformed"
	LinkErrTooLong     = "url_too_long"
	LinkErrTitle       = "title_invalid"
	LinkErrTooMany     = "too_many"
	LinkErrTooLarge    = "too_large"
	LinkErrNotIssue    = "not_issue"
	LinkErrUnreadable  = "links_unreadable"
)

// IssueLink is the display view of one stored item.
type IssueLink struct {
	URL   string `json:"url"`
	Kind  string `json:"kind"`
	Host  string `json:"host"`
	Repo  string `json:"repo,omitempty"`
	Ref   string `json:"ref,omitempty"`
	Title string `json:"title,omitempty"`
	Label string `json:"label"`
}

var (
	reLinkScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
	reLinkLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	reLinkIPv6   = regexp.MustCompile(`^\[[0-9a-f:.]+\]$`)
	reLinkPort   = regexp.MustCompile(`^[0-9]{1,5}$`)
	reLinkPct    = regexp.MustCompile(`%(?:[0-9A-Fa-f]{2})?`)
	reLinkToken  = regexp.MustCompile(`lp[acks]_[A-Za-z0-9_-]{16,}`)
	reLinkSHA    = regexp.MustCompile(`^[0-9A-Fa-f]{7,64}$`)
	reLinkNumber = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
)

// linkSecretParams are query or fragment parameter names that carry a
// credential; a URL holding one is refused (lowercased, exact).
var linkSecretParams = map[string]bool{
	"access_token": true, "token": true, "private_token": true, "id_token": true, "refresh_token": true,
	"password": true, "passwd": true, "pwd": true, "secret": true, "client_secret": true,
	"api_key": true, "apikey": true, "auth": true, "sig": true, "signature": true,
	"x-amz-signature": true, "x-amz-credential": true, "x-goog-signature": true, "x-goog-credential": true,
}

// linkCommitSegs / linkPRSegs are the path segments that introduce a
// commit hash / a change request number on common forges.
var (
	linkCommitSegs = map[string]bool{"commit": true, "commits": true}
	linkPRSegs     = map[string]bool{"pull": true, "pulls": true, "merge_requests": true, "pull-requests": true}
)

// CanonicalLinkURL validates s and returns its canonical form, or the
// refusal reason. Rules, in order: trimmed; at most IssueLinkURLMax
// bytes; printable ASCII without space, `"`, `<`, `>`, `\`, `^`, "`",
// `{`, `|`, `}`; scheme https (any case; another scheme is url_scheme);
// no userinfo; a DNS name (labels [a-z0-9-], case-folded) or an IPv6
// literal; an optional port 1–65535 (443 dropped); every `%` followed by
// two hex digits; no credential parameter in the query or the fragment
// and no lumi token (`lp[acks]_…`) anywhere. Canonical = `https://` +
// lowercased host + port + the rest as written, with `/` as the path of
// a bare host.
func CanonicalLinkURL(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", LinkErrMalformed
	}
	if len(s) > IssueLinkURLMax {
		return "", LinkErrTooLong
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("\"<>\\^`{|}", c) >= 0 {
			return "", LinkErrMalformed
		}
	}
	colon := strings.IndexByte(s, ':')
	if colon <= 0 || !reLinkScheme.MatchString(s[:colon]) {
		return "", LinkErrMalformed
	}
	if !strings.EqualFold(s[:colon], "https") {
		return "", LinkErrScheme
	}
	rest := s[colon+1:]
	if !strings.HasPrefix(rest, "//") {
		return "", LinkErrMalformed
	}
	rest = rest[2:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	auth, tail := rest[:end], rest[end:]
	if strings.IndexByte(auth, '@') >= 0 {
		return "", LinkErrCredentials
	}
	host, port := strings.ToLower(auth), ""
	if strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ']'); i > 0 && i+1 < len(host) {
			if host[i+1] != ':' {
				return "", LinkErrMalformed
			}
			host, port = host[:i+1], host[i+2:]
		}
		if !reLinkIPv6.MatchString(host) {
			return "", LinkErrMalformed
		}
	} else {
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			host, port = host[:i], host[i+1:]
		}
		if host == "" {
			return "", LinkErrMalformed
		}
		for _, l := range strings.Split(host, ".") {
			if !reLinkLabel.MatchString(l) {
				return "", LinkErrMalformed
			}
		}
	}
	if port != "" || strings.HasSuffix(auth, ":") {
		n, err := strconv.Atoi(port)
		if !reLinkPort.MatchString(port) || err != nil || n < 1 || n > 65535 {
			return "", LinkErrMalformed
		}
		port = strconv.Itoa(n)
		if n == 443 {
			port = ""
		}
	}
	for _, m := range reLinkPct.FindAllString(tail, -1) {
		if len(m) != 3 {
			return "", LinkErrMalformed
		}
	}
	if tail == "" || tail[0] != '/' {
		tail = "/" + tail
	}
	norm := tail
	q, frag := "", ""
	if i := strings.IndexByte(tail, '#'); i >= 0 {
		frag = tail[i+1:]
		tail = tail[:i]
	}
	if i := strings.IndexByte(tail, '?'); i >= 0 {
		q = tail[i+1:]
	}
	if linkHasSecret(q) || linkHasSecret(frag) || reLinkToken.MatchString(s) {
		return "", LinkErrCredentials
	}
	out := "https://" + host
	if port != "" {
		out += ":" + port
	}
	return out + norm, ""
}

// linkHasSecret reports whether a query or fragment holds a credential
// parameter (`&`- or `;`-separated `name=value`, name case-folded).
func linkHasSecret(s string) bool {
	if s == "" {
		return false
	}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '&' || r == ';' }) {
		name, _, _ := strings.Cut(p, "=")
		if linkSecretParams[strings.ToLower(name)] {
			return true
		}
	}
	return false
}

// IssueLinkOf parses one stored item (a bare URL or `[title](url)`) and
// derives its view. ok is false when the item breaks a rule (readers
// show it as inert text and never link it).
func IssueLinkOf(item string) (IssueLink, bool) {
	title, raw, ok := splitLinkItem(strings.TrimSpace(item))
	if !ok {
		return IssueLink{}, false
	}
	if title != "" && linkTitleReason(title) != "" {
		return IssueLink{}, false
	}
	u, reason := CanonicalLinkURL(raw)
	if reason != "" {
		return IssueLink{}, false
	}
	return classifyLink(u, title), true
}

// splitLinkItem splits `[title](url)` (title with `\\`, `\[`, `\]`
// escapes) or returns a bare item as the URL.
func splitLinkItem(s string) (title, url string, ok bool) {
	if !strings.HasPrefix(s, "[") {
		return "", s, s != ""
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && strings.IndexByte(`\[]`, s[i+1]) >= 0:
			b.WriteByte(s[i+1])
			i++
		case c == '[':
			return "", "", false
		case c == ']':
			if !strings.HasPrefix(s[i:], "](") || !strings.HasSuffix(s, ")") || i+2 > len(s)-1 {
				return "", "", false
			}
			return b.String(), s[i+2 : len(s)-1], b.Len() > 0
		default:
			b.WriteByte(c)
		}
	}
	return "", "", false
}

// linkTitleReason checks a title: trimmed, non-empty, no control or
// line-separator character, at most IssueLinkTitleMax UTF-16 units.
func linkTitleReason(t string) string {
	if t == "" || t != strings.TrimSpace(t) || len(utf16.Encode([]rune(t))) > IssueLinkTitleMax {
		return LinkErrTitle
	}
	for _, r := range t {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || r == '�' {
			return LinkErrTitle
		}
	}
	return ""
}

// renderLinkItem is the stored form of a link.
func renderLinkItem(url, title string) string {
	if title == "" {
		return url
	}
	esc := strings.NewReplacer(`\`, `\\`, `[`, `\[`, `]`, `\]`).Replace(title)
	return "[" + esc + "](" + url + ")"
}

// classifyLink derives kind, repo and ref from a canonical URL's path
// segments (empty segments dropped; a `-` segment, as in `/g/r/-/commit/…`,
// ends the repository path):
//   - commit: `<repo…>/commit|commits/<7–64 hex>` as the last segment; ref = 7 hex, lowercased;
//   - pr: `<repo…>/pull|pulls|merge_requests|pull-requests/<n>` with at most one segment after; ref = `#n`;
//   - repo: a last segment ending in `.git` (dropped from the repo path), the
//     clone URL every forge shows; a bare `<owner>/<name>` page stays url (a
//     two-segment path is as often a blog post or a CI run);
//   - url: anything else.
//
// The repository path has at least two segments. Label: the title, else
// `repo@ref` (commit), `repo#n` (pr), `repo` (repo), `host/path` without
// the query, the fragment and a trailing `/` (url).
func classifyLink(u, title string) IssueLink {
	rest := strings.TrimPrefix(u, "https://")
	slash := strings.IndexByte(rest, '/')
	host, path := rest[:slash], rest[slash:]
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	var segs []string
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	v := IssueLink{URL: u, Kind: LinkURL, Host: host, Title: title}
	repoOf := func(n int) string {
		r := segs[:n]
		if len(r) > 0 && r[len(r)-1] == "-" {
			r = r[:len(r)-1]
		}
		for _, s := range r {
			if s == "-" {
				return ""
			}
		}
		if len(r) < 2 {
			return ""
		}
		return strings.Join(r, "/")
	}
	for i, s := range segs {
		switch {
		case linkCommitSegs[s] && i+2 == len(segs) && reLinkSHA.MatchString(segs[i+1]):
			if r := repoOf(i); r != "" {
				v.Kind, v.Repo, v.Ref = LinkCommit, r, strings.ToLower(segs[i+1][:7])
			}
		case linkPRSegs[s] && (i+2 == len(segs) || i+3 == len(segs)) && reLinkNumber.MatchString(segs[i+1]):
			if r := repoOf(i); r != "" {
				v.Kind, v.Repo, v.Ref = LinkPR, r, "#"+segs[i+1]
			}
		}
		if v.Kind != LinkURL {
			break
		}
	}
	if v.Kind == LinkURL && len(segs) >= 2 {
		last := segs[len(segs)-1]
		if strings.HasSuffix(last, ".git") && len(last) > 4 {
			segs[len(segs)-1] = strings.TrimSuffix(last, ".git")
			if r := repoOf(len(segs)); r != "" {
				v.Kind, v.Repo = LinkRepo, r
			}
		}
	}
	switch {
	case title != "":
		v.Label = title
	case v.Kind == LinkCommit:
		v.Label = v.Repo + "@" + v.Ref
	case v.Kind == LinkPR:
		v.Label = v.Repo + v.Ref
	case v.Kind == LinkRepo:
		v.Label = v.Repo
	default:
		v.Label = host + strings.TrimSuffix(path, "/")
	}
	return v
}

// IssueLinks reads the `links` value of an issue: the views of the valid
// items, in order (invalid items skipped; readers show them as text).
func IssueLinks(v any) []IssueLink {
	items, _ := linkItems(v)
	out := []IssueLink{}
	for _, it := range items {
		if s, ok := it.(string); ok {
			if l, ok := IssueLinkOf(s); ok {
				out = append(out, l)
			}
		}
	}
	return out
}

// linkItems is the stored list: absent → empty, a lone string → one
// item, a list → its items (kept as they are). A map is unreadable.
func linkItems(v any) ([]any, bool) {
	switch x := v.(type) {
	case nil:
		return []any{}, true
	case string:
		if strings.TrimSpace(x) == "" {
			return []any{}, true
		}
		return []any{x}, true
	case []any:
		return append([]any{}, x...), true
	case []string:
		out := make([]any, len(x))
		for i := range x {
			out[i] = x[i]
		}
		return out, true
	}
	return nil, false
}

func linkErr(reason, format string, a ...any) *OpError {
	e := errf(ErrInvalidArgs, format, a...)
	e.Details = map[string]any{"reason": reason}
	return e
}

// linkIssueMeta checks the note is an issue and reads its links.
func linkIssueMeta(text string, ctx *Ctx) ([]any, *OpError) {
	if ctx.Kind != "" && ctx.Kind != "markdown" {
		return nil, errf(ErrWrongKind, "issue links live on markdown issue notes")
	}
	meta := currentMeta(text, ctx)
	if l, _ := meta["lumi"].(string); l != "issue" {
		return nil, linkErr(LinkErrNotIssue, "the note is not an issue (lumi: issue)")
	}
	items, ok := linkItems(meta[IssueLinksKey])
	if !ok {
		return nil, linkErr(LinkErrUnreadable, "links is not a list")
	}
	return items, nil
}

// linkPatch is the meta patch writing items (unset when empty).
func linkPatch(items []any) (MetaPatch, *OpError) {
	if len(items) == 0 {
		return MetaPatch{Unset: []string{IssueLinksKey}}, nil
	}
	if s, ok := renderMetaKey(IssueLinksKey, items, "\n"); !ok || len(s) > 4096 {
		return MetaPatch{}, linkErr(LinkErrTooLarge, "links exceed 4 KB")
	}
	p := MetaPatch{Set: map[string]any{IssueLinksKey: items}}
	if err := validateMetaPatch(p); err != nil {
		return MetaPatch{}, err
	}
	return p, nil
}

type issueLinkAddArgs struct {
	URL   string  `json:"url"`
	Title *string `json:"title"`
}

// planIssueLinkAdd: issue.link.add {url, title?}. Idempotent by the
// canonical URL: a link already there keeps its place; `title` replaces
// its title ("" clears it, absent keeps it). A new link goes last.
// Result {link, index, outcome: added|unchanged|retitled, count}.
func planIssueLinkAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a issueLinkAddArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	u, reason := CanonicalLinkURL(a.URL)
	if reason != "" {
		return nil, linkErr(reason, "url refused: %s", reason)
	}
	title := ""
	if a.Title != nil {
		title = strings.TrimSpace(*a.Title)
		if title != "" {
			if r := linkTitleReason(title); r != "" {
				return nil, linkErr(r, "title refused")
			}
		}
	}
	items, err := linkIssueMeta(text, ctx)
	if err != nil {
		return nil, err
	}
	idx := -1
	var cur IssueLink
	for i, it := range items {
		if s, ok := it.(string); ok {
			if l, ok := IssueLinkOf(s); ok && l.URL == u {
				idx, cur = i, l
				break
			}
		}
	}
	outcome := "added"
	switch {
	case idx >= 0 && (a.Title == nil || title == cur.Title):
		return &Plan{Result: map[string]any{"link": cur, "index": idx, "outcome": "unchanged", "count": len(items)}}, nil
	case idx >= 0:
		outcome = "retitled"
		items[idx] = renderLinkItem(u, title)
	default:
		if len(items) >= IssueLinksMax {
			return nil, linkErr(LinkErrTooMany, "an issue holds at most %d links", IssueLinksMax)
		}
		idx = len(items)
		items = append(items, renderLinkItem(u, title))
	}
	p, perr := linkPatch(items)
	if perr != nil {
		return nil, perr
	}
	plan := &Plan{Result: map[string]any{"link": classifyLink(u, title), "index": idx, "outcome": outcome, "count": len(items)}}
	withMeta(text, ctx, plan, p)
	return plan, nil
}

type issueLinkRemoveArgs struct {
	URL string `json:"url"`
}

// planIssueLinkRemove: issue.link.remove {url}. Removes every item whose
// URL is the argument's canonical form, or whose URL part is the
// argument exactly (so a hand-written item that breaks the rules can
// still be removed). Missing: no edits, removed 0. The last one unsets
// the key. Result {removed, count}.
func planIssueLinkRemove(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a issueLinkRemoveArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	want := strings.TrimSpace(a.URL)
	if want == "" || len(want) > 2*IssueLinkURLMax {
		return nil, linkErr(LinkErrMalformed, "url is required")
	}
	canon, _ := CanonicalLinkURL(want)
	items, err := linkIssueMeta(text, ctx)
	if err != nil {
		return nil, err
	}
	kept := []any{}
	removed := 0
	for _, it := range items {
		s, ok := it.(string)
		if ok {
			_, part, _ := splitLinkItem(strings.TrimSpace(s))
			l, valid := IssueLinkOf(s)
			if part == want || (canon != "" && valid && l.URL == canon) {
				removed++
				continue
			}
		}
		kept = append(kept, it)
	}
	res := map[string]any{"removed": removed, "count": len(kept)}
	if removed == 0 {
		return &Plan{Result: res}, nil
	}
	p, perr := linkPatch(kept)
	if perr != nil {
		return nil, perr
	}
	plan := &Plan{Result: res}
	withMeta(text, ctx, plan, p)
	return plan, nil
}
