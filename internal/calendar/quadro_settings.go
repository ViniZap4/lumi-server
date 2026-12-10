package calendar

// Book settings of the "Quadro vivo" (docs/SPEC-QUADRO-VIVO.md §2.1,
// §5.2, §8.1, §10.1): issues.flow_policy, issues.trail, issues.follow and
// comments.heading. All vault.manage (the PATCH route), never an agent.
// The registry's step/to keys are validated with the planners' rule
// (ops.ValidateIssueStatuses → ops.ValidateIssueFlow) in patchProjects.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// maxCommentsHeading bounds comments.heading (runes).
const maxCommentsHeading = 64

func patchQuadro(b *domain.BookSettings, p SettingsPatch) error {
	if ip := p.Issues; ip != nil && (ip.FlowPolicy != nil || ip.Trail != nil || len(ip.Follow) > 0) {
		cur := domain.IssuesSettings{}
		if b.Issues != nil {
			cur = *b.Issues
		}
		if ip.FlowPolicy != nil {
			v := strings.TrimSpace(*ip.FlowPolicy)
			switch v {
			case "", ops.FlowFree:
				v = ""
			case ops.FlowConfirm, ops.FlowBlock:
			default:
				return fmt.Errorf("%w: issues.flow_policy is free, confirm or block", domain.ErrValidation)
			}
			cur.FlowPolicy = v
		}
		if ip.Trail != nil {
			cur.Trail = nil
			if !*ip.Trail {
				off := false
				cur.Trail = &off
			}
		}
		if len(ip.Follow) > 0 {
			f, err := mergeFollow(b.EffectiveFollow(), ip.Follow)
			if err != nil {
				return err
			}
			cur.Follow = f
		}
		if cur == (domain.IssuesSettings{}) {
			b.Issues = nil
		} else {
			b.Issues = &cur
		}
	}
	// a stored rule must name statuses of the registry in force (checked
	// when either changes)
	if b.Issues != nil && b.Issues.Follow != nil && (p.IssueStatuses != nil || (p.Issues != nil && len(p.Issues.Follow) > 0)) {
		if err := ValidateFollow(b.Issues.Follow, effectiveStatuses(*b)); err != nil {
			return err
		}
	}
	if p.Comments != nil && p.Comments.Heading != nil {
		h, err := normalizeCommentsHeading(*p.Comments.Heading)
		if err != nil {
			return err
		}
		b.Comments = nil
		if h != "" {
			b.Comments = &domain.CommentsSettings{Heading: h}
		}
	}
	return nil
}

// mergeFollow applies a follow patch: null → the default, false → off,
// an object → merged key by key over cur (a null value disables a trigger).
func mergeFollow(cur *domain.FollowSetting, raw json.RawMessage) (*domain.FollowSetting, error) {
	raw = bytes.TrimSpace(raw)
	switch string(raw) {
	case "null":
		return nil, nil
	case "false":
		return &domain.FollowSetting{Off: true}, nil
	}
	var m map[string]*string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: issues.follow is an object {started, all_done, reopened}, false or null", domain.ErrValidation)
	}
	out := &domain.FollowSetting{Rule: map[string]*string{}}
	if cur != nil && !cur.Off {
		for k, v := range cur.Rule {
			out.Rule[k] = v
		}
	}
	for k, v := range m {
		known := false
		for _, t := range domain.FollowTriggers {
			known = known || t == k
		}
		if !known {
			return nil, fmt.Errorf("%w: issues.follow: unknown trigger %q", domain.ErrValidation, k)
		}
		out.Rule[k] = v
	}
	return out, nil
}

// ValidateFollow checks a follow rule against a status registry: targets
// exist, `started` is not a done or canceled status (§8.1).
func ValidateFollow(f *domain.FollowSetting, statuses []ops.IssueStatus) error {
	if f == nil || f.Off {
		return nil
	}
	cat := map[string]string{}
	for _, s := range statuses {
		cat[s.ID] = s.Category
	}
	for _, k := range domain.FollowTriggers {
		v := f.Rule[k]
		if v == nil {
			continue
		}
		c, ok := cat[*v]
		if !ok {
			return fmt.Errorf("%w: issues.follow.%s: unknown status %q", domain.ErrValidation, k, *v)
		}
		if k == "started" && (c == ops.CatDone || c == ops.CatCanceled) {
			return fmt.Errorf("%w: issues.follow.started cannot be a done or canceled status", domain.ErrValidation)
		}
	}
	return nil
}

func effectiveStatuses(b domain.BookSettings) []ops.IssueStatus {
	if len(b.IssueStatuses) == 0 {
		return ops.DefaultIssueStatuses()
	}
	out := make([]ops.IssueStatus, len(b.IssueStatuses))
	for i, s := range b.IssueStatuses {
		out[i] = ops.IssueStatus(s)
	}
	return out
}

// normalizeCommentsHeading trims the heading text ("" = the default): at
// most 64 characters, no control characters, no leading '#'.
func normalizeCommentsHeading(h string) (string, error) {
	h = strings.TrimSpace(h)
	if h == "" {
		return "", nil
	}
	bad := utf8.RuneCountInString(h) > maxCommentsHeading || strings.HasPrefix(h, "#") || !utf8.ValidString(h)
	for _, r := range h {
		if unicode.IsControl(r) {
			bad = true
		}
	}
	if bad {
		return "", fmt.Errorf("%w: comments.heading is 1 to %d characters of text (no '#', no line breaks)", domain.ErrValidation, maxCommentsHeading)
	}
	if h == domain.DefaultCommentsHeading {
		return "", nil
	}
	return h, nil
}
