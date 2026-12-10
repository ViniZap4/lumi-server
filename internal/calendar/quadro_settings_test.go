package calendar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

func TestSettings_QuadroVivo(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	v, err := f.svc.Settings(ctx, f.bookA)
	if err != nil || v.Issues.FlowPolicy != "free" || v.Issues.Trail == nil || !*v.Issues.Trail ||
		v.Issues.Follow == nil || *v.Issues.Follow.Rule["started"] != "doing" || *v.Issues.Follow.Rule["all_done"] != "done" ||
		v.Comments.Heading != "Comentários" {
		t.Fatalf("defaults: %+v %v", v.Issues, err)
	}
	off := false
	v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{
		Issues:   &IssuesPatch{FlowPolicy: ptr("block"), Trail: &off, Follow: json.RawMessage(`{"all_done": "review", "started": null}`)},
		Comments: &CommentsPatch{Heading: ptr("Conversa")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Issues.FlowPolicy != "block" || *v.Issues.Trail || v.Issues.Follow.Rule["started"] != nil || *v.Issues.Follow.Rule["all_done"] != "review" || v.Comments.Heading != "Conversa" {
		t.Fatalf("patched: %+v %+v", v.Issues, v.Comments)
	}
	// the stored JSON keeps explicit nulls and round-trips
	raw, _ := json.Marshal(v.Issues.Follow)
	if string(raw) != `{"all_done":"review","reopened":null,"started":null}` {
		t.Fatalf("follow json %s", raw)
	}
	// follow false = off; null = back to the default
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Issues: &IssuesPatch{Follow: json.RawMessage(`false`)}}); err != nil || !v.Issues.Follow.Off {
		t.Fatalf("off: %+v %v", v.Issues.Follow, err)
	}
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Issues: &IssuesPatch{Follow: json.RawMessage(`null`)}}); err != nil || *v.Issues.Follow.Rule["started"] != "doing" {
		t.Fatalf("default: %+v %v", v.Issues.Follow, err)
	}
	bad := []SettingsPatch{
		{Issues: &IssuesPatch{FlowPolicy: ptr("strict")}},
		{Issues: &IssuesPatch{Follow: json.RawMessage(`{"started": "done"}`)}},
		{Issues: &IssuesPatch{Follow: json.RawMessage(`{"started": "nope"}`)}},
		{Issues: &IssuesPatch{Follow: json.RawMessage(`{"later": "doing"}`)}},
		{Issues: &IssuesPatch{Follow: json.RawMessage(`true`)}},
		{Comments: &CommentsPatch{Heading: ptr("# Título")}},
		{Comments: &CommentsPatch{Heading: ptr("linha\nquebrada")}},
		{Comments: &CommentsPatch{Heading: ptr(string(make([]byte, 65)))}},
	}
	for i, p := range bad {
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, p); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("bad %d accepted: %v", i, err)
		}
	}
}

func TestSettings_IssueFlowValidation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	st := func(n int) *int { return &n }
	to := func(ids ...string) *[]string { return &ids }
	good := []domain.IssueStatus{
		{ID: "todo", Name: "A fazer", Category: "todo", Default: true, Step: st(0)},
		{ID: "doing", Name: "Fazendo", Category: "active", Step: st(1), To: to("review")},
		{ID: "review", Name: "Revisão", Category: "active", Step: st(2), To: to("done", "doing")},
		{ID: "done", Name: "Feito", Category: "done", Step: st(3)},
		{ID: "canceled", Name: "Cancelado", Category: "canceled"},
	}
	v, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueStatuses: &good, Force: true})
	if err != nil || v.IssueStatuses[1].To == nil || (*v.IssueStatuses[1].To)[0] != "review" || *v.IssueStatuses[2].Step != 2 {
		t.Fatalf("flow registry: %v %+v", err, v.IssueStatuses)
	}
	mut := func(fn func(l []domain.IssueStatus)) []domain.IssueStatus {
		l := make([]domain.IssueStatus, len(good))
		copy(l, good)
		fn(l)
		return l
	}
	for name, l := range map[string][]domain.IssueStatus{
		"step_partial":  mut(func(l []domain.IssueStatus) { l[1].Step = nil }),
		"step_range":    mut(func(l []domain.IssueStatus) { l[1].Step = st(12) }),
		"step_canceled": mut(func(l []domain.IssueStatus) { l[4].Step = st(5) }),
		"to_unknown":    mut(func(l []domain.IssueStatus) { l[1].To = to("nope") }),
		"to_self":       mut(func(l []domain.IssueStatus) { l[1].To = to("doing") }),
	} {
		l := l
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueStatuses: &l, Force: true}); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	// a stored follow rule must keep naming statuses of the registry in force
	if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Issues: &IssuesPatch{Follow: json.RawMessage(`{"all_done": "review"}`)}}); err != nil {
		t.Fatal(err)
	}
	noReview := []domain.IssueStatus{good[0], good[3], good[4]}
	noReview[0].To, noReview[0].Step, noReview[1].Step = nil, nil, nil
	if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueStatuses: &noReview, Force: true}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("dropping a follow target accepted: %v", err)
	}
}
