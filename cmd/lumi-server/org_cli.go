package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/orgs"
)

// cliOrgActor is the terminal acting as a server admin. The host's shell
// is the strongest standing there is, so it counts as stepped up.
var cliOrgActor = orgs.Actor{ServerAdmin: true, StepUp: true}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// orgCreate: lumi-server org create --name n --slug s --owner u [--owner u…]
// [--retention-days 365] [--default-role member|guest]
// (docs/SPEC-ENTERPRISE.md §3.1: at least one owner, explicit retention).
func (e *cliEnv) orgCreate(ctx context.Context, svc *admin.Service, args []string) error {
	if svc.Org == nil {
		return errors.New("organizations are not available in this build")
	}
	fs := flag.NewFlagSet("org create", flag.ContinueOnError)
	name := fs.String("name", "", "")
	slug := fs.String("slug", "", "")
	retention := fs.Int("retention-days", 365, "")
	defRole := fs.String("default-role", "member", "")
	var owners multiFlag
	fs.Var(&owners, "owner", "")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	if *name == "" || *slug == "" || len(owners) == 0 {
		return fmt.Errorf("%w: --name, --slug and at least one --owner are required", errUsage)
	}
	var ids []uuid.UUID
	for _, ref := range owners {
		u, err := svc.ResolveUser(ctx, ref)
		if err != nil {
			return fmt.Errorf("owner %s: %w", ref, err)
		}
		ids = append(ids, u.ID)
	}
	o, err := svc.Org.CreateOrg(ctx, cliOrgActor, orgs.CreateOrgInput{Name: *name, Slug: *slug, DefaultRole: *defRole,
		AuditRetentionDays: *retention, Owners: ids})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "organization %s (%s) created; audit retention %d days; owners: %s\n",
		o.Name, o.Slug, o.AuditRetentionDays, strings.Join(owners, ", "))
	return nil
}

// orgShow: lumi-server org show [--json].
func (e *cliEnv) orgShow(ctx context.Context, svc *admin.Service, args []string) error {
	if svc.Org == nil {
		return errors.New("organizations are not available in this build")
	}
	fs := flag.NewFlagSet("org show", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	o, err := svc.Org.GetOrg(ctx)
	if errors.Is(err, domain.ErrNotFound) {
		if *asJSON {
			fmt.Fprintln(e.out, "null")
			return nil
		}
		fmt.Fprintln(e.out, "no organization (the server behaves as before; see lumi-server org create)")
		return nil
	}
	if err != nil {
		return err
	}
	counts := map[string]int{}
	var ownerNames []string
	after := ""
	for {
		rows, more, err := svc.Org.ListMembers(ctx, cliOrgActor, "", after, 200)
		if err != nil {
			return err
		}
		for _, r := range rows {
			counts[r.Role]++
			if r.Role == "owner" {
				ownerNames = append(ownerNames, r.Username)
			}
			after = r.Username
		}
		if !more || len(rows) == 0 {
			break
		}
	}
	if *asJSON {
		return json.NewEncoder(e.out).Encode(map[string]any{
			"id": o.ID, "name": o.Name, "slug": o.Slug, "default_role": o.DefaultRole,
			"audit_retention_days": o.AuditRetentionDays, "created_at": o.CreatedAt,
			"members": counts, "owners": ownerNames,
		})
	}
	fmt.Fprintf(e.out, "%s (%s)\n  default role: %s\n  audit retention: %d days\n  created: %s\n  owners: %s\n  members: %d owner, %d admin, %d member, %d guest\n",
		o.Name, o.Slug, o.DefaultRole, o.AuditRetentionDays, o.CreatedAt.Format("2006-01-02 15:04"),
		strings.Join(ownerNames, ", "), counts["owner"], counts["admin"], counts["member"], counts["guest"])
	return nil
}
