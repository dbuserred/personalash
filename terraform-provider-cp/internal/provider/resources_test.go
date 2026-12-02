package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// emptyState is a null state with the resource's schema, as Terraform hands to ImportState.
func emptyState(r resource.Resource) tfsdk.State {
	var sr resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &sr)
	return tfsdk.State{Schema: sr.Schema, Raw: tftypes.NewValue(sr.Schema.Type().TerraformType(context.Background()), nil)}
}

func serviceState(r resource.Resource, id, project, svc, state string) tfsdk.State {
	var sr resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &sr)
	typ := sr.Schema.Type().TerraformType(context.Background())
	raw := tftypes.NewValue(typ, map[string]tftypes.Value{
		"id":         tftypes.NewValue(tftypes.String, id),
		"project_id": tftypes.NewValue(tftypes.String, project),
		"service":    tftypes.NewValue(tftypes.String, svc),
		"state":      tftypes.NewValue(tftypes.String, state),
	})
	return tfsdk.State{Schema: sr.Schema, Raw: raw}
}

func jsonServer(t *testing.T, routes map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "not_found"}})
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A service disabled outside Terraform: the API keeps its lineage readable (GET of a deleted
// resource answers 200 with state "deleted"). Terraform should see it gone and plan to re-create it.
func TestServiceReadDropsADeletedService(t *testing.T) {
	srv := jsonServer(t, map[string]any{"/v1/projects/prj_1/resources/res_1": map[string]any{
		"id": "res_1", "kind": "service", "name": "auth", "state": "deleted", "deleted_at": "2026-12-01T00:00:00+00:00"}})
	r := &serviceResource{c: &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}}
	st := serviceState(r, "res_1", "prj_1", "auth", "ready")
	resp := &resource.ReadResponse{State: st}
	r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		var m serviceModel
		resp.State.Get(context.Background(), &m)
		t.Fatalf("deleted service kept in state with state=%s; Terraform will never re-enable it", m.State.ValueString())
	}
}

func TestServiceReadKeepsALiveService(t *testing.T) {
	srv := jsonServer(t, map[string]any{"/v1/projects/prj_1/resources/res_1": map[string]any{
		"id": "res_1", "kind": "service", "service": "auth", "name": "auth", "state": "ready", "deleted_at": nil}})
	r := &serviceResource{c: &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}}
	st := serviceState(r, "res_1", "prj_1", "auth", "creating")
	resp := &resource.ReadResponse{State: st}
	r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var m serviceModel
	resp.State.Get(context.Background(), &m)
	if m.State.ValueString() != "ready" || m.ID.ValueString() != "res_1" {
		t.Fatalf("live service read as %+v", m)
	}
}

func TestServiceAndEnvironmentAreImportable(t *testing.T) {
	if _, ok := NewServiceResource().(resource.ResourceWithImportState); !ok {
		t.Error("cp_service does not implement ImportState")
	}
	if _, ok := NewEnvironmentResource().(resource.ResourceWithImportState); !ok {
		t.Error("cp_environment does not implement ImportState")
	}
}

// An imported service: ImportState sets project_id and id, and Read fills in the service's name.
func TestServiceImportThenRead(t *testing.T) {
	srv := jsonServer(t, map[string]any{"/v1/projects/prj_1/resources/res_1": map[string]any{
		"id": "res_1", "kind": "service", "service": "auth", "name": "auth", "state": "ready"}})
	r := &serviceResource{c: &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}}
	imp := &resource.ImportStateResponse{State: emptyState(r)}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "prj_1/res_1"}, imp)
	if imp.Diagnostics.HasError() {
		t.Fatal(imp.Diagnostics)
	}
	resp := &resource.ReadResponse{State: imp.State}
	r.Read(context.Background(), resource.ReadRequest{State: imp.State}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var m serviceModel
	resp.State.Get(context.Background(), &m)
	if m.ProjectID.ValueString() != "prj_1" || m.ID.ValueString() != "res_1" || m.Service.ValueString() != "auth" ||
		m.State.ValueString() != "ready" {
		t.Fatalf("imported service read as %+v", m)
	}
}

// An environment imported by name ends up in state under its ID.
func TestEnvironmentImportByNameThenRead(t *testing.T) {
	srv := jsonServer(t, map[string]any{"/v1/projects/prj_1/environments/dev": map[string]any{
		"id": "env_1", "name": "dev", "tier": "development", "state": "ready", "branch_id": "res_b",
		"endpoint_id": "res_e", "endpoint": "ep.example"}})
	r := &environmentResource{c: &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}}
	imp := &resource.ImportStateResponse{State: emptyState(r)}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "prj_1/dev"}, imp)
	if imp.Diagnostics.HasError() {
		t.Fatal(imp.Diagnostics)
	}
	resp := &resource.ReadResponse{State: imp.State}
	r.Read(context.Background(), resource.ReadRequest{State: imp.State}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var m environmentModel
	resp.State.Get(context.Background(), &m)
	if m.ID.ValueString() != "env_1" || m.Name.ValueString() != "dev" || m.ProjectID.ValueString() != "prj_1" ||
		m.BranchID.ValueString() != "res_b" {
		t.Fatalf("imported environment read as %+v", m)
	}
}

func TestImportRejectsAMalformedID(t *testing.T) {
	for _, id := range []string{"res_1", "prj_1/", "/res_1", "prj_1/res_1/x"} {
		r := NewServiceResource().(*serviceResource)
		imp := &resource.ImportStateResponse{State: emptyState(r)}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, imp)
		if !imp.Diagnostics.HasError() {
			t.Errorf("import ID %q accepted", id)
		}
	}
}
