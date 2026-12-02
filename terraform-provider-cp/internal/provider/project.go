package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func replace() []planmodifier.String {
	return []planmodifier.String{stringplanmodifier.RequiresReplace()}
}
func keep() []planmodifier.String {
	return []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
}
func keepOrReplace() []planmodifier.String {
	return []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()}
}

// ---- cp_project -------------------------------------------------------------------------------------

type projectResource struct{ c *Client }

type projectModel struct {
	ID             types.String `tfsdk:"id"`
	WorkspaceID    types.String `tfsdk:"workspace_id"`
	Name           types.String `tfsdk:"name"`
	Region         types.String `tfsdk:"region"`
	Template       types.String `tfsdk:"template"`
	State          types.String `tfsdk:"state"`
	Plan           types.String `tfsdk:"plan"`
	PublishableKey types.String `tfsdk:"publishable_key"`
}

type projectView struct {
	ID             string         `json:"id"`
	WorkspaceID    string         `json:"workspace_id"`
	Name           string         `json:"name"`
	Region         string         `json:"region"`
	State          string         `json:"state"`
	Plan           string         `json:"plan"`
	PublishableKey string         `json:"publishable_key"`
	Template       map[string]any `json:"template"`
}

func NewProjectResource() resource.Resource { return &projectResource{} }

func (r *projectResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_project"
}

func (r *projectResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A project: Postgres first, then whatever its template enables.",
		Attributes: map[string]schema.Attribute{
			"id":              schema.StringAttribute{Computed: true, PlanModifiers: keep()},
			"workspace_id":    schema.StringAttribute{Required: true, PlanModifiers: replace()},
			"name":            schema.StringAttribute{Required: true, PlanModifiers: replace()},
			"region":          schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keepOrReplace()},
			"template":        schema.StringAttribute{Optional: true, PlanModifiers: replace()},
			"state":           schema.StringAttribute{Computed: true},
			"plan":            schema.StringAttribute{Computed: true, PlanModifiers: keep()},
			"publishable_key": schema.StringAttribute{Computed: true, Sensitive: true, PlanModifiers: keep()},
		},
	}
}

func (r *projectResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	if req.ProviderData != nil {
		r.c = req.ProviderData.(*Client)
	}
}

func (m *projectModel) from(v projectView) {
	m.ID, m.WorkspaceID, m.Name = types.StringValue(v.ID), types.StringValue(v.WorkspaceID), types.StringValue(v.Name)
	m.Region, m.State, m.Plan = types.StringValue(v.Region), types.StringValue(v.State), types.StringValue(v.Plan)
	m.PublishableKey = types.StringValue(v.PublishableKey)
	if name, ok := v.Template["name"].(string); ok && name != "" {
		m.Template = types.StringValue(name)
	}
}

func (r *projectResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan projectModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"workspace_id": plan.WorkspaceID.ValueString(), "name": plan.Name.ValueString()}
	if !plan.Region.IsUnknown() && !plan.Region.IsNull() {
		body["region"] = plan.Region.ValueString()
	}
	if !plan.Template.IsNull() {
		body["template"] = plan.Template.ValueString()
	}
	var out struct {
		Operation Operation   `json:"operation"`
		Project   projectView `json:"project"`
	}
	if err := r.c.Do(ctx, http.MethodPost, "/v1/projects", body, &out); err != nil {
		resp.Diagnostics.AddError("Creating project", err.Error())
		return
	}
	if _, err := r.c.Wait(ctx, out.Operation.ID); err != nil {
		resp.Diagnostics.AddError("Creating project", err.Error())
		return
	}
	var v projectView
	if err := r.c.Do(ctx, http.MethodGet, "/v1/projects/"+out.Project.ID, nil, &v); err != nil {
		resp.Diagnostics.AddError("Reading project", err.Error())
		return
	}
	plan.from(v)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *projectResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st projectModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	var v projectView
	if err := r.c.Do(ctx, http.MethodGet, "/v1/projects/"+st.ID.ValueString(), nil, &v); err != nil {
		if IsNotFound(err) {
			resp.State.RemoveResource(ctx) // deleted elsewhere: Terraform will recreate it
			return
		}
		resp.Diagnostics.AddError("Reading project", err.Error())
		return
	}
	st.from(v)
	resp.Diagnostics.Append(resp.State.Set(ctx, &st)...)
}

func (r *projectResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan projectModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...) // every argument forces replacement
}

func (r *projectResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st projectModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	var out struct {
		Operation Operation `json:"operation"`
	}
	if err := r.c.Do(ctx, http.MethodDelete, "/v1/projects/"+st.ID.ValueString(), nil, &out); err != nil {
		if IsNotFound(err) {
			return
		}
		resp.Diagnostics.AddError("Deleting project", err.Error())
		return
	}
	if _, err := r.c.Wait(ctx, out.Operation.ID); err != nil {
		resp.Diagnostics.AddError("Deleting project", err.Error())
	}
}

func (r *projectResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// ---- cp_service -------------------------------------------------------------------------------------

type serviceResource struct{ c *Client }

type serviceModel struct {
	ID        types.String `tfsdk:"id"`
	ProjectID types.String `tfsdk:"project_id"`
	Service   types.String `tfsdk:"service"`
	State     types.String `tfsdk:"state"`
}

func NewServiceResource() resource.Resource { return &serviceResource{} }

func (r *serviceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service"
}

func (r *serviceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A service enabled on a project (auth, data_api, storage, analytics).",
		Attributes: map[string]schema.Attribute{
			"id":         schema.StringAttribute{Computed: true, PlanModifiers: keep()},
			"project_id": schema.StringAttribute{Required: true, PlanModifiers: replace()},
			"service":    schema.StringAttribute{Required: true, PlanModifiers: replace()},
			"state":      schema.StringAttribute{Computed: true},
		},
	}
}

func (r *serviceResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	if req.ProviderData != nil {
		r.c = req.ProviderData.(*Client)
	}
}

type resourceView struct {
	ID        string  `json:"id"`
	State     string  `json:"state"`
	Name      string  `json:"name"`
	Kind      string  `json:"kind"`
	Service   string  `json:"service"`
	DeletedAt *string `json:"deleted_at"`
}

func (r *serviceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan serviceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		Operation Operation    `json:"operation"`
		Resource  resourceView `json:"resource"`
	}
	path := "/v1/projects/" + plan.ProjectID.ValueString() + "/services"
	if err := r.c.Do(ctx, http.MethodPost, path, map[string]any{"service": plan.Service.ValueString()}, &out); err != nil {
		resp.Diagnostics.AddError("Enabling service", err.Error())
		return
	}
	if _, err := r.c.Wait(ctx, out.Operation.ID); err != nil {
		resp.Diagnostics.AddError("Enabling service", err.Error())
		return
	}
	plan.ID, plan.State = types.StringValue(out.Resource.ID), types.StringValue("ready")
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *serviceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st serviceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	var v resourceView
	err := r.c.Do(ctx, http.MethodGet, fmt.Sprintf("/v1/projects/%s/resources/%s", st.ProjectID.ValueString(),
		st.ID.ValueString()), nil, &v)
	// The API keeps a deleted resource's lineage readable (200, state "deleted"): a service
	// disabled outside Terraform is gone all the same, so Terraform plans to enable it again.
	if IsNotFound(err) || (err == nil && (v.State == "deleted" || v.DeletedAt != nil)) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading service", err.Error())
		return
	}
	if v.Kind != "" && v.Kind != "service" {
		resp.Diagnostics.AddError("Reading service", fmt.Sprintf("%s is a %s, not a service", v.ID, v.Kind))
		return
	}
	if v.Service != "" {
		st.Service = types.StringValue(v.Service) // filled in on import
	}
	st.State = types.StringValue(v.State)
	resp.Diagnostics.Append(resp.State.Set(ctx, &st)...)
}

// ImportState takes "<project_id>/<service resource id>", e.g. terraform import cp_service.auth prj_123/res_456.
func (r *serviceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importProjectChild(ctx, req, resp, "<project_id>/<service resource id>")
}

// importProjectChild sets project_id and id from an import ID of the form "<project_id>/<id>".
func importProjectChild(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse, form string) {
	projectID, id, ok := strings.Cut(req.ID, "/")
	if !ok || projectID == "" || id == "" || strings.Contains(id, "/") {
		resp.Diagnostics.AddError("Unexpected import ID", fmt.Sprintf("Expected %s, got %q.", form, req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("project_id"), projectID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

func (r *serviceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan serviceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *serviceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st serviceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	var out struct {
		Operation Operation `json:"operation"`
	}
	path := fmt.Sprintf("/v1/projects/%s/services/%s?confirm=true", st.ProjectID.ValueString(), st.Service.ValueString())
	if err := r.c.Do(ctx, http.MethodDelete, path, nil, &out); err != nil {
		if IsNotFound(err) {
			return
		}
		resp.Diagnostics.AddError("Disabling service", err.Error())
		return
	}
	if _, err := r.c.Wait(ctx, out.Operation.ID); err != nil {
		resp.Diagnostics.AddError("Disabling service", err.Error())
	}
}
